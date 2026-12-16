"""Normalization of generated Semgrep rules.

The following cleanup passes are applied in order:

1. **Superseded deprecations**: remove deprecation rules for symbols that
   were later fully removed (a breaking rule replaces the deprecation).
2. **Stale deprecations**: remove deprecation rules for symbols that exist
   in the latest OctoPrint version but are no longer marked as deprecated.
   This handles cases where deprecations were reverted in a later version.
3. **Superseded signature change rules**: remove signature change rules for
   members that were later fully removed (a breaking rule already covers
   any use of them).
4. **Restated signature change rules**: rebuild signature change rules for the
   latest OctoPrint version, which may have undone a breakage (e.g. by
   reintroducing a removed keyword parameter) or changed how it affects calls.
   Rules whose breakage was undone, or whose member may be defined differently
   at run time, are removed.
5. **Duplicate signature change rules**: among signature change rules matching the
   same code, keep only one.
6. **Promoted settings deprecations**: when the compat overlay that kept a
   deprecated settings path reachable disappears in a later OctoPrint
   version, promote the deprecation rule to a breaking rule.
7. **Superseded settings**: remove settings removal rules whose path is
   covered by a more general ancestor rule (e.g. ``serial.capabilities.foo``
   is redundant if ``serial`` is already covered).
8. **Superseded Python compatibility**: keep only the Python compatibility
   rule for the highest minimum Python version required.
9. **Stale control property deprecations**: remove control property
   deprecation rules for plugin control properties that the latest OctoPrint
   version no longer reads (a removal rule replaces the deprecation) or reads
   without declaring them deprecated.
10. **Restored control properties**: remove control property removal rules for
    plugin control properties that the latest OctoPrint version reads again.
11. **Restored hooks**: remove hook removal rules for plugin hooks that the
    latest OctoPrint version calls again without declaring them obsolete.
"""

from __future__ import annotations

import fnmatch
from typing import TYPE_CHECKING

from packaging.version import Version
from typing_extensions import override

from octoscanner.generator.models import Deprecation, PipelineState, RuleFile
from octoscanner.generator.rules import next_rule_id, pattern_sig_from_rule, ref_earliest_since_map, ref_from_rule

from .base import Processor
from .python_compatibility import min_python_from_rule
from .python_settings import is_covered_by_compat, make_rule
from .python_signature_change import restate_signature_change_rule

if TYPE_CHECKING:
    from octoscanner.generator.models import PythonAnalysisResult


def _clean_superseded_deprecations(
    deprecation_rules: list[dict],
    removal_rules: list[dict],
) -> tuple[list[dict], list[tuple[str, str]]]:
    """Remove deprecation rules superseded by a corresponding removal rule.

    Same-version exception: if deprecated and removed in the same version,
    keeps the deprecation rule - the symbol was reorganised (e.g. moved to a
    new class with a ``@deprecated`` wrapper) but is still callable.

    Args:
        deprecation_rules (list[dict]): List of deprecation rule dicts.
        removal_rules (list[dict]): List of removal rule dicts.

    Returns:
        tuple[list[dict], list[tuple[str, str]]]: A ``(cleaned_rules, removed_pairs)``
            tuple where ``cleaned_rules`` is the filtered list of deprecation rules and
            ``removed_pairs`` is a list of ``(dep_rule_id, superseding_rem_rule_id)``
            for each removed pair.

    Examples:
        >>> cleaned_rules, removed_pairs = _clean_superseded_deprecations(dep_rules, rem_rules)
        >>> removed_pairs
        [('DEP-PY-SYM-0003', 'BRK-PY-SYM-0015')]

    """
    cleaned_rules, removed_pairs = [], []

    # Index removal rules by ref for fast lookup
    removal_by_ref = {}
    removal_since_by_ref = {}
    for rem_rule in removal_rules:
        rem_rule_ref = ref_from_rule(rem_rule)
        removal_by_ref[rem_rule_ref] = rem_rule.get("id")
        removal_since_by_ref[rem_rule_ref] = rem_rule.get("metadata", {}).get("since")

    # Filter deprecation rules
    for dep_rule in deprecation_rules:
        dep_rule_ref = ref_from_rule(dep_rule)

        # No matching removal rule - keep the deprecation
        if dep_rule_ref not in removal_by_ref:
            cleaned_rules.append(dep_rule)
            continue

        dep_since = dep_rule.get("metadata", {}).get("since")
        rem_since = removal_since_by_ref[dep_rule_ref]

        # Same-version exception: deprecated and removed in the same version
        # means the symbol was reorganised (moved/renamed) but is still callable
        if dep_since and rem_since and dep_since == rem_since:
            cleaned_rules.append(dep_rule)
        else:
            removed_pairs.append((dep_rule.get("id"), removal_by_ref[dep_rule_ref]))

    return cleaned_rules, removed_pairs


def _clean_stale_deprecations(
    deprecation_rules: list[dict],
    latest_deprecations: list[Deprecation],
) -> tuple[list[dict], list[str]]:
    """Remove deprecation rules for symbols no longer deprecated in the latest OctoPrint version.

    Args:
        deprecation_rules (list[dict]): List of deprecation rule dicts.
        latest_deprecations (list[Deprecation]): Deprecations still in effect,
            whose symbols keep their deprecation rules.

    Returns:
        tuple[list[dict], list[str]]: A ``(kept_rules, removed_ids)`` tuple
            where ``kept_rules`` is the filtered list and ``removed_ids``
            the IDs of removed rules.

    Examples:
        >>> kept, stale_ids = _clean_stale_deprecations(dep_rules, latest_deps)
        >>> stale_ids
        ['DEP-PY-SYM-0007', 'DEP-PY-SYM-0019']

    """
    kept_rules, removed_ids = [], []

    latest_refs = set(ref_earliest_since_map(latest_deprecations))
    for deprecation_rule in deprecation_rules:
        deprecation_rule_ref = ref_from_rule(deprecation_rule)
        if deprecation_rule_ref in latest_refs:
            kept_rules.append(deprecation_rule)
        else:
            removed_ids.append(deprecation_rule.get("id"))

    return kept_rules, removed_ids


def _clean_superseded_signature_change_rules(
    signature_change_rules: list[dict],
    removal_rules: list[dict],
) -> tuple[list[dict], list[tuple[str, str]]]:
    """Remove signature change rules superseded by a corresponding removal rule.

    A removal rule already covers every use of a member, so a signature change
    rule for the same member is redundant.

    Args:
        signature_change_rules (list[dict]): List of signature change rule dicts.
        removal_rules (list[dict]): List of removal rule dicts.

    Returns:
        tuple[list[dict], list[tuple[str, str]]]: A ``(cleaned_rules, removed_pairs)`` tuple
            where ``cleaned_rules`` is the filtered list of signature change rules and ``removed_pairs``
            is a list of ``(sig_rule_id, superseding_rem_rule_id)`` for each removed pair.

    """
    cleaned_rules, removed_pairs = [], []

    removal_by_ref = {ref_from_rule(rem): rem.get("id") for rem in removal_rules}

    for sig_rule in signature_change_rules:
        sig_rule_ref = ref_from_rule(sig_rule)
        if sig_rule_ref in removal_by_ref:
            removed_pairs.append((sig_rule.get("id"), removal_by_ref[sig_rule_ref]))
        else:
            cleaned_rules.append(sig_rule)

    return cleaned_rules, removed_pairs


def _restate_signature_change_rules(
    signature_change_rules: list[dict],
    versions: list[str],
    python_analysis_results: dict[str, PythonAnalysisResult],
) -> tuple[list[dict], list[str], list[str]]:
    """Restate signature change rules for the latest OctoPrint version.

    Args:
        signature_change_rules (list[dict]): List of signature change rule dicts.
        versions (list[str]): Analyzed OctoPrint versions, oldest first.
        python_analysis_results (dict[str, PythonAnalysisResult]): Analysis
            result of each OctoPrint version.

    Returns:
        tuple[list[dict], list[str], list[str]]: A ``(restated_rules,
            rewritten_ids, stale_ids)`` tuple, where ``restated_rules`` lists the
            kept rules as restated, ``rewritten_ids`` the IDs of the kept rules
            that restating changed, and ``stale_ids`` the IDs of the rules no
            longer valid in the latest version.

    """
    restated_rules, rewritten_ids, stale_ids = [], [], []

    for rule in signature_change_rules:
        restated_rule = restate_signature_change_rule(rule, versions, python_analysis_results)
        if restated_rule is None:
            stale_ids.append(rule["id"])
            continue
        if restated_rule != rule:
            rewritten_ids.append(rule["id"])
        restated_rules.append(restated_rule)

    return restated_rules, rewritten_ids, stale_ids


def _clean_duplicate_signature_change_rules(
    signature_change_rules: list[dict],
) -> tuple[list[dict], list[tuple[str, str]]]:
    """Remove signature change rules matching the same code as another rule.

    Among the rules with the same patterns, the one with the earliest ``since``,
    then the lowest ID, is kept.

    Args:
        signature_change_rules (list[dict]): List of signature change rule dicts.

    Returns:
        tuple[list[dict], list[tuple[str, str]]]: A ``(kept_rules, removed_pairs)``
            tuple, where ``removed_pairs`` lists a ``(removed_id, kept_id)`` pair
            for each removed rule.

    """
    kept_rules, removed_pairs = [], []

    kept_rule_by_pattern: dict[str, dict] = {}
    for rule in sorted(signature_change_rules, key=lambda r: (Version(r["metadata"]["since"]), r["id"])):
        kept_rule_by_pattern.setdefault(pattern_sig_from_rule(rule), rule)

    for rule in signature_change_rules:
        kept_rule = kept_rule_by_pattern[pattern_sig_from_rule(rule)]
        if kept_rule is rule:
            kept_rules.append(rule)
        else:
            removed_pairs.append((rule["id"], kept_rule["id"]))

    return kept_rules, removed_pairs


def _promote_stale_settings_deprecations(
    settings_deprecation_rules: list[dict],
    settings_removal_rules: list[dict],
    latest_compat_settings_paths: dict[tuple[str, ...], str],
    latest_version: str,
) -> tuple[list[dict], list[dict], list[tuple[str, str]]]:
    """Promote settings deprecations whose compat layer is gone in the latest version.

    For each settings deprecation rule whose path is no longer covered by the
    compat overlay in ``latest_version``:

    - The deprecation rule is dropped.
    - The corresponding ``set``-only removal rule for the same path (if any) is
      dropped too.
    - A new full-coverage removal rule is appended to the removal list.

    Args:
        settings_deprecation_rules (list[dict]): Settings deprecation rules to promote
            when their compat layer is gone.
        settings_removal_rules (list[dict]): Settings removal rules to update with the
            promoted paths.
        latest_compat_settings_paths (dict[tuple[str, ...], str]): Compat overlay
            mapping that keeps deprecated settings paths reachable.
        latest_version (str): OctoPrint version of ``latest_compat_settings_paths``,
            used as the ``since`` of the promoted removal rules.

    Returns:
        tuple[list[dict], list[dict], list[tuple[str, str]]]: A
            ``(remaining_dep_rules, updated_removal_rules, promoted_pairs)`` tuple.
            ``promoted_pairs`` lists ``(path, new_removal_rule_id)`` for each promoted entry.

    """
    remaining_dep_rules = []
    promoted_pairs = []
    refs_to_promote = set()

    for dep_rule in settings_deprecation_rules:
        ref = ref_from_rule(dep_rule)
        path = tuple(ref.split("."))
        if is_covered_by_compat(path, latest_compat_settings_paths):
            remaining_dep_rules.append(dep_rule)
        else:
            refs_to_promote.add(ref)

    # Drop the existing set-only removal rules for the promoted paths
    updated_removal_rules = [r for r in settings_removal_rules if ref_from_rule(r) not in refs_to_promote]

    # Append fresh full-coverage removal rules
    removal_file = RuleFile.python_settings_removal
    next_id = next_rule_id(settings_removal_rules, removal_file.value.id_prefix)
    for ref in sorted(refs_to_promote):
        path = tuple(ref.split("."))
        rule_id = f"{removal_file.value.id_prefix}-{next_id:04d}"
        rule = make_rule(
            removed_path=path,
            since=latest_version,
            rule_id=rule_id,
            methods_kind="all",
            target_file=removal_file,
        )
        updated_removal_rules.append(rule)
        promoted_pairs.append((ref, rule_id))
        next_id += 1

    return remaining_dep_rules, updated_removal_rules, promoted_pairs


def _clean_superseded_settings(
    settings_removal_rules: list[dict],
) -> tuple[list[dict], list[tuple[str, str]]]:
    """Remove settings removal rules covered by a more general ancestor rule.

    When a parent path (e.g. ``serial``) is covered by a rule, all descendant
    rules (e.g. ``serial.capabilities.autoreport_pos``) are redundant.

    Args:
        settings_removal_rules (list[dict]): List of settings removal rule dicts.

    Returns:
        tuple[list[dict], list[tuple[str, str]]]: A ``(cleaned_rules, removed_pairs)``
            tuple where ``cleaned_rules`` is the filtered list and ``removed_pairs``
            is a list of ``(child_path, covering_ancestor_path)`` pairs.

    Examples:
        >>> cleaned_rules, removed_pairs = _clean_superseded_settings(rules)
        >>> removed_pairs
        [('serial.capabilities.autoreport_pos', 'serial')]

    """
    settings_paths = [tuple(ref_from_rule(rule).split(".")) for rule in settings_removal_rules]
    covered_settings_paths = set(settings_paths)

    cleaned_rules, removed_pairs = [], []
    for settings_path, rule in zip(settings_paths, settings_removal_rules, strict=True):
        covering_ancestor = next(
            (settings_path[:i] for i in range(1, len(settings_path)) if settings_path[:i] in covered_settings_paths),
            None,
        )
        if covering_ancestor is None:
            cleaned_rules.append(rule)
        else:
            removed_pairs.append((".".join(settings_path), ".".join(covering_ancestor)))

    return cleaned_rules, removed_pairs


def _clean_superseded_python_compatibility(
    compatibility_rules: list[dict],
) -> tuple[list[dict], list[tuple[str, str]]]:
    """Keep only the Python compatibility rule for the highest minimum Python.

    Args:
        compatibility_rules (list[dict]): List of Python compatibility rule dicts.

    Returns:
        tuple[list[dict], list[tuple[str, str]]]: A ``(cleaned_rules, removed_pairs)`` tuple where ``cleaned_rules``
            is the filtered list and ``removed_pairs`` is a list of ``(removed_rule_id, kept_rule_id)`` pairs.

    Examples:
        >>> cleaned_rules, removed_pairs = _clean_superseded_python_compatibility(rules)
        >>> removed_pairs
        [('BRK-PY-COM-0001', 'BRK-PY-COM-0003'), ('BRK-PY-COM-0002', 'BRK-PY-COM-0003')]

    """
    if not compatibility_rules:
        return [], []

    kept_rule = max(compatibility_rules, key=min_python_from_rule)
    removed_pairs = [(rule["id"], kept_rule["id"]) for rule in compatibility_rules if rule is not kept_rule]
    return [kept_rule], removed_pairs


def _clean_stale_control_property_deprecations(
    control_property_rules: list[dict],
    latest_deprecated_control_properties: dict[str, str | None],
) -> tuple[list[dict], list[str]]:
    """Remove control property deprecation rules for control properties that are not deprecated.

    Args:
        control_property_rules (list[dict]): List of control property deprecation rule dicts.
        latest_deprecated_control_properties (dict[str, str | None]): Names of the
            deprecated control properties, each mapped to the control property
            replacing it, if any.

    Returns:
        tuple[list[dict], list[str]]: A ``(kept_rules, removed_ids)`` tuple where ``kept_rules``
            is the filtered list and ``removed_ids`` the IDs of the removed rules.

    """
    kept_rules, removed_ids = [], []

    for control_property_rule in control_property_rules:
        if ref_from_rule(control_property_rule) in latest_deprecated_control_properties:
            kept_rules.append(control_property_rule)
        else:
            removed_ids.append(control_property_rule["id"])

    return kept_rules, removed_ids


def _clean_restored_control_properties(
    control_property_rules: list[dict],
    latest_control_properties: set[str],
) -> tuple[list[dict], list[str]]:
    """Remove control property removal rules for control properties that OctoPrint reads.

    Args:
        control_property_rules (list[dict]): List of control property removal rule dicts.
        latest_control_properties (set[str]): Names of the control properties OctoPrint reads.

    Returns:
        tuple[list[dict], list[str]]: A ``(kept_rules, removed_ids)`` tuple where ``kept_rules``
            is the filtered list and ``removed_ids`` the IDs of the removed rules.

    """
    kept_rules, removed_ids = [], []

    for control_property_rule in control_property_rules:
        if ref_from_rule(control_property_rule) in latest_control_properties:
            removed_ids.append(control_property_rule["id"])
        else:
            kept_rules.append(control_property_rule)

    return kept_rules, removed_ids


def _clean_restored_hooks(
    hook_rules: list[dict],
    latest_supported_hooks: set[str],
    latest_obsolete_hooks: set[str],
) -> tuple[list[dict], list[str]]:
    """Remove hook removal rules for plugin hooks the latest OctoPrint version supports again.

    Args:
        hook_rules (list[dict]): List of hook removal rule dicts.
        latest_supported_hooks (set[str]): Names of the supported plugin hooks.
        latest_obsolete_hooks (set[str]): Names, or :func:`fnmatch.fnmatch`
            patterns, of the plugin hooks declared obsolete.

    Returns:
        tuple[list[dict], list[str]]: A ``(kept_rules, removed_ids)`` tuple where ``kept_rules``
            is the filtered list and ``removed_ids`` the IDs of the rules dropped as stale.

    """
    kept_rules, removed_ids = [], []

    for hook_rule in hook_rules:
        hook = ref_from_rule(hook_rule)
        is_obsolete = any(fnmatch.fnmatch(hook, pattern) for pattern in latest_obsolete_hooks)
        if hook in latest_supported_hooks and not is_obsolete:
            removed_ids.append(hook_rule["id"])
        else:
            kept_rules.append(hook_rule)

    return kept_rules, removed_ids


class PythonNormalizationProcessor(Processor):
    """Pipeline processor that normalizes the generated Python rules."""

    title = "Python rules normalization"

    @override
    def run(self, state: PipelineState) -> list[str]:
        def emit_section(output_lines: list[str], header: str, items: list[str]) -> None:
            """Append a header line followed by indented items (or "None" if empty)."""
            output_lines.append(f"  {header}")
            if items:
                output_lines.extend(f"    {item}" for item in items)
            else:
                output_lines.append("    None")

        output_lines = []

        latest_version = state.versions[-1]
        latest_results = state.python_analysis_results[latest_version]

        deprecation_rules = state.rules[RuleFile.python_deprecation]
        removal_rules = state.rules[RuleFile.python_removal]
        signature_change_rules = state.rules[RuleFile.python_signature_change]
        settings_removal_rules = state.rules[RuleFile.python_settings_removal]
        settings_deprecation_rules = state.rules[RuleFile.python_settings_deprecation]

        # ---------------------------------------------------------------
        # Clean deprecation rules
        # ---------------------------------------------------------------

        # Deprecations superseded by removals
        cleaned_dep, superseded_dep_pairs = _clean_superseded_deprecations(deprecation_rules, removal_rules)
        emit_section(
            output_lines,
            f"Deprecations superseded by removals ({len(superseded_dep_pairs)} deprecated APIs "
            "removed in later versions):",
            [f"{dep_id} -> {rem_id}" for dep_id, rem_id in superseded_dep_pairs],
        )

        # Stale deprecations (no longer deprecated in the latest version)
        cleaned_dep, stale_dep_ids = _clean_stale_deprecations(cleaned_dep, latest_results.deprecations)
        emit_section(
            output_lines,
            f"Stale deprecations ({len(stale_dep_ids)} rules no longer deprecated in {latest_version}):",
            list(stale_dep_ids),
        )

        state.rules[RuleFile.python_deprecation] = cleaned_dep

        # ---------------------------------------------------------------
        # Clean signature change rules
        # ---------------------------------------------------------------

        # Signature change rules superseded by removals
        cleaned_sig, superseded_sig_pairs = _clean_superseded_signature_change_rules(
            signature_change_rules,
            removal_rules,
        )
        emit_section(
            output_lines,
            f"Signature change rules superseded by removals ({len(superseded_sig_pairs)} rules "
            "whose member was later removed):",
            [f"{sig_id} -> {rem_id}" for sig_id, rem_id in superseded_sig_pairs],
        )

        # Signature change rules restated for the latest version
        cleaned_sig, rewritten_sig_ids, stale_sig_ids = _restate_signature_change_rules(
            cleaned_sig,
            state.versions,
            state.python_analysis_results,
        )
        emit_section(
            output_lines,
            f"Rewritten signature change rules ({len(rewritten_sig_ids)} rules updated for {latest_version}):",
            rewritten_sig_ids,
        )
        emit_section(
            output_lines,
            f"Stale signature change rules ({len(stale_sig_ids)} rules no longer valid in {latest_version}):",
            stale_sig_ids,
        )

        # Duplicate signature change rules
        cleaned_sig, duplicate_sig_pairs = _clean_duplicate_signature_change_rules(cleaned_sig)
        emit_section(
            output_lines,
            f"Duplicate signature change rules ({len(duplicate_sig_pairs)} rules matching the same code as another):",
            [f"{duplicate_id} -> {kept_id}" for duplicate_id, kept_id in duplicate_sig_pairs],
        )

        state.rules[RuleFile.python_signature_change] = cleaned_sig

        # ---------------------------------------------------------------
        # Clean settings rules
        # ---------------------------------------------------------------

        # Promote settings deprecations whose compat layer is gone in the latest version
        cleaned_settings_deps, settings_removal_rules, promoted_pairs = _promote_stale_settings_deprecations(
            settings_deprecation_rules,
            settings_removal_rules,
            latest_results.compat_settings_paths,
            latest_version,
        )
        emit_section(
            output_lines,
            f"Promoted settings deprecations ({len(promoted_pairs)} paths whose compat layer "
            f"was dropped in {latest_version}):",
            [f"{path} -> {rule_id}" for path, rule_id in promoted_pairs],
        )

        state.rules[RuleFile.python_settings_deprecation] = cleaned_settings_deps

        # Settings superseded by a parent path
        cleaned_settings, superseded_settings_pairs = _clean_superseded_settings(settings_removal_rules)
        emit_section(
            output_lines,
            f"Superseded settings ({len(superseded_settings_pairs)} rules covered by a parent rule):",
            [f"{child} -> {ancestor}" for child, ancestor in superseded_settings_pairs],
        )

        state.rules[RuleFile.python_settings_removal] = cleaned_settings

        # ---------------------------------------------------------------
        # Clean Python compatibility rules
        # ---------------------------------------------------------------

        # Python compatibility rules superseded by the one for a higher minimum Python requirement
        cleaned_compat, superseded_compat_pairs = _clean_superseded_python_compatibility(
            state.rules[RuleFile.python_compatibility],
        )
        emit_section(
            output_lines,
            f"Superseded Python compatibility ({len(superseded_compat_pairs)} rules covered by a rule "
            "for a higher minimum Python):",
            [f"{removed_id} -> {kept_id}" for removed_id, kept_id in superseded_compat_pairs],
        )

        state.rules[RuleFile.python_compatibility] = cleaned_compat

        # ---------------------------------------------------------------
        # Clean control property rules
        # ---------------------------------------------------------------

        # Control properties not deprecated in the latest version
        cleaned_control_property_deps, stale_control_property_dep_ids = _clean_stale_control_property_deprecations(
            state.rules[RuleFile.python_control_properties_deprecation],
            latest_results.deprecated_control_properties,
        )
        emit_section(
            output_lines,
            f"Stale control property deprecations ({len(stale_control_property_dep_ids)} rules whose control "
            f"property is removed or no longer deprecated in {latest_version}):",
            list(stale_control_property_dep_ids),
        )

        state.rules[RuleFile.python_control_properties_deprecation] = cleaned_control_property_deps

        # Control properties read again in the latest version
        cleaned_control_properties, restored_control_property_ids = _clean_restored_control_properties(
            state.rules[RuleFile.python_control_properties_removal],
            latest_results.control_properties,
        )
        emit_section(
            output_lines,
            f"Restored control properties ({len(restored_control_property_ids)} rules whose control property "
            f"is read again in {latest_version}):",
            list(restored_control_property_ids),
        )

        state.rules[RuleFile.python_control_properties_removal] = cleaned_control_properties

        # ---------------------------------------------------------------
        # Clean hook removal rules
        # ---------------------------------------------------------------

        # Hooks supported again in the latest version
        cleaned_hooks, restored_hook_ids = _clean_restored_hooks(
            state.rules[RuleFile.python_hooks_removal],
            latest_results.supported_hooks,
            latest_results.obsolete_hooks,
        )
        emit_section(
            output_lines,
            f"Restored hooks ({len(restored_hook_ids)} rules whose hook is supported again in {latest_version}):",
            list(restored_hook_ids),
        )

        state.rules[RuleFile.python_hooks_removal] = cleaned_hooks

        # ---------------------------------------------------------------
        # Return
        # ---------------------------------------------------------------

        return output_lines
