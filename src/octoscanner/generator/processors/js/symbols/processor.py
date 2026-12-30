"""Generate Semgrep rules for deprecated and removed symbols of OctoPrint's JavaScript code."""

from __future__ import annotations

from dataclasses import replace
from itertools import pairwise
from typing import TYPE_CHECKING

from packaging.version import Version
from typing_extensions import override

from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.js.receivers import viewmodel_receivers
from octoscanner.generator.rules.registry import RuleFile

from .breaking import make_member_removal_rule, make_viewmodel_removal_rule
from .deprecation import make_deprecation_rule
from .removal_detection import find_removals, is_possibly_defined

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.analyzers.js.models import JSAnalysisResult, JSDeprecation, JSSymbol
    from octoscanner.generator.pipeline_state import PipelineState


def _deprecations_by_ref(state: PipelineState) -> dict[str, JSDeprecation]:
    """Return the deprecations found in the analyzed OctoPrint versions, by ref.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        dict[str, JSDeprecation]: Each deprecation, by ref, as found in the latest
            OctoPrint version that has it, with the earliest ``since`` that any
            version states for it.

    """
    # Keep the latest deprecation of each ref, with the earliest `since` seen so far
    deprecations = {}
    for version in state.versions:
        for deprecation in state.js_analysis_results[version].deprecations:
            earlier = deprecations.get(deprecation.ref)
            versions = [found.since for found in (earlier, deprecation) if found is not None and found.since]
            deprecations[deprecation.ref] = replace(deprecation, since=min(versions, key=Version, default=None))
    return deprecations


def _replacement_from_members(
    ref: str,
    deprecations: dict[str, JSDeprecation],
    latest_analysis: JSAnalysisResult,
) -> str | None:
    """Return what replaces a removed object, according to the replacements of its deprecated members.

    Args:
        ref (str): Dotted name of the object, e.g. ``"usersViewModel"``.
        deprecations (dict[str, JSDeprecation]): Deprecations found in the
            analyzed OctoPrint versions, by ref.
        latest_analysis (JSAnalysisResult): JavaScript analysis result of the
            latest OctoPrint version.

    Returns:
        str | None: Dotted name of the object that has the replacements of all
            the deprecated members of the object, e.g. ``"accessViewModel.users"``,
            or ``None`` when there is no single such object in the latest version.

    """
    # Get the object that has the replacement of each deprecated member, or None for a member without one
    owners = set()
    for deprecation in deprecations.values():
        symbol = deprecation.symbol
        if deprecation.call_form is None and symbol.path and symbol.parent.ref == ref:
            owners.add(deprecation.replacement.rpartition(".")[0] if deprecation.replacement else None)

    owner = owners.pop() if len(owners) == 1 else None
    return owner if owner and is_possibly_defined(owner, latest_analysis) else None


def _outermost_removed_object(symbol: JSSymbol, removed_refs: set[str]) -> JSSymbol:
    """Return the outermost removed object that holds a removed member.

    Args:
        symbol (JSSymbol): The removed member.
        removed_refs (set[str]): Refs of the removed symbols.

    Returns:
        JSSymbol: The outermost removed object that holds ``symbol``, which may
            be its viewmodel, or ``symbol`` itself if there is none.

    Examples:
        >>> from octoscanner.generator.analyzers.js.models import JSRootKind, JSSymbol
        >>> symbol = JSSymbol(JSRootKind.CLIENT, "OctoPrint", ("users", "list"))
        >>> _outermost_removed_object(symbol, {"OctoPrint.users", "OctoPrint.users.list"}).ref
        'OctoPrint.users'
        >>> _outermost_removed_object(symbol, {"OctoPrint.users.list"}).ref
        'OctoPrint.users.list'

    """
    outermost = holder = symbol
    while holder.path:
        holder = holder.parent
        if holder.ref in removed_refs:
            outermost = holder
    return outermost


class JSSymbolsDeprecationProcessor(PipelineStep):
    """Pipeline processor that generates rules for OctoPrint's deprecated JavaScript symbols."""

    title = "JS symbols processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(
            RuleFile.js_symbols_deprecation,
            other_rules=state.rules[RuleFile.js_symbols_breaking],
        )

        deprecations_by_ref = _deprecations_by_ref(state)

        # Create a rule for each deprecation of each version, from its latest form
        rows = []
        for version in state.versions:
            deprecations = state.js_analysis_results[version].deprecations
            for deprecation in deprecations:
                receivers = viewmodel_receivers(deprecation.symbol, state)
                rule = make_deprecation_rule(collector.next_id, deprecations_by_ref[deprecation.ref], receivers)
                if rule is not None:
                    collector.add(rule)
            rows.append(RuleGenerationRow(version, len(deprecations), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "deprecations"),
                collector,
                rows,
                label_header="Version",
                found_header="Deprecations found",
                skip_reasons="deprecations of call forms that can't be matched",
            ),
        ]


class JSSymbolsBreakingProcessor(PipelineStep):
    """Pipeline processor that generates rules for OctoPrint's removed JavaScript symbols."""

    title = "JS symbols processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.js_symbols_breaking)
        latest_analysis = state.latest_js_analysis_result
        deprecations_by_ref = _deprecations_by_ref(state)

        # Find the removals of each pair of versions, and the last version that removed each symbol
        analyses = state.js_analysis_results
        removals_by_version = {
            v_new: find_removals(v_new, analyses[v_old], analyses[v_new]) for v_old, v_new in pairwise(state.versions)
        }
        last_removal_version_by_ref = {
            removal.symbol.ref: version for version, removals in removals_by_version.items() for removal in removals
        }

        # Leave out the symbols that a later version defines again
        removed_refs = {ref for ref in last_removal_version_by_ref if not is_possibly_defined(ref, latest_analysis)}

        rows = []
        for v_old, v_new in pairwise(state.versions):
            removals = removals_by_version[v_new]

            for removal in removals:
                # Skip the symbols that a later version defines again
                symbol, ref = removal.symbol, removal.symbol.ref
                if last_removal_version_by_ref[ref] != v_new or ref not in removed_refs:
                    continue

                # Suggest the replacement that the symbol's deprecation names, or else the one of its members
                deprecation = deprecations_by_ref.get(ref)
                replacement = deprecation.replacement if deprecation is not None else None
                if not replacement or not is_possibly_defined(replacement, latest_analysis):
                    replacement = _replacement_from_members(ref, deprecations_by_ref, latest_analysis)

                # Create the rule of a viewmodel
                if not symbol.path:
                    collector.add(make_viewmodel_removal_rule(collector.next_id, removal, replacement))
                    continue

                # Create the rule of a member, leaving the uses of its own removed members to their rules
                members = sorted(
                    other.symbol.path[-1] for other in removals if other.symbol.path and other.symbol.parent == symbol
                )
                receivers = viewmodel_receivers(symbol, state)
                rule = make_member_removal_rule(
                    collector.next_id,
                    removal,
                    deprecation,
                    replacement,
                    receivers,
                    members,
                    _outermost_removed_object(symbol, removed_refs),
                )
                collector.add(rule)
            rows.append(RuleGenerationRow(f"{v_old} → {v_new}", len(removals), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "removals"),
                collector,
                rows,
                label_header="Versions",
                found_header="Removals found",
                skip_reasons="removals undone by a later version",
            ),
        ]
