"""Normalization passes for the settings rules."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.registry import RuleFile

from .processor import SettingsAccess, compat_message_for, is_settings_path_defined, make_rule

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def promote_python_settings_deprecation_rules(state: PipelineState) -> NormalizationPassResult:
    """Promote settings deprecations whose compat layer is gone in the latest version.

    For each settings deprecation rule whose path is no longer covered by the
    compat overlay in the latest version:

    - The deprecation rule is dropped.
    - The corresponding ``set``-only breaking rule for the same path (if any) is
      dropped too.
    - A new full-coverage breaking rule is appended to the breaking rules.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the deprecation rules
            it promoted and the breaking rules it dropped.

    """
    latest_compat_settings_paths = state.latest_python_analysis_result.compat_settings_paths

    # Take the deprecation rules whose path the compat overlay no longer covers
    promoted_deprecation_rules = state.drop_rules(
        RuleFile.python_settings_deprecation,
        lambda rule: compat_message_for(tuple(ref_from_rule(rule).split(".")), latest_compat_settings_paths) is None,
    )
    refs_to_promote = {ref_from_rule(rule) for rule in promoted_deprecation_rules}

    # Drop the existing set-only breaking rules for the promoted paths
    set_only_rules = state.drop_rules(
        RuleFile.python_settings_breaking,
        lambda rule: ref_from_rule(rule) in refs_to_promote,
    )

    # Append fresh full-coverage breaking rules, without reusing the IDs of the dropped ones
    collector = state.collector(RuleFile.python_settings_breaking, other_rules=set_only_rules)
    breaking_rule_id_by_ref = {}
    for ref in sorted(refs_to_promote):
        rule_id = collector.next_id
        collector.add(make_rule(SettingsAccess.ANY, rule_id, tuple(ref.split(".")), state.latest_version))
        breaking_rule_id_by_ref[ref] = rule_id

    return NormalizationPassResult(
        f"Python settings deprecations promoted to removals in {state.latest_version}",
        [
            *(
                ReworkedRule.from_rule(
                    RuleFile.python_settings_deprecation,
                    rule,
                    RuleRework.PROMOTED,
                    superseded_by=breaking_rule_id_by_ref[ref_from_rule(rule)],
                )
                for rule in promoted_deprecation_rules
            ),
            *(
                ReworkedRule.from_rule(
                    RuleFile.python_settings_breaking,
                    rule,
                    RuleRework.DROPPED,
                    superseded_by=breaking_rule_id_by_ref[ref_from_rule(rule)],
                )
                for rule in set_only_rules
            ),
        ],
    )


def drop_stale_python_settings_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop settings breaking rules for settings paths that OctoPrint has.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    latest_settings_paths = state.latest_python_analysis_result.settings_paths
    stale_rules = state.drop_rules(
        RuleFile.python_settings_breaking,
        lambda rule: is_settings_path_defined(tuple(ref_from_rule(rule).split(".")), latest_settings_paths),
    )

    return NormalizationPassResult(
        f"Python settings removals undone by {state.latest_version}",
        [ReworkedRule.from_rule(RuleFile.python_settings_breaking, rule, RuleRework.DROPPED) for rule in stale_rules],
    )


def drop_superseded_python_settings_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop settings breaking rules covered by a more general ancestor rule.

    When a parent path (e.g. ``serial``) is covered by a rule, all descendant
    rules (e.g. ``serial.capabilities.autoreport_pos``) are redundant.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    settings_breaking_rules = state.rules[RuleFile.python_settings_breaking]
    settings_paths = [tuple(ref_from_rule(rule).split(".")) for rule in settings_breaking_rules]
    covered_settings_paths = set(settings_paths)
    rule_id_by_settings_path = {
        settings_path: rule["id"] for settings_path, rule in zip(settings_paths, settings_breaking_rules, strict=True)
    }

    kept_rules, reworked_rules = [], []
    for settings_path, rule in zip(settings_paths, settings_breaking_rules, strict=True):
        covering_ancestor = next(
            (settings_path[:i] for i in range(1, len(settings_path)) if settings_path[:i] in covered_settings_paths),
            None,
        )
        if covering_ancestor is None:
            kept_rules.append(rule)
        else:
            reworked_rules.append(
                ReworkedRule.from_rule(
                    RuleFile.python_settings_breaking,
                    rule,
                    RuleRework.DROPPED,
                    superseded_by=rule_id_by_settings_path[covering_ancestor],
                ),
            )

    state.rules[RuleFile.python_settings_breaking] = kept_rules

    return NormalizationPassResult("Python settings removals covered by a parent path", reworked_rules)
