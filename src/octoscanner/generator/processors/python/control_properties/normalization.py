"""Normalization passes for the control property rules."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_stale_python_control_properties_deprecation_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop control property deprecation rules for control properties that are not deprecated.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    latest_analysis = state.latest_python_analysis_result
    stale_rules = state.drop_rules(
        RuleFile.python_control_properties_deprecation,
        lambda rule: ref_from_rule(rule) not in latest_analysis.deprecated_control_properties,
    )

    return NormalizationPassResult(
        f"Python control property deprecations removed or undone by {state.latest_version}",
        [
            ReworkedRule.from_rule(RuleFile.python_control_properties_deprecation, rule, RuleRework.DROPPED)
            for rule in stale_rules
        ],
    )


def drop_stale_python_control_properties_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop control property breaking rules for control properties that OctoPrint reads.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    latest_analysis = state.latest_python_analysis_result
    stale_rules = state.drop_rules(
        RuleFile.python_control_properties_breaking,
        lambda rule: ref_from_rule(rule) in latest_analysis.control_properties,
    )

    return NormalizationPassResult(
        f"Python control property removals read again in {state.latest_version}",
        [
            ReworkedRule.from_rule(RuleFile.python_control_properties_breaking, rule, RuleRework.DROPPED)
            for rule in stale_rules
        ],
    )
