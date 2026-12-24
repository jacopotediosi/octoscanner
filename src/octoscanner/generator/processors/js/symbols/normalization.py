"""Normalization passes for the rules of JavaScript symbols."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_stale_js_symbols_deprecation_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop deprecation rules for JavaScript symbols not deprecated in the latest OctoPrint version.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    latest_refs = {deprecation.ref for deprecation in state.latest_js_analysis_result.deprecations}
    stale_rules = state.drop_rules(
        RuleFile.js_symbols_deprecation,
        lambda rule: ref_from_rule(rule) not in latest_refs,
    )

    return NormalizationPassResult(
        f"Deprecations of JS symbols removed or undone by {state.latest_version}",
        [ReworkedRule.from_rule(RuleFile.js_symbols_deprecation, rule, RuleRework.DROPPED) for rule in stale_rules],
    )
