"""Normalization passes for the rules of the callbacks of JavaScript viewmodels."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.registry import RuleFile

from .processor import is_possibly_called

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_stale_js_callbacks_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop breaking rules for viewmodel callbacks that the latest OctoPrint version calls again.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    latest_analysis = state.latest_js_analysis_result
    stale_rules = state.drop_rules(
        RuleFile.js_callbacks_breaking,
        lambda rule: is_possibly_called(ref_from_rule(rule), latest_analysis),
    )

    return NormalizationPassResult(
        f"Removals of JS callbacks that {state.latest_version} calls again",
        [ReworkedRule.from_rule(RuleFile.js_callbacks_breaking, rule, RuleRework.DROPPED) for rule in stale_rules],
    )
