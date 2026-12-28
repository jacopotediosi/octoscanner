"""Normalization passes for the signature change rules of JavaScript functions."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.rules.registry import RuleFile

from .rule_builder import signature_text

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_stale_js_signatures_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop signature change rules for JavaScript functions that the latest OctoPrint version removed or changed again.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    latest_symbols = state.latest_js_analysis_result.symbols

    def is_stale(rule: dict) -> bool:
        # Check that the latest version defines the symbol with the signature that the rule describes
        defined = latest_symbols.get(rule["metadata"]["_symbol"])
        if defined is None:
            return True
        return signature_text(defined.signature, is_writable=defined.is_writable) != rule["metadata"]["_signature"]

    stale_rules = state.drop_rules(RuleFile.js_signatures_breaking, is_stale)

    return NormalizationPassResult(
        f"Signature changes of JS functions removed or changed again by {state.latest_version}",
        [ReworkedRule.from_rule(RuleFile.js_signatures_breaking, rule, RuleRework.DROPPED) for rule in stale_rules],
    )
