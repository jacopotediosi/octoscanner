"""Normalization passes for the rules of JavaScript symbols."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.rules.identity import ref_from_rule, rules_by_ref
from octoscanner.generator.rules.registry import RuleFile

from .removal_detection import is_possibly_defined

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def _symbol_ref(rule: dict) -> str:
    """Return the dotted name of the symbol that a deprecation rule is about.

    Args:
        rule (dict): Deprecation rule of a symbol, or of one of its call forms.

    Returns:
        str: Ref of ``rule`` without the call form, e.g. ``"a.b"`` for
            ``"a.b(2 arguments)"``.

    """
    return ref_from_rule(rule).partition("(")[0]


def drop_superseded_js_symbols_deprecation_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop deprecation rules for JavaScript symbols that a breaking rule reports as removed.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    breaking_by_ref = rules_by_ref(state.rules[RuleFile.js_symbols_breaking])
    superseded_rules = state.drop_rules(
        RuleFile.js_symbols_deprecation,
        lambda rule: _symbol_ref(rule) in breaking_by_ref,
    )

    return NormalizationPassResult(
        "Deprecations of JS symbols removed in a later version",
        [
            ReworkedRule.from_rule(
                RuleFile.js_symbols_deprecation,
                rule,
                RuleRework.DROPPED,
                superseded_by=breaking_by_ref[_symbol_ref(rule)]["id"],
            )
            for rule in superseded_rules
        ],
    )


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


def drop_stale_js_symbols_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop breaking rules for JavaScript symbols that the latest OctoPrint version may define again.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    latest_analysis = state.latest_js_analysis_result
    stale_rules = state.drop_rules(
        RuleFile.js_symbols_breaking,
        lambda rule: is_possibly_defined(ref_from_rule(rule), latest_analysis),
    )

    return NormalizationPassResult(
        f"Removals of JS symbols undone by {state.latest_version}",
        [ReworkedRule.from_rule(RuleFile.js_symbols_breaking, rule, RuleRework.DROPPED) for rule in stale_rules],
    )
