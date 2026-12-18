"""Normalization passes for the Python compatibility rules."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.rules.registry import RuleFile

from .processor import min_python_from_rule

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_superseded_python_compatibility_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Keep only the Python compatibility rule for the highest minimum Python.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    compatibility_rules = state.rules[RuleFile.python_compatibility_breaking]

    reworked_rules = []
    if compatibility_rules:
        kept_rule = max(compatibility_rules, key=min_python_from_rule)
        reworked_rules = [
            ReworkedRule.from_rule(
                RuleFile.python_compatibility_breaking,
                rule,
                RuleRework.DROPPED,
                superseded_by=kept_rule["id"],
            )
            for rule in compatibility_rules
            if rule is not kept_rule
        ]
        state.rules[RuleFile.python_compatibility_breaking] = [kept_rule]

    return NormalizationPassResult("Python requirements covered by a higher minimum", reworked_rules)
