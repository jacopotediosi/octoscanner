"""Normalization passes for the plugin hook rules."""

from __future__ import annotations

import fnmatch
from typing import TYPE_CHECKING

from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_stale_python_hooks_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop hook breaking rules for plugin hooks the latest OctoPrint version supports again.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    latest_analysis = state.latest_python_analysis_result

    def is_stale(hook_rule: dict) -> bool:
        hook = ref_from_rule(hook_rule)
        is_obsolete = any(fnmatch.fnmatch(hook, pattern) for pattern in latest_analysis.obsolete_hooks)
        return hook in latest_analysis.supported_hooks and not is_obsolete

    stale_rules = state.drop_rules(RuleFile.python_hooks_breaking, is_stale)

    return NormalizationPassResult(
        f"Hook removals supported again in {state.latest_version}",
        [ReworkedRule.from_rule(RuleFile.python_hooks_breaking, rule, RuleRework.DROPPED) for rule in stale_rules],
    )
