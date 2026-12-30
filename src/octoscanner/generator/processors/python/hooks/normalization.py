"""Normalization passes for the plugin hook rules."""

from __future__ import annotations

import fnmatch
from typing import TYPE_CHECKING

from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.registry import RuleFile

from .processor import unexpected_keyword_from_rule

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_stale_python_hooks_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop hook breaking rules that no longer hold in the latest OctoPrint version.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    latest_analysis = state.latest_python_analysis_result

    def is_stale(hook_rule: dict) -> bool:
        ref = ref_from_rule(hook_rule)

        # A keyword argument is stale if it is no longer passed or if its hook is no longer supported
        hook_keyword = unexpected_keyword_from_rule(hook_rule)
        if hook_keyword is not None:
            hook, keyword = hook_keyword
            passed_keywords = latest_analysis.hook_handler_keywords.get(hook)
            no_longer_passed = passed_keywords is not None and keyword not in passed_keywords
            return no_longer_passed or hook not in latest_analysis.supported_hooks

        # A hook no longer supported is stale if it is supported again
        is_obsolete = any(fnmatch.fnmatch(ref, pattern) for pattern in latest_analysis.obsolete_hooks)
        return ref in latest_analysis.supported_hooks and not is_obsolete

    stale_rules = state.drop_rules(RuleFile.python_hooks_breaking, is_stale)

    return NormalizationPassResult(
        f"Python hook rules that no longer hold in {state.latest_version}",
        [ReworkedRule.from_rule(RuleFile.python_hooks_breaking, rule, RuleRework.DROPPED) for rule in stale_rules],
    )
