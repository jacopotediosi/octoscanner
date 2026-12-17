"""Normalization passes for the plugin hook rules."""

from __future__ import annotations

import fnmatch
from typing import TYPE_CHECKING

from octoscanner.generator.processors.formatting import format_section
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_stale_python_hooks_breaking_rules(state: PipelineState) -> list[str]:
    """Drop hook breaking rules for plugin hooks the latest OctoPrint version supports again.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        list[str]: Log lines listing the dropped rules.

    """
    latest_analysis = state.latest_python_analysis_result

    def is_stale(hook_rule: dict) -> bool:
        hook = ref_from_rule(hook_rule)
        is_obsolete = any(fnmatch.fnmatch(hook, pattern) for pattern in latest_analysis.obsolete_hooks)
        return hook in latest_analysis.supported_hooks and not is_obsolete

    stale_rules = state.drop_rules(RuleFile.python_hooks_breaking, is_stale)

    return format_section(
        f"Restored hooks ({len(stale_rules)} rules whose hook is supported again in {state.latest_version}):",
        [rule["id"] for rule in stale_rules],
    )
