"""Normalization passes for the control property rules."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.formatting import format_section
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_stale_python_control_properties_deprecation_rules(state: PipelineState) -> list[str]:
    """Remove control property deprecation rules for control properties that are not deprecated.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        list[str]: Log lines listing the removed rules.

    """
    latest_results = state.latest_python_analysis_result
    stale_rules = state.drop_rules(
        RuleFile.python_control_properties_deprecation,
        lambda rule: ref_from_rule(rule) not in latest_results.deprecated_control_properties,
    )

    return format_section(
        f"Stale control property deprecations ({len(stale_rules)} rules whose control "
        f"property is removed or no longer deprecated in {state.latest_version}):",
        [rule["id"] for rule in stale_rules],
    )


def drop_stale_python_control_properties_breaking_rules(state: PipelineState) -> list[str]:
    """Remove control property breaking rules for control properties that OctoPrint reads.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        list[str]: Log lines listing the removed rules.

    """
    latest_results = state.latest_python_analysis_result
    restored_rules = state.drop_rules(
        RuleFile.python_control_properties_breaking,
        lambda rule: ref_from_rule(rule) in latest_results.control_properties,
    )

    return format_section(
        f"Restored control properties ({len(restored_rules)} rules whose control property "
        f"is read again in {state.latest_version}):",
        [rule["id"] for rule in restored_rules],
    )
