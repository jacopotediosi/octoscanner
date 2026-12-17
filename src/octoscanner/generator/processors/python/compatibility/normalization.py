"""Normalization passes for the Python compatibility rules."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.formatting import format_section
from octoscanner.generator.rules.registry import RuleFile

from .processor import min_python_from_rule

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_superseded_python_compatibility_breaking_rules(state: PipelineState) -> list[str]:
    """Keep only the Python compatibility rule for the highest minimum Python.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        list[str]: Log lines listing the dropped rules.

    """
    compatibility_rules = state.rules[RuleFile.python_compatibility_breaking]

    superseded_pairs = []
    if compatibility_rules:
        kept_rule = max(compatibility_rules, key=min_python_from_rule)
        superseded_pairs = [(rule["id"], kept_rule["id"]) for rule in compatibility_rules if rule is not kept_rule]
        state.rules[RuleFile.python_compatibility_breaking] = [kept_rule]

    return format_section(
        f"Superseded Python compatibility ({len(superseded_pairs)} rules covered by a rule for a higher "
        "minimum Python):",
        [f"{superseded_id} -> {kept_id}" for superseded_id, kept_id in superseded_pairs],
    )
