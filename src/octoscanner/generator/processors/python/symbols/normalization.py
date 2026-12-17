"""Normalization passes for the rules of deprecated and removed Python symbols."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.formatting import format_section
from octoscanner.generator.processors.python.symbol_refs import ref_earliest_since_map
from octoscanner.generator.rules.identity import ref_from_rule, rules_by_ref, since_from_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


def drop_superseded_python_symbols_deprecation_rules(state: PipelineState) -> list[str]:
    """Drop deprecation rules superseded by a corresponding breaking rule.

    Same-version exception: if deprecated and removed in the same version,
    keeps the deprecation rule - the symbol was reorganised (e.g. moved to a
    new class with a ``@deprecated`` wrapper) but is still callable.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        list[str]: Log lines listing the dropped rules.

    """
    # Index breaking rules by ref for fast lookup
    breaking_by_ref = rules_by_ref(state.rules[RuleFile.python_symbols_breaking])

    def is_superseded(deprecation_rule: dict) -> bool:
        # No matching breaking rule - keep the deprecation
        breaking_rule = breaking_by_ref.get(ref_from_rule(deprecation_rule))
        if breaking_rule is None:
            return False

        # Same-version exception: deprecated and removed in the same version
        # means the symbol was reorganised (moved/renamed) but is still callable
        return since_from_rule(deprecation_rule) != since_from_rule(breaking_rule)

    superseded_rules = state.drop_rules(RuleFile.python_symbols_deprecation, is_superseded)

    return format_section(
        f"Deprecations superseded by removals ({len(superseded_rules)} deprecated symbols removed in later versions):",
        [f"{rule['id']} -> {breaking_by_ref[ref_from_rule(rule)]['id']}" for rule in superseded_rules],
    )


def drop_stale_python_symbols_deprecation_rules(state: PipelineState) -> list[str]:
    """Drop deprecation rules for symbols no longer deprecated in the latest OctoPrint version.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        list[str]: Log lines listing the dropped rules.

    """
    latest_refs = set(ref_earliest_since_map(state.latest_python_analysis_result.deprecations))
    stale_rules = state.drop_rules(
        RuleFile.python_symbols_deprecation,
        lambda rule: ref_from_rule(rule) not in latest_refs,
    )

    return format_section(
        f"Stale deprecations ({len(stale_rules)} rules no longer deprecated in {state.latest_version}):",
        [rule["id"] for rule in stale_rules],
    )
