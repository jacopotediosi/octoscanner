"""Generate Semgrep rules for deprecated and removed OctoPrint Python symbols."""

from __future__ import annotations

from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.formatting import format_summary, format_total
from octoscanner.generator.processors.python.symbol_refs import ref_earliest_since_map
from octoscanner.generator.rules.registry import RuleFile

from .breaking import generate_removal_rules
from .deprecation import generate_deprecation_rules
from .removal_detection import find_removals

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


class PythonSymbolsDeprecationProcessor(PipelineStep):
    """Pipeline processor that generates rules for deprecated Python symbols."""

    title = "Generating python deprecation rules"

    @override
    def run(self, state: PipelineState) -> list[str]:
        output_lines = []

        collector = state.collector(
            RuleFile.python_symbols_deprecation,
            other_rules=state.rules[RuleFile.python_symbols_breaking],
        )

        for version in state.versions:
            analysis = state.python_analysis_results[version]
            generate_deprecation_rules(analysis.deprecations, collector, analysis.class_hierarchy)
            output_lines.append(format_summary(version, *collector.take_counts(), "no deprecations found"))

        output_lines.append("  ---")
        output_lines.append(format_total(collector))

        return output_lines


class PythonSymbolsBreakingProcessor(PipelineStep):
    """Pipeline processor that generates rules for removed Python symbols."""

    title = "Generating python symbol breaking rules"

    @override
    def run(self, state: PipelineState) -> list[str]:
        output_lines = []

        collector = state.collector(RuleFile.python_symbols_breaking)

        for v_old, v_new in pairwise(state.versions):
            removals = find_removals(
                v_old,
                state.python_analysis_results[v_old].griffe_module,
                v_new,
                state.python_analysis_results[v_new].griffe_module,
            )
            generate_removal_rules(
                removals=removals,
                collector=collector,
                class_hierarchy=state.python_analysis_results[v_new].class_hierarchy,
                deprecated_refs_since_map=ref_earliest_since_map(state.python_analysis_results[v_old].deprecations),
            )
            output_lines.append(format_summary(f"{v_old} -> {v_new}", *collector.take_counts(), "no removals"))

        output_lines.append("  ---")
        output_lines.append(format_total(collector))

        return output_lines
