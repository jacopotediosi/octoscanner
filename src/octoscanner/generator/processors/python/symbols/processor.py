"""Generate Semgrep rules for deprecated and removed OctoPrint Python symbols."""

from __future__ import annotations

from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.python.symbol_refs import ref_earliest_since_map
from octoscanner.generator.rules.registry import RuleFile

from .breaking import generate_removal_rules
from .deprecation import generate_deprecation_rules
from .removal_detection import find_removals

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState


class PythonSymbolsDeprecationProcessor(PipelineStep):
    """Pipeline processor that generates rules for deprecated Python symbols."""

    title = "Python symbols processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(
            RuleFile.python_symbols_deprecation,
            other_rules=state.rules[RuleFile.python_symbols_breaking],
        )

        rows = []
        for version in state.versions:
            analysis = state.python_analysis_results[version]
            generate_deprecation_rules(analysis.deprecations, collector, analysis.class_hierarchy)
            rows.append(RuleGenerationRow(version, len(analysis.deprecations), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "deprecations"),
                collector,
                rows,
                label_header="Version",
                found_header="Deprecations found",
                skip_reasons="deprecations of symbols that can't be matched",
            ),
        ]


class PythonSymbolsBreakingProcessor(PipelineStep):
    """Pipeline processor that generates rules for removed Python symbols."""

    title = "Python symbols processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.python_symbols_breaking)

        rows = []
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
            rows.append(RuleGenerationRow(f"{v_old} → {v_new}", len(removals), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "removals"),
                collector,
                rows,
                label_header="Versions",
                found_header="Removals found",
                skip_reasons=(
                    "removals of a member also removed from a base class, of members of removed classes "
                    "without known receivers, and of symbols that can't be matched"
                ),
            ),
        ]
