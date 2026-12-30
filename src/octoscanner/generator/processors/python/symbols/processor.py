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
from .removal_detection import find_removals, possibly_defined_refs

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
        analyses = state.python_analysis_results

        # Find the removals of each pair of versions, and the last version that removed each symbol
        removals_by_version = {
            v_new: find_removals(v_old, analyses[v_old].griffe_module, v_new, analyses[v_new].griffe_module)
            for v_old, v_new in pairwise(state.versions)
        }
        last_removal_version_by_ref = {
            removal.symbol.ref: version for version, removals in removals_by_version.items() for removal in removals
        }

        # Leave out the symbols that a later version defines again
        defined_refs = possibly_defined_refs(
            last_removal_version_by_ref,
            state.latest_python_analysis_result.griffe_module,
        )
        removed_refs = last_removal_version_by_ref.keys() - defined_refs

        rows = []
        for v_old, v_new in pairwise(state.versions):
            found_removals = removals_by_version[v_new]

            # Skip the symbols that a later version defines again
            removals = [
                removal
                for removal in found_removals
                if last_removal_version_by_ref[removal.symbol.ref] == v_new and removal.symbol.ref in removed_refs
            ]

            generate_removal_rules(
                removals=removals,
                collector=collector,
                class_hierarchy=analyses[v_new].class_hierarchy,
                deprecated_refs_since_map=ref_earliest_since_map(analyses[v_old].deprecations),
            )
            rows.append(RuleGenerationRow(f"{v_old} → {v_new}", len(found_removals), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "removals"),
                collector,
                rows,
                label_header="Versions",
                found_header="Removals found",
                skip_reasons=(
                    "removals undone by a later version, of a member also removed from a base class, of members of "
                    "removed classes without known receivers, and of symbols that can't be matched"
                ),
            ),
        ]
