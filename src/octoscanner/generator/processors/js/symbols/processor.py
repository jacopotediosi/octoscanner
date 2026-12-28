"""Generate Semgrep rules for deprecated symbols of OctoPrint's JavaScript code."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from packaging.version import Version
from typing_extensions import override

from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.js.receivers import viewmodel_receivers
from octoscanner.generator.rules.registry import RuleFile

from .deprecation import make_deprecation_rule

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.analyzers.js.models import JSDeprecation
    from octoscanner.generator.pipeline_state import PipelineState


def _deprecations_by_ref(state: PipelineState) -> dict[str, JSDeprecation]:
    """Return the deprecations found in the analyzed OctoPrint versions, by ref.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        dict[str, JSDeprecation]: Each deprecation, by ref, as found in the latest
            OctoPrint version that has it, with the earliest ``since`` that any
            version states for it.

    """
    # Keep the latest deprecation of each ref, with the earliest `since` seen so far
    deprecations = {}
    for version in state.versions:
        for deprecation in state.js_analysis_results[version].deprecations:
            earlier = deprecations.get(deprecation.ref)
            versions = [found.since for found in (earlier, deprecation) if found is not None and found.since]
            deprecations[deprecation.ref] = replace(deprecation, since=min(versions, key=Version, default=None))
    return deprecations


class JSSymbolsDeprecationProcessor(PipelineStep):
    """Pipeline processor that generates rules for OctoPrint's deprecated JavaScript symbols."""

    title = "JS symbols processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.js_symbols_deprecation)

        deprecations_by_ref = _deprecations_by_ref(state)

        # Create a rule for each deprecation of each version, from its latest form
        rows = []
        for version in state.versions:
            deprecations = state.js_analysis_results[version].deprecations
            for deprecation in deprecations:
                receivers = viewmodel_receivers(deprecation.symbol, state)
                rule = make_deprecation_rule(collector.next_id, deprecations_by_ref[deprecation.ref], receivers)
                if rule is not None:
                    collector.add(rule)
            rows.append(RuleGenerationRow(version, len(deprecations), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "deprecations"),
                collector,
                rows,
                label_header="Version",
                found_header="Deprecations found",
                skip_reasons="deprecations of call forms that can't be matched",
            ),
        ]
