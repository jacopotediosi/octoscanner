"""Generate Semgrep rules for OctoPrint members whose way of being called or accessed broke between versions.

For every member present in two consecutive OctoPrint versions, code written
against the older version is checked against the newer one, detecting the
breakages listed in :class:`SignatureBreakageKind`. Each breakage is then restated
for the latest OctoPrint version, which may have undone or changed it.
"""

from __future__ import annotations

from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.formatting import format_summary, format_total
from octoscanner.generator.rules.registry import RuleFile

from .detection import find_signature_breakages
from .restatement import restate_signature_breakage
from .rule_builder import generate_rules

if TYPE_CHECKING:
    from octoscanner.generator.pipeline_state import PipelineState


class PythonSignaturesProcessor(PipelineStep):
    """Pipeline processor that generates rules for members whose calls or accesses broke between OctoPrint versions."""

    title = "Generating python signature change rules"

    @override
    def run(self, state: PipelineState) -> list[str]:
        output_lines = []

        collector = state.collector(RuleFile.python_signatures_breaking)
        latest_results = state.latest_python_analysis_result

        for v_old, v_new in pairwise(state.versions):
            old_results = state.python_analysis_results[v_old]
            new_results = state.python_analysis_results[v_new]

            breakages = [
                restated_breakage
                for breakage in find_signature_breakages(v_new, old_results, new_results)
                if (restated_breakage := restate_signature_breakage(breakage, old_results, latest_results)) is not None
            ]

            generate_rules(
                breakages=breakages,
                collector=collector,
                class_hierarchy=new_results.class_hierarchy,
            )
            output_lines.append(
                format_summary(f"{v_old} -> {v_new}", *collector.take_counts(), "no signature changes"),
            )

        output_lines.append("  ---")
        output_lines.append(format_total(collector))

        return output_lines
