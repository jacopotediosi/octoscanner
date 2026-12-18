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

from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.rules.registry import RuleFile

from .detection import find_signature_breakages
from .restatement import restate_signature_breakage
from .rule_builder import generate_rules

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState


class PythonSignaturesProcessor(PipelineStep):
    """Pipeline processor that generates rules for members whose calls or accesses broke between OctoPrint versions."""

    title = "Python signatures processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.python_signatures_breaking)
        latest_analysis = state.latest_python_analysis_result

        rows = []
        for v_old, v_new in pairwise(state.versions):
            old_analysis = state.python_analysis_results[v_old]
            new_analysis = state.python_analysis_results[v_new]

            found_breakages = find_signature_breakages(v_new, old_analysis, new_analysis)
            restated_breakages = (
                restate_signature_breakage(breakage, old_analysis, latest_analysis) for breakage in found_breakages
            )
            breakages = [breakage for breakage in restated_breakages if breakage is not None]

            generate_rules(
                breakages=breakages,
                collector=collector,
                class_hierarchy=new_analysis.class_hierarchy,
            )
            rows.append(RuleGenerationRow(f"{v_old} → {v_new}", len(found_breakages), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "signature changes"),
                collector,
                rows,
                label_header="Versions",
                found_header="Signature changes found",
                skip_reasons=(
                    f"changes undone by {state.latest_version}, changes of a member also changed in a base class, "
                    "and changes of members that can't be matched"
                ),
            ),
        ]
