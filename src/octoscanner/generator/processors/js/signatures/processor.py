"""Generate Semgrep rules for OctoPrint JavaScript functions whose way of being called broke between versions.

For every function present in two consecutive OctoPrint versions, calls written
for the older version are checked against the newer one. The calls to each
function found are then checked against the latest OctoPrint version, which may
have undone or changed the breakage.
"""

from __future__ import annotations

from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.js.receivers import viewmodel_receivers
from octoscanner.generator.rules.registry import RuleFile

from .detection import find_signature_breakages
from .rule_builder import make_rule

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState


class JSSignaturesProcessor(PipelineStep):
    """Pipeline processor that generates rules for JavaScript functions whose calls broke between OctoPrint versions."""

    title = "JS signatures processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.js_signatures_breaking)
        latest_analysis = state.latest_js_analysis_result

        rows = []
        for v_old, v_new in pairwise(state.versions):
            old_analysis = state.js_analysis_results[v_old]
            found_breakages = find_signature_breakages(v_new, old_analysis, state.js_analysis_results[v_new])

            # Describe how the calls to each function found break against the latest version
            refs = {breakage.symbol.ref for breakage in found_breakages}
            for breakage in find_signature_breakages(v_new, old_analysis, latest_analysis):
                if breakage.symbol.ref not in refs:
                    continue
                rule = make_rule(collector.next_id, breakage, viewmodel_receivers(breakage.symbol, state))
                if rule is not None:
                    collector.add(rule)

            counts = collector.take_counts()
            rows.append(RuleGenerationRow(f"{v_old} → {v_new}", max(len(found_breakages), counts.total), counts))

        return [
            rule_generation_table(
                step_title(self.title, "signature changes"),
                collector,
                rows,
                label_header="Versions",
                found_header="Signature changes found",
                skip_reasons=f"changes undone by {state.latest_version}, and changes that can't be matched",
            ),
        ]
