"""Normalization of generated Semgrep rules.

The following cleanup passes are applied in order:

1. **Stale Python symbols**: drop breaking rules for Python symbols that the
   latest OctoPrint version may define again.
2. **Superseded Python symbol deprecations**: drop deprecation rules for Python
   symbols that were later fully removed (a breaking rule replaces the
   deprecation).
3. **Stale Python symbol deprecations**: drop deprecation rules for Python
   symbols that exist in the latest OctoPrint version but are no longer marked
   as deprecated. This handles cases where deprecations were reverted in a
   later version.
4. **Superseded Python signature changes**: drop signature change rules for
   Python members that were later fully removed (a breaking rule already covers
   any use of them).
5. **Restated Python signature changes**: rebuild signature change rules for
   Python members against the latest OctoPrint version, which may have undone a
   breakage (e.g. by reintroducing a removed keyword parameter) or changed how
   it affects calls. Rules whose breakage was undone, or whose member may be
   defined differently at run time, are dropped.
6. **Duplicate Python signature changes**: among signature change rules for
   Python members matching the same code, keep only one.
7. **Promoted Python settings deprecations**: when the compat overlay that kept
   a deprecated settings path reachable disappears in a later OctoPrint
   version, promote the deprecation rule to a breaking rule.
8. **Stale Python settings**: drop settings breaking rules for settings paths
   that the latest OctoPrint version has again.
9. **Superseded Python settings**: drop settings breaking rules whose path is
   covered by a more general ancestor rule (e.g. ``serial.capabilities.foo``
   is redundant if ``serial`` is already covered).
10. **Superseded Python compatibility**: keep only the Python compatibility
    rule for the highest minimum Python version required.
11. **Stale Python control property deprecations**: drop control property
    deprecation rules for plugin control properties that the latest OctoPrint
    version no longer reads (a breaking rule replaces the deprecation) or reads
    without declaring them deprecated.
12. **Stale Python control properties**: drop control property breaking rules
    for plugin control properties that the latest OctoPrint version reads again.
13. **Stale Python hooks**: drop hook breaking rules for plugin hooks that the
    latest OctoPrint version supports again without declaring them obsolete,
    and for keyword arguments it no longer passes to the handlers of a hook
    (or whose hook it no longer supports).
14. **Stale JS symbols**: drop breaking rules for JavaScript symbols that the
    latest OctoPrint version may define again.
15. **Superseded JS symbol deprecations**: drop deprecation rules for
    JavaScript symbols, or for their call forms, that were later removed (a
    breaking rule replaces the deprecation).
16. **Stale JS symbol deprecations**: drop deprecation rules for JavaScript
    symbols, or for their call forms, that the latest OctoPrint version no
    longer has or no longer declares deprecated.
17. **Stale JS signature changes**: drop signature change rules for JavaScript
    functions that the latest OctoPrint version no longer defines or defines
    with another signature.
18. **Stale JS callbacks**: drop breaking rules for viewmodel callbacks that
    the latest OctoPrint version calls again.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.output import (
    StepTable,
    count_cell,
    count_column,
    missing_cell,
    rule_origin_cell,
    text_column,
)
from octoscanner.generator.pipeline_step import PipelineStep

from .js.callbacks.normalization import drop_stale_js_callbacks_breaking_rules
from .js.signatures.normalization import drop_stale_js_signatures_breaking_rules
from .js.symbols.normalization import (
    drop_stale_js_symbols_breaking_rules,
    drop_stale_js_symbols_deprecation_rules,
    drop_superseded_js_symbols_deprecation_rules,
)
from .python.compatibility.normalization import drop_superseded_python_compatibility_breaking_rules
from .python.control_properties.normalization import (
    drop_stale_python_control_properties_breaking_rules,
    drop_stale_python_control_properties_deprecation_rules,
)
from .python.hooks.normalization import drop_stale_python_hooks_breaking_rules
from .python.settings.normalization import (
    drop_stale_python_settings_breaking_rules,
    drop_superseded_python_settings_breaking_rules,
    promote_python_settings_deprecation_rules,
)
from .python.signatures.normalization import (
    drop_duplicate_python_signatures_breaking_rules,
    drop_superseded_python_signatures_breaking_rules,
    restate_python_signatures_breaking_rules,
)
from .python.symbols.normalization import (
    drop_stale_python_symbols_breaking_rules,
    drop_stale_python_symbols_deprecation_rules,
    drop_superseded_python_symbols_deprecation_rules,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState

    from .models import NormalizationPassResult

NORMALIZATION_PASSES: list[Callable[[PipelineState], NormalizationPassResult]] = [
    drop_stale_python_symbols_breaking_rules,
    drop_superseded_python_symbols_deprecation_rules,
    drop_stale_python_symbols_deprecation_rules,
    drop_superseded_python_signatures_breaking_rules,
    restate_python_signatures_breaking_rules,
    drop_duplicate_python_signatures_breaking_rules,
    promote_python_settings_deprecation_rules,
    drop_stale_python_settings_breaking_rules,
    drop_superseded_python_settings_breaking_rules,
    drop_superseded_python_compatibility_breaking_rules,
    drop_stale_python_control_properties_deprecation_rules,
    drop_stale_python_control_properties_breaking_rules,
    drop_stale_python_hooks_breaking_rules,
    drop_stale_js_symbols_breaking_rules,
    drop_superseded_js_symbols_deprecation_rules,
    drop_stale_js_symbols_deprecation_rules,
    drop_stale_js_signatures_breaking_rules,
    drop_stale_js_callbacks_breaking_rules,
]
"""Normalization passes, in the order they must run."""


def _details_table(number: int, result: NormalizationPassResult, state: PipelineState) -> StepTable:
    """Create the table of the rules a normalization pass reworked.

    Args:
        number (int): Number of the pass, in the order the passes run.
        result (NormalizationPassResult): What the pass did.
        state (PipelineState): Shared pipeline state.

    Returns:
        StepTable: The table, with a row for each rule the pass reworked.

    """
    table = StepTable(
        f"Details of pass #{number} · {result.title}",
        text_column("Ref", ratio=3),
        text_column("Rule"),
        text_column("Outcome", no_wrap=True),
        text_column("Superseded by", no_wrap=True),
    )
    for reworked_rule in result.reworked_rules:
        loaded = state.is_loaded_from_file(reworked_rule.rule_file, reworked_rule.rule_id)
        table.add_row(
            reworked_rule.ref,
            rule_origin_cell(reworked_rule.rule_id, loaded=loaded),
            reworked_rule.rework.value,
            reworked_rule.superseded_by or missing_cell(),
        )
    return table


class NormalizationProcessor(PipelineStep):
    """Pipeline processor that normalizes the generated rules."""

    title = "Normalization"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        results = [normalization_pass(state) for normalization_pass in NORMALIZATION_PASSES]

        summary_table = StepTable(
            "Summary of the passes, in the order they run",
            text_column("#", no_wrap=True),
            text_column("Pass", ratio=1),
            count_column("Rules affected"),
        )
        for number, result in enumerate(results, start=1):
            summary_table.add_row(str(number), result.title, count_cell(len(result.reworked_rules)))

        return [
            summary_table,
            *(
                _details_table(number, result, state)
                for number, result in enumerate(results, start=1)
                if result.reworked_rules
            ),
        ]
