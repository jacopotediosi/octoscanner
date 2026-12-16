"""Normalization of generated Semgrep rules.

The following cleanup passes are applied in order:

1. **Superseded deprecations**: remove deprecation rules for symbols that
   were later fully removed (a breaking rule replaces the deprecation).
2. **Stale deprecations**: remove deprecation rules for symbols that exist
   in the latest OctoPrint version but are no longer marked as deprecated.
   This handles cases where deprecations were reverted in a later version.
3. **Superseded signature change rules**: remove signature change rules for
   members that were later fully removed (a breaking rule already covers
   any use of them).
4. **Restated signature change rules**: rebuild signature change rules for the
   latest OctoPrint version, which may have undone a breakage (e.g. by
   reintroducing a removed keyword parameter) or changed how it affects calls.
   Rules whose breakage was undone, or whose member may be defined differently
   at run time, are removed.
5. **Duplicate signature change rules**: among signature change rules matching the
   same code, keep only one.
6. **Promoted settings deprecations**: when the compat overlay that kept a
   deprecated settings path reachable disappears in a later OctoPrint
   version, promote the deprecation rule to a breaking rule.
7. **Superseded settings**: remove settings breaking rules whose path is
   covered by a more general ancestor rule (e.g. ``serial.capabilities.foo``
   is redundant if ``serial`` is already covered).
8. **Superseded Python compatibility**: keep only the Python compatibility
   rule for the highest minimum Python version required.
9. **Stale control property deprecations**: remove control property
   deprecation rules for plugin control properties that the latest OctoPrint
   version no longer reads (a breaking rule replaces the deprecation) or reads
   without declaring them deprecated.
10. **Restored control properties**: remove control property breaking rules for
    plugin control properties that the latest OctoPrint version reads again.
11. **Restored hooks**: remove hook breaking rules for plugin hooks that the
    latest OctoPrint version calls again without declaring them obsolete.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.pipeline_step import PipelineStep

from .python.compatibility.normalization import drop_superseded_python_compatibility_breaking_rules
from .python.control_properties.normalization import (
    drop_stale_python_control_properties_breaking_rules,
    drop_stale_python_control_properties_deprecation_rules,
)
from .python.hooks.normalization import drop_stale_python_hooks_breaking_rules
from .python.settings.normalization import (
    drop_superseded_python_settings_breaking_rules,
    promote_python_settings_deprecation_rules,
)
from .python.signatures.normalization import (
    drop_duplicate_python_signatures_breaking_rules,
    drop_superseded_python_signatures_breaking_rules,
    restate_python_signatures_breaking_rules,
)
from .python.symbols.normalization import (
    drop_stale_python_symbols_deprecation_rules,
    drop_superseded_python_symbols_deprecation_rules,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from octoscanner.generator.pipeline_state import PipelineState

NORMALIZATION_PASSES: list[Callable[[PipelineState], list[str]]] = [
    drop_superseded_python_symbols_deprecation_rules,
    drop_stale_python_symbols_deprecation_rules,
    drop_superseded_python_signatures_breaking_rules,
    restate_python_signatures_breaking_rules,
    drop_duplicate_python_signatures_breaking_rules,
    promote_python_settings_deprecation_rules,
    drop_superseded_python_settings_breaking_rules,
    drop_superseded_python_compatibility_breaking_rules,
    drop_stale_python_control_properties_deprecation_rules,
    drop_stale_python_control_properties_breaking_rules,
    drop_stale_python_hooks_breaking_rules,
]
"""Normalization passes, in the order they must run."""


class NormalizationProcessor(PipelineStep):
    """Pipeline processor that normalizes the generated Python rules."""

    title = "Python rules normalization"

    @override
    def run(self, state: PipelineState) -> list[str]:
        return [line for normalization_pass in NORMALIZATION_PASSES for line in normalization_pass(state)]
