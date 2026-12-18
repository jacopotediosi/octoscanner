"""Generate Semgrep rules for plugin hooks that OctoPrint no longer supports."""

from __future__ import annotations

from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.rules.builder import build_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState

_FNMATCH_SPECIAL_CHARACTERS = "*?["


def _make_rule(rule_id: str, hook: str, since: str, *, obsolete: bool) -> dict:
    """Create a Semgrep rule for a plugin hook that an OctoPrint version no longer supports.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"BRK-PY-HOOK-0001"``).
        hook (str): Name of the plugin hook.
        since (str): OctoPrint version that stopped supporting the plugin hook.
        obsolete (bool): Whether OctoPrint declares the plugin hook
            obsolete, rather than just no longer calling its handlers.

    Returns:
        dict: Semgrep rule dict flagging plugins that register a handler for
            ``hook``.

    Raises:
        ValueError: If ``hook`` is an :func:`fnmatch.fnmatch` pattern rather than
            a hook name.

    """
    if any(character in hook for character in _FNMATCH_SPECIAL_CHARACTERS):
        msg = f"Cannot build a rule for the hook pattern `{hook}`. Manual intervention required."
        raise ValueError(msg)

    if obsolete:
        message = (
            f"OctoPrint {since} declares the `{hook}` hook obsolete and refuses to enable plugins that implement it."
        )
    else:
        message = (
            f"OctoPrint {since} no longer supports the `{hook}` hook, so the plugin's handler for it is never called."
        )

    return build_rule(
        RuleFile.python_hooks_breaking,
        rule_id=rule_id,
        ref=hook,
        message=message,
        pattern_body={"pattern": f'"{hook}"'},
        metadata={
            "since": since,
            "suggestion": (
                f"Remove the handler for the `{hook}` hook, moving its logic to the hook replacing it, if any."
            ),
        },
        languages=["python"],
    )


class PythonHooksProcessor(PipelineStep):
    """Pipeline processor that generates rules for plugin hooks OctoPrint no longer supports."""

    title = "Python hooks processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.python_hooks_breaking)

        oldest_version = state.versions[0]
        changes = [
            (oldest_version, oldest_version, state.python_analysis_results[oldest_version].obsolete_hooks, set()),
        ]
        for v_old, v_new in pairwise(state.versions):
            old_analysis = state.python_analysis_results[v_old]
            new_analysis = state.python_analysis_results[v_new]
            changes.append(
                (
                    f"{v_old} → {v_new}",
                    v_new,
                    new_analysis.obsolete_hooks - old_analysis.obsolete_hooks,
                    old_analysis.supported_hooks - new_analysis.supported_hooks,
                ),
            )

        rows = []
        for label, since, obsolete_hooks, removed_hooks in changes:
            hooks = [(hook, True) for hook in sorted(obsolete_hooks)]
            hooks += [(hook, False) for hook in sorted(removed_hooks)]
            for hook, obsolete in hooks:
                collector.add(_make_rule(collector.next_id, hook, since, obsolete=obsolete))
            rows.append(RuleGenerationRow(label, len(hooks), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "removals"),
                collector,
                rows,
                label_header="Versions",
                found_header="Removals found",
            ),
        ]
