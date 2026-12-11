"""Generate Semgrep rules for plugin hooks that OctoPrint no longer supports."""

from __future__ import annotations

from itertools import pairwise

from typing_extensions import override

from octoscanner.generator.models import PipelineState, RuleFile
from octoscanner.generator.rules import build_rule, next_rule_id, pattern_sig_from_rule

from .base import Processor, format_summary

_FNMATCH_SPECIAL_CHARACTERS = "*?["


def make_rule(rule_id: str, hook: str, since: str, *, obsolete: bool) -> dict:
    """Create a Semgrep rule for a plugin hook that an OctoPrint version no longer supports.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"PY-HOOK-REM-0001"``).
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

    rule_file = RuleFile.python_hooks_removal
    return build_rule(
        rule_id=rule_id,
        ref=hook,
        message=message,
        pattern_body={"pattern": f'"{hook}"'},
        metadata={
            "type": rule_file.value.rules_type,
            "since": since,
            "suggestion": (
                f"Remove the handler for the `{hook}` hook, moving its logic to the hook replacing it, if any."
            ),
        },
        severity=rule_file.value.severity,
        languages=["python"],
    )


class PythonHooksRemovalProcessor(Processor):
    """Pipeline processor that generates rules for plugin hooks OctoPrint no longer supports."""

    title = "Generating python hook removal rules"

    @override
    def run(self, state: PipelineState) -> list[str]:
        output_lines = []

        rule_file = RuleFile.python_hooks_removal
        hook_rules = state.rules[rule_file]
        existing_patterns = {pattern_sig_from_rule(r) for r in hook_rules}
        next_id = next_rule_id(hook_rules, rule_file.value.id_prefix)

        oldest_version = state.versions[0]
        changes = [
            (oldest_version, oldest_version, state.python_analysis_results[oldest_version].obsolete_hooks, set()),
        ]
        for v_old, v_new in pairwise(state.versions):
            old_analysis = state.python_analysis_results[v_old]
            new_analysis = state.python_analysis_results[v_new]
            changes.append(
                (
                    f"{v_old} -> {v_new}",
                    v_new,
                    new_analysis.obsolete_hooks - old_analysis.obsolete_hooks,
                    old_analysis.supported_hooks - new_analysis.supported_hooks,
                ),
            )

        total_new = 0
        for label, since, obsolete_hooks, removed_hooks in changes:
            new_count, unchanged_count = 0, 0
            hooks = [(hook, True) for hook in sorted(obsolete_hooks)]
            hooks += [(hook, False) for hook in sorted(removed_hooks)]
            for hook, obsolete in hooks:
                rule = make_rule(f"{rule_file.value.id_prefix}-{next_id:04d}", hook, since, obsolete=obsolete)
                sig = pattern_sig_from_rule(rule)
                if sig in existing_patterns:
                    unchanged_count += 1
                    continue
                existing_patterns.add(sig)
                hook_rules.append(rule)
                next_id += 1
                new_count += 1
            total_new += new_count
            output_lines.append(format_summary(label, new_count, unchanged_count, "no hook removals"))

        output_lines.append("  ---")
        output_lines.append(f"  Total: {total_new} new ({len(hook_rules)} total)")

        return output_lines
