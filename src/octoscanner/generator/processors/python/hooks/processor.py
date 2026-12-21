"""Generate Semgrep rules for plugin hooks OctoPrint no longer supports, or whose handlers get new arguments."""

from __future__ import annotations

import re
from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.python.semgrep_utils import module_with_quoted_string_regex
from octoscanner.generator.rules.builder import build_rule
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.regex import verbose_regex
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.analyzers.python.models import PythonAnalysisResult
    from octoscanner.generator.pipeline_state import PipelineState
    from octoscanner.generator.rules.collector import RuleCollector

_FNMATCH_SPECIAL_CHARACTERS = "*?["

_UNEXPECTED_KEYWORD_REF = re.compile(r"(?P<hook>[^()]+)\((?P<keyword>\w+)=\)")
"""Regex of the ref of a rule for hook handlers not expecting a keyword argument, e.g. ``octoprint.x(name=)``."""

_DOCS_URL = "https://docs.octoprint.org/en/dev/plugins/hooks.html#sec-plugins-hooks-available"
"""URL of OctoPrint's documentation of the plugin hooks."""


# ---------------------------------------------------------------------------
# Unsupported hooks
# ---------------------------------------------------------------------------


def _make_unsupported_hook_rule(rule_id: str, hook: str, since: str, *, obsolete: bool) -> dict:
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


def _generate_unsupported_hook_rules(state: PipelineState, collector: RuleCollector) -> list[RuleGenerationRow]:
    """Add a breaking rule for each plugin hook that an OctoPrint version declares obsolete or no longer supports.

    Args:
        state (PipelineState): Shared pipeline state.
        collector (RuleCollector): Collector to add the rules to.

    Returns:
        list[RuleGenerationRow]: For the oldest OctoPrint version and each pair of
            consecutive ones, the plugin hooks declared obsolete or no longer
            supported for the first time and the rules offered for them.

    """
    analyses = state.python_analysis_results
    oldest_version = state.versions[0]

    # Hooks already obsolete in the oldest version, then those each version declares obsolete or no longer supports
    changes = [(oldest_version, oldest_version, analyses[oldest_version].obsolete_hooks, set())]
    for v_old, v_new in pairwise(state.versions):
        obsolete_hooks = analyses[v_new].obsolete_hooks - analyses[v_old].obsolete_hooks
        removed_hooks = analyses[v_old].supported_hooks - analyses[v_new].supported_hooks
        changes.append((f"{v_old} → {v_new}", v_new, obsolete_hooks, removed_hooks))

    # Add a rule for each of them
    rows = []
    for label, since, obsolete_hooks, removed_hooks in changes:
        hooks = [(hook, True) for hook in sorted(obsolete_hooks)]
        hooks += [(hook, False) for hook in sorted(removed_hooks)]
        for hook, obsolete in hooks:
            collector.add(_make_unsupported_hook_rule(collector.next_id, hook, since, obsolete=obsolete))
        rows.append(RuleGenerationRow(label, len(hooks), collector.take_counts()))

    return rows


# ---------------------------------------------------------------------------
# Unexpected keyword arguments
# ---------------------------------------------------------------------------


def unexpected_keyword_from_rule(rule: dict) -> tuple[str, str] | None:
    """Return the hook and the keyword argument of a rule for hook handlers not expecting a keyword argument.

    Args:
        rule (dict): Rule of the hook rule file.

    Returns:
        tuple[str, str] | None: Name of the plugin hook and of the keyword
            argument, or ``None`` for a rule for a hook.

    Examples:
        >>> unexpected_keyword_from_rule({"metadata": {"_ref": "octoprint.comm.protocol.action(name=)"}})
        ('octoprint.comm.protocol.action', 'name')
        >>> unexpected_keyword_from_rule({"metadata": {"_ref": "octoprint.comm.protocol.gcode"}}) is None
        True

    """
    match = _UNEXPECTED_KEYWORD_REF.fullmatch(ref_from_rule(rule))
    if match is None:
        return None
    return match["hook"], match["keyword"]


def _hook_handler_keywords(analysis: PythonAnalysisResult) -> set[tuple[str, str]]:
    """Return the keyword arguments an OctoPrint version passes to the handlers of each hook.

    Args:
        analysis (PythonAnalysisResult): Python analysis of the OctoPrint version.

    Returns:
        set[tuple[str, str]]: ``(hook, keyword)`` pairs.

    """
    return {(hook, keyword) for hook, keywords in analysis.hook_handler_keywords.items() for keyword in keywords}


def _unexpected_keyword_regexes(hook: str, keyword: str) -> list[str]:
    r"""Return regexes matching the handlers of a hook that can't receive a keyword argument.

    Args:
        hook (str): Name of the plugin hook.
        keyword (str): Name of the keyword argument.

    Returns:
        list[str]: PCRE regexes, one for the handlers defined before their
            registration and one for those defined after it.

    Examples:
        >>> before, after = _unexpected_keyword_regexes("octoprint.comm.protocol.action", "name")
        >>> print(after.splitlines()[3])
        ["'] octoprint\.comm\.protocol\.action ["'] \s*+ (?: : | \] \s*+ = ) \s*+ \(?+ \s*+ (?: \w++ \. )*+ ...

    """
    hook_pattern = re.escape(hook)
    keyword_pattern = re.escape(keyword)
    header = [
        ("(?mx)", "m: `^` at each line, x: ignore spaces and `#` comments"),
        (r"(?(DEFINE) (?<parens> \( (?: [^()]++ | \( [^()]*+ \) )*+ \) ) )", "parentheses, up to two levels deep"),
    ]
    without_keyword = (
        rf"(?! (?: [^()] | (?&parens) )*? (?: \*\* \s*+ \w | (?<! [\w.*] ) {keyword_pattern} \s*+ [=:,)] ) )",
        f"without `**kwargs` or a `{keyword}` parameter",
    )
    registration = (
        rf"""["'] {hook_pattern} ["'] \s*+ (?: : | \] \s*+ = ) \s*+ \(?+ \s*+ (?: \w++ \. )*+""",
        f"registered as a handler of `{hook}`, possibly with an order",
    )
    defined_before = verbose_regex(
        [
            *header,
            (r"^ [ \t]*+ (?: async \s++ )?+ def \s++ (?<name> \w++ ) \s*+ \(", "a function or a method"),
            without_keyword,
            (r"""(?= (?: ["'] [^"'\#]*+ | \# [^\n]*+ | [^"'\#]++ )*?""", "later, skipping comments,"),
            (f"    {registration[0]}", registration[1]),
            (r"    \k<name> \b (?! \s*+ \( ) )", None),
        ],
    )
    defined_after = verbose_regex(
        [
            *header,
            (r"(?: ^ | \G ) [^\#\n]*?", "at the start of a line or after the previous handler,"),
            registration,
            (r"\K (?<name> \w++ ) \b (?! \s*+ \( )", "the handler (the finding starts here)"),
            (r"(?= (?: [^\n]*+ \n )*? [ \t]*+ (?: async \s++ )?+ def \s++ \k<name> \s*+ \(", "defined later"),
            (f"    {without_keyword[0]} )", without_keyword[1]),
        ],
    )
    return [defined_before, defined_after]


def _make_unexpected_keyword_rule(rule_id: str, hook: str, keyword: str, since: str) -> dict:
    """Create a Semgrep rule for the handlers of a hook not expecting a keyword argument that OctoPrint passes them.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"BRK-PY-HOOK-0001"``).
        hook (str): Name of the plugin hook.
        keyword (str): Name of the keyword argument.
        since (str): OctoPrint version that started passing the keyword argument.

    Returns:
        dict: Semgrep rule dict flagging the handlers of ``hook`` that can't
            receive ``keyword``.

    """
    return build_rule(
        RuleFile.python_hooks_breaking,
        rule_id=rule_id,
        ref=f"{hook}({keyword}=)",
        message=(
            f"Since OctoPrint {since}, the handlers of the `{hook}` hook receive the `{keyword}` keyword argument, "
            "which this handler doesn't accept, so it fails every time OctoPrint calls it."
        ),
        pattern_body={
            "patterns": [
                {"pattern-regex": module_with_quoted_string_regex(hook)},
                {"pattern-either": [{"pattern-regex": regex} for regex in _unexpected_keyword_regexes(hook, keyword)]},
            ],
        },
        metadata={
            "since": since,
            "suggestion": (
                "Add `**kwargs` at the end of the handler's parameters, together with `*args` if missing, as "
                f"OctoPrint's documentation asks for every hook handler. See {_DOCS_URL}."
            ),
        },
        languages=["generic"],
        paths={"include": ["*.py"]},
    )


def _generate_unexpected_keyword_rules(state: PipelineState, collector: RuleCollector) -> list[RuleGenerationRow]:
    """Add a breaking rule for each keyword argument that an OctoPrint version starts passing to the handlers of a hook.

    Args:
        state (PipelineState): Shared pipeline state.
        collector (RuleCollector): Collector to add the rules to.

    Returns:
        list[RuleGenerationRow]: For the oldest OctoPrint version and each pair of
            consecutive ones, the keyword arguments passed to the handlers of a
            hook for the first time and the rules offered for them.

    """
    analyses = state.python_analysis_results
    oldest_version = state.versions[0]

    # Keyword arguments already passed in the oldest version, then those each version starts passing
    changes = [(oldest_version, oldest_version, _hook_handler_keywords(analyses[oldest_version]))]
    for v_old, v_new in pairwise(state.versions):
        new_keywords = _hook_handler_keywords(analyses[v_new]) - _hook_handler_keywords(analyses[v_old])
        changes.append((f"{v_old} → {v_new}", v_new, new_keywords))

    # Add a rule for each of them
    rows = []
    for label, since, hook_keywords in changes:
        for hook, keyword in sorted(hook_keywords):
            collector.add(_make_unexpected_keyword_rule(collector.next_id, hook, keyword, since))
        rows.append(RuleGenerationRow(label, len(hook_keywords), collector.take_counts()))

    return rows


class PythonHooksProcessor(PipelineStep):
    """Pipeline processor that generates rules for hooks OctoPrint no longer supports or passes new arguments to."""

    title = "Python hooks processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.python_hooks_breaking)
        unsupported_hook_rows = _generate_unsupported_hook_rules(state, collector)
        unexpected_keyword_rows = _generate_unexpected_keyword_rules(state, collector)

        return [
            rule_generation_table(
                step_title(self.title, "removals"),
                collector,
                unsupported_hook_rows,
                label_header="Versions",
                found_header="Removals found",
            ),
            rule_generation_table(
                step_title(self.title, "keyword arguments"),
                collector,
                unexpected_keyword_rows,
                label_header="Versions",
                found_header="Keyword arguments found",
            ),
        ]
