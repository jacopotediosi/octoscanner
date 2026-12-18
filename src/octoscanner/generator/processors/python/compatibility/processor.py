"""Generate Semgrep rules for plugins that OctoPrint refuses to load on the Python versions it supports.

OctoPrint reads a plugin's ``__plugin_pythoncompat__`` from the plugin module's
AST before importing it, otherwise it assumes a default range.
It doesn't load plugins whose range excludes the running Python.

Each OctoPrint version that raises the minimum supported Python gets a rule
flagging plugins whose range, declared or default, is capped below the new minimum.
"""

from __future__ import annotations

import re
from itertools import pairwise
from typing import TYPE_CHECKING

from packaging.specifiers import SpecifierSet
from packaging.version import Version
from typing_extensions import override

from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.python.semgrep_utils import (
    FIRST_PLUGIN_CONTROL_PROPERTY_REGEX,
    module_with_top_level_string_assignment_regex,
)
from octoscanner.generator.rules.builder import build_rule, pattern_either
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.regex import integers_up_to_regex, verbose_regex
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState

_REF_PREFIX = "python>="


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _min_python(python_requires: str) -> Version:
    """Return the lowest Python version allowed by a PEP 440 specifier.

    Args:
        python_requires (str): Python versions as a PEP 440 specifier, with a
            ``>=`` lower bound.

    Returns:
        Version: Lowest Python version allowed by ``python_requires``.

    Raises:
        ValueError: If ``python_requires`` has no ``>=`` lower bound.

    Examples:
        >>> _min_python(">=3.9, <3.16")
        <Version('3.9')>

    """
    lower_bounds = [Version(spec.version) for spec in SpecifierSet(python_requires) if spec.operator == ">="]
    if not lower_bounds:
        msg = f"No `>=` lower bound in Python specifier `{python_requires}`. Manual intervention required."
        raise ValueError(msg)
    return max(lower_bounds)


def _pythoncompat_capped_below_regex(min_python: Version) -> str:
    """Return a regex matching top-level ``__plugin_pythoncompat__`` ranges capped below a Python version.

    A range is capped below ``min_python`` when one of its ``<``, ``<=``, ``==``
    or ``~=`` clauses excludes every version from ``min_python`` on.

    Args:
        min_python (Version): Python version, with at most major and minor
            components.

    Returns:
        str: PCRE extended-mode regex matching top-level ``__plugin_pythoncompat__``
            ranges capped below ``min_python``.

    Raises:
        ValueError: If ``min_python`` has a non-zero patch component or a zero
            major component.

    Examples:
        >>> regex = _pythoncompat_capped_below_regex(Version("3.11"))
        >>> bool(re.search(regex, '__plugin_pythoncompat__ = ">=3,<3.11"'))
        True
        >>> bool(re.search(regex, '__plugin_pythoncompat__ = ">=3,<3.12"'))
        False

    """
    major, minor, *rest = (*min_python.release, 0)
    if major == 0 or any(rest):
        msg = f"Cannot build a regex for Python versions below {min_python}. Manual intervention required."
        raise ValueError(msg)

    lower_majors = integers_up_to_regex(major - 1)
    lower_minors = integers_up_to_regex(minor - 1) if minor else None

    lines = [
        ("(?mx)", "m: `^` at each line, x: ignore spaces and `#` comments"),
        (r"""^ __plugin_pythoncompat__ \s* = \s* ["']""", 'a top-level `__plugin_pythoncompat__ = "`'),
        (r"""[^"'\n]*?""", "whose range has"),
        ("(?:", None),
        (r"    < \s* (?:", f"a `<` with a version up to {major}.{minor}"),
        (rf"        {lower_majors} (?: \.\d+ )*", f"  {major - 1}.x or older"),
    ]
    if lower_minors:
        lines += [
            (rf"      | {major} (?: \.{lower_minors} (?: \.\d+ )* )?", f"  {major} to {major}.{minor - 1}.x"),
            (rf"      | {major} \.{minor} (?: \.0+ )*", f"  {major}.{minor}"),
        ]
    else:
        lines.append((rf"      | {major} (?: \.0+ )*", f"  {major}"))
    lines += [
        ("    )", None),
        (r"  | (?: <= | == ) \s* (?:", f"or a `<=` or `==` with a version below {major}.{minor}"),
        (rf"        {lower_majors} (?: \.[\d*]+ )*", f"  {major - 1}.x or older"),
    ]
    if lower_minors:
        lines.append(
            (rf"      | {major} (?: \.{lower_minors} (?: \.[\d*]+ )* )?", f"  {major} to {major}.{minor - 1}.x"),
        )
    lines += [
        ("    )", None),
        (r"  | ~= \s* (?:", f"or a `~=` that stays below {major}.{minor}"),
        (rf"        {lower_majors} (?: \.\d+ )+", f"  {major - 1}.x or older"),
    ]
    if lower_minors:
        lines.append(
            (
                rf"      | {major} \.{lower_minors} (?: \.\d+ )+",
                f"  {major}.0.x to {major}.{minor - 1}.x (`~={major}.Y` allows up to {major + 1})",
            ),
        )
    lines += [
        ("    )", None),
        (")", None),
        (r"(?! [.\d] )", "(followed by no further version digits)"),
    ]
    return verbose_regex(lines)


# ---------------------------------------------------------------------------
# Rule generation
# ---------------------------------------------------------------------------


def min_python_from_rule(rule: dict) -> Version:
    """Return the minimum Python version enforced by a rule.

    Args:
        rule (dict): Python compatibility rule.

    Returns:
        Version: Minimum Python version enforced by ``rule``.

    Examples:
        >>> min_python_from_rule({"metadata": {"_ref": "python>=3.11"}})
        <Version('3.11')>

    """
    return Version(ref_from_rule(rule).removeprefix(_REF_PREFIX))


def _make_rule(rule_id: str, since: str, python_requires: str, default_pythoncompat: str) -> dict:
    """Create a Semgrep rule for plugins that an OctoPrint version refuses to load on any Python it supports.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"BRK-PY-COM-0001"``).
        since (str): OctoPrint version that requires the Python versions of ``python_requires``.
        python_requires (str): Python versions required by OctoPrint, as a PEP 440 specifier.
        default_pythoncompat (str): Python versions OctoPrint assumes
            for plugins that don't declare them, as a PEP 440 specifier.

    Returns:
        dict: Semgrep rule dict flagging plugins that OctoPrint refuses to load on any Python it supports.

    """
    min_python = _min_python(python_requires)
    capped_below_regex = _pythoncompat_capped_below_regex(min_python)

    message = (
        f"OctoPrint {since} supports only Python `{python_requires}`, but the plugin's "
        "`__plugin_pythoncompat__` excludes all of these versions, so OctoPrint refuses to load the plugin."
    )

    patterns: list[dict] = [{"pattern-regex": capped_below_regex}]

    if re.search(capped_below_regex, f'__plugin_pythoncompat__ = "{default_pythoncompat}"'):
        patterns.insert(
            0,
            {
                "patterns": [
                    {"pattern-regex": FIRST_PLUGIN_CONTROL_PROPERTY_REGEX},
                    {"pattern-not-regex": module_with_top_level_string_assignment_regex("__plugin_pythoncompat__")},
                ],
            },
        )
        message += (
            " When `__plugin_pythoncompat__` is not set to a string at the top level of the plugin module, "
            f"OctoPrint assumes `{default_pythoncompat}`."
        )

    return build_rule(
        RuleFile.python_compatibility_breaking,
        rule_id=rule_id,
        ref=f"{_REF_PREFIX}{min_python}",
        message=message,
        pattern_body=pattern_either(patterns),
        metadata={
            "since": since,
            "suggestion": (
                f"Make sure the plugin works on Python `{python_requires}`, then set `__plugin_pythoncompat__` "
                "to the Python versions it actually supports, at the top level of the plugin module. "
                "See https://docs.octoprint.org/en/dev/plugins/migration_python3.html"
                "#sec-plugins-python3-markup."
            ),
        },
        languages=["generic"],
        paths={"include": ["*.py"]},
    )


class PythonCompatibilityProcessor(PipelineStep):
    """Pipeline processor that generates rules for plugins incompatible with the Python versions OctoPrint supports."""

    title = "Python compatibility processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.python_compatibility_breaking)

        rows = []
        for v_old, v_new in pairwise(state.versions):
            old_min_python = _min_python(state.python_analysis_results[v_old].python_requires)
            new_analysis = state.python_analysis_results[v_new]
            new_min_python = _min_python(new_analysis.python_requires)

            label = f"{v_old} → {v_new}"
            if new_min_python <= old_min_python:
                rows.append(
                    RuleGenerationRow(label, 0, collector.take_counts(), detail=f">={new_min_python}, no change"),
                )
                continue

            rule = _make_rule(
                rule_id=collector.next_id,
                since=v_new,
                python_requires=new_analysis.python_requires,
                default_pythoncompat=new_analysis.default_pythoncompat,
            )
            collector.add(rule)

            rows.append(
                RuleGenerationRow(label, 1, collector.take_counts(), detail=f">={old_min_python} → >={new_min_python}"),
            )

        return [
            rule_generation_table(
                step_title(self.title, "minimum Python"),
                collector,
                rows,
                label_header="Versions",
                detail_header="Minimum Python",
                found_header="Changes found",
            ),
        ]
