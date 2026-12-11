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

from packaging.specifiers import SpecifierSet
from packaging.version import Version
from typing_extensions import override

from octoscanner.generator.models import PipelineState, RuleFile
from octoscanner.generator.python_utils import (
    FIRST_PLUGIN_CONTROL_PROPERTY_REGEX,
    module_with_top_level_string_assignment_regex,
)
from octoscanner.generator.regex_utils import integers_up_to_regex, verbose_regex
from octoscanner.generator.rules import build_rule, next_rule_id, pattern_sig_from_rule, ref_from_rule

from .base import Processor, format_summary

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


def make_rule(rule_id: str, since: str, python_requires: str, default_pythoncompat: str) -> dict:
    """Create a Semgrep rule for plugins that an OctoPrint version refuses to load on any Python it supports.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"PY-COM-0001"``).
        since (str): OctoPrint version that raised the minimum supported Python.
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

    rule_file = RuleFile.python_compatibility
    return build_rule(
        rule_id=rule_id,
        ref=f"{_REF_PREFIX}{min_python}",
        message=message,
        pattern_body={"pattern-either": patterns} if len(patterns) > 1 else patterns[0],
        metadata={
            "type": rule_file.value.rules_type,
            "since": since,
            "suggestion": (
                f"Make sure the plugin works on Python `{python_requires}`, then set `__plugin_pythoncompat__` "
                "to the Python versions it actually supports, at the top level of the plugin module. "
                "See https://docs.octoprint.org/en/dev/plugins/migration_python3.html"
                "#sec-plugins-python3-markup."
            ),
        },
        severity=rule_file.value.severity,
        languages=["generic"],
        paths={"include": ["*.py"]},
    )


class PythonCompatibilityProcessor(Processor):
    """Pipeline processor that generates rules for plugins incompatible with the Python versions OctoPrint supports."""

    title = "Generating python compatibility rules"

    @override
    def run(self, state: PipelineState) -> list[str]:
        output_lines = []

        rule_file = RuleFile.python_compatibility
        compatibility_rules = state.rules[rule_file]
        existing_patterns = {pattern_sig_from_rule(r) for r in compatibility_rules}
        next_id = next_rule_id(compatibility_rules, rule_file.value.id_prefix)

        total_new = 0
        for v_old, v_new in pairwise(state.versions):
            old_min_python = _min_python(state.python_analysis_results[v_old].python_requires)
            new_analysis = state.python_analysis_results[v_new]
            new_min_python = _min_python(new_analysis.python_requires)

            label = f"{v_old} -> {v_new}"
            if new_min_python <= old_min_python:
                output_lines.append(f"  {label}: no minimum Python change")
                continue

            rule = make_rule(
                rule_id=f"{rule_file.value.id_prefix}-{next_id:04d}",
                since=v_new,
                python_requires=new_analysis.python_requires,
                default_pythoncompat=new_analysis.default_pythoncompat,
            )
            sig = pattern_sig_from_rule(rule)
            is_new = sig not in existing_patterns
            if is_new:
                existing_patterns.add(sig)
                compatibility_rules.append(rule)
                next_id += 1
                total_new += 1

            output_lines.append(
                format_summary(label, int(is_new), int(not is_new), "no minimum Python change")
                + f" (Python >={old_min_python} -> >={new_min_python})",
            )

        output_lines.append("  ---")
        output_lines.append(f"  Total: {total_new} new ({len(compatibility_rules)} total)")

        return output_lines
