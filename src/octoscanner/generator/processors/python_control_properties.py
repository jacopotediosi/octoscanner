"""Generate Semgrep rules for plugin control properties that OctoPrint deprecates or doesn't read.

Plugins declare control properties, e.g. ``__plugin_name__``, as attributes of
their module. OctoPrint reads them by their exact name and ignores any other name.

Three kinds of rules are generated:

- a deprecation rule for each control property that an OctoPrint version
  declares deprecated;
- a breaking rule for each control property that an OctoPrint version no longer
  reads;
- a quality rule for names that look like control properties but are none of
  those read by any OctoPrint version, e.g. a misspelled ``__plugin_name``.
"""

from __future__ import annotations

from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.models import PipelineState, RuleFile
from octoscanner.generator.python_utils import definition_pattern_body
from octoscanner.generator.regex_utils import verbose_regex
from octoscanner.generator.rules import build_rule, next_rule_id, pattern_sig_from_rule, ref_from_rule

from .base import Processor, format_summary

if TYPE_CHECKING:
    from collections.abc import Iterable

_UNKNOWN_CONTROL_PROPERTY_REF = "__plugin_<name>__"
"""Ref of the rule for names that look like control properties, but that OctoPrint doesn't read."""

_DOCS_URL = "https://docs.octoprint.org/en/dev/plugins/controlproperties.html"
"""URL of OctoPrint's documentation of the control properties."""


# ---------------------------------------------------------------------------
# Deprecated and removed control properties
# ---------------------------------------------------------------------------


def make_deprecation_rule(rule_id: str, name: str, since: str, replacement: str | None) -> dict:
    """Create a Semgrep rule for a plugin control property that an OctoPrint version declares deprecated.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"DEP-PY-CTRL-0001"``).
        name (str): Name of the control property.
        since (str): OctoPrint version that declares the control property deprecated.
        replacement (str | None): Control property replacing ``name``, if any.

    Returns:
        dict: Semgrep rule dict flagging plugin modules that define ``name``,
            unless they also define ``replacement``.

    """
    if replacement:
        suggestion = f"Use `{replacement}` instead. See {_DOCS_URL}."
    else:
        suggestion = f"Remove `{name}`, moving its logic to the control property replacing it, if any. See {_DOCS_URL}."

    rule_file = RuleFile.python_control_properties_deprecation

    return build_rule(
        rule_id=rule_id,
        ref=name,
        message=f"Since OctoPrint {since}, the `{name}` control property is deprecated.",
        # Skip modules that also define the replacement, e.g. to support older OctoPrint versions
        pattern_body=definition_pattern_body(name, unless_defined=replacement),
        metadata={
            "type": rule_file.value.rules_type,
            "since": since,
            "suggestion": suggestion,
        },
        severity=rule_file.value.severity,
        languages=["generic"],
        paths={"include": ["*.py"]},
    )


def make_removal_rule(rule_id: str, name: str, since: str, replacement: str | None) -> dict:
    """Create a Semgrep rule for a plugin control property that an OctoPrint version no longer reads.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"BRK-PY-CTRL-0001"``).
        name (str): Name of the control property.
        since (str): OctoPrint version that no longer reads the control property.
        replacement (str | None): Control property replacing ``name``, if any.

    Returns:
        dict: Semgrep rule dict flagging plugin modules that define ``name``,
            unless they also define ``replacement``.

    """
    if replacement:
        suggestion = f"Use `{replacement}` instead. See {_DOCS_URL}."
    else:
        suggestion = f"Remove `{name}`, moving its logic to the control property replacing it, if any. See {_DOCS_URL}."

    rule_file = RuleFile.python_control_properties_removal

    return build_rule(
        rule_id=rule_id,
        ref=name,
        message=f"Since OctoPrint {since}, the `{name}` control property is no longer read and has no effect.",
        # Skip modules that also define the replacement, e.g. to support older OctoPrint versions
        pattern_body=definition_pattern_body(name, unless_defined=replacement),
        metadata={
            "type": rule_file.value.rules_type,
            "since": since,
            "suggestion": suggestion,
        },
        severity=rule_file.value.severity,
        languages=["generic"],
        paths={"include": ["*.py"]},
    )


# ---------------------------------------------------------------------------
# Unknown control properties
# ---------------------------------------------------------------------------


def _unknown_control_property_regex(control_properties: Iterable[str], removed: dict[str, str]) -> str:
    r"""Return a regex matching names that look like control properties, but are none of the given ones.

    Args:
        control_properties (Iterable[str]): Names of the control properties,
            e.g. ``"__plugin_name__"``.
        removed (dict[str, str]): Control properties that OctoPrint no longer
            reads, each mapped to the OctoPrint version that stopped reading it.

    Returns:
        str: PCRE extended-mode regex matching the names that look like control
            properties, in any case, but are none of ``control_properties``.

    Examples:
        >>> print(_unknown_control_property_regex(["__plugin_name__", "__plugin_init__"], {"__plugin_init__": "1.6.0"}))
        (?ix)                                     # i: ignore case, x: ignore spaces and `#` comments
        ^
        \x{FEFF}?                                 # (the engines keep a UTF-8 BOM in the first name of a module)
        (?! (?-i: __plugin_ (?:                   # not, with this exact case, one of the control properties
              init                                # (removed in OctoPrint 1.6.0)
            | name
        ) __ \Z ) )
        (?! _+ plugins _* \Z )                    # not a bare `plugins`, e.g. `__plugins__`
        (?:
            __ _* plugins? _* [a-z0-9] \w* __ \Z  # `__plugin<word>__`, with any underscores,
          | (?= __ | .* __ \Z )                   # or, with two underscores on one side only,
            _+ plugins? _+ [a-z0-9] \w* \Z        # `_plugin_<word>`
        )

    """
    words = sorted(name.removeprefix("__plugin_").removesuffix("__") for name in control_properties)
    return verbose_regex(
        [
            ("(?ix)", "i: ignore case, x: ignore spaces and `#` comments"),
            ("^", None),
            (r"\x{FEFF}?", "(the engines keep a UTF-8 BOM in the first name of a module)"),
            ("(?! (?-i: __plugin_ (?:", "not, with this exact case, one of the control properties"),
            *[
                (
                    f"    {'| ' if index else '  '}{word}",
                    (f"(removed in OctoPrint {removed[name]})" if (name := f"__plugin_{word}__") in removed else None),
                )
                for index, word in enumerate(words)
            ],
            (r") __ \Z ) )", None),
            (r"(?! _+ plugins _* \Z )", "not a bare `plugins`, e.g. `__plugins__`"),
            ("(?:", None),
            (r"    __ _* plugins? _* [a-z0-9] \w* __ \Z", "`__plugin<word>__`, with any underscores,"),
            (r"  | (?= __ | .* __ \Z )", "or, with two underscores on one side only,"),
            (r"    _+ plugins? _+ [a-z0-9] \w* \Z", "`_plugin_<word>`"),
            (")", None),
        ],
    )


def make_unknown_control_property_rule(
    rule_id: str,
    control_properties: Iterable[str],
    removed: dict[str, str],
) -> dict:
    """Create a Semgrep rule for names that look like plugin control properties, but that OctoPrint doesn't read.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"QLT-PY-CTRL-0001"``).
        control_properties (Iterable[str]): Names of the control properties,
            e.g. ``"__plugin_name__"``.
        removed (dict[str, str]): Control properties that OctoPrint no longer
            reads, each mapped to the OctoPrint version that stopped reading it.

    Returns:
        dict: Semgrep rule dict flagging the definitions of names that look like
            control properties but are none of ``control_properties``.

    """
    patterns = [
        {
            "pattern-either": [
                {"pattern": "$NAME = ..."},
                {"pattern": "(..., $NAME, ...) = ..."},
                {"pattern": "[..., $NAME, ...] = ..."},
                {"pattern": "$NAME: $TYPE = ..."},
                {"pattern": "def $NAME(...):\n    ...\n"},
                {"pattern": "async def $NAME(...):\n    ...\n"},
            ],
        },
        # OctoPrint reads control properties only from the module
        {"pattern-not-inside": "class $CLASS:\n  ...\n"},
        {"pattern-not-inside": "class $CLASS(...):\n  ...\n"},
        {
            "metavariable-regex": {
                "metavariable": "$NAME",
                "regex": _unknown_control_property_regex(control_properties, removed),
            },
        },
        # Report only the name, not the whole assignment or function
        {"focus-metavariable": "$NAME"},
    ]

    rule_file = RuleFile.python_control_properties_unknown
    return build_rule(
        rule_id=rule_id,
        ref=_UNKNOWN_CONTROL_PROPERTY_REF,
        message=(
            "This name looks like a plugin control property, but it is not one of those that OctoPrint reads. "
            "It may be misspelled."
        ),
        pattern_body={"patterns": patterns},
        metadata={
            "type": rule_file.value.rules_type,
            "suggestion": (
                "Rename it to the control property it was meant to be, or remove it. "
                f"See {_DOCS_URL} for the control properties that OctoPrint reads."
            ),
        },
        severity=rule_file.value.severity,
        languages=["python"],
        paths={"include": ["*.py"]},
    )


class PythonControlPropertiesProcessor(Processor):
    """Pipeline processor that generates rules for plugin control properties OctoPrint deprecates or doesn't read."""

    title = "Generating python control property rules"

    @override
    def run(self, state: PipelineState) -> list[str]:
        output_lines = []
        results = state.python_analysis_results

        # ---------------------------------------------------------------
        # Deprecated control properties
        # ---------------------------------------------------------------

        output_lines.append("  Deprecated control properties:")
        deprecation_file = RuleFile.python_control_properties_deprecation
        deprecation_rules = state.rules[deprecation_file]
        existing_patterns = {pattern_sig_from_rule(r) for r in deprecation_rules}
        next_id = next_rule_id(deprecation_rules, deprecation_file.value.id_prefix)

        # Take the control properties each OctoPrint version declares deprecated for the first time
        oldest_version = state.versions[0]
        changes = [(oldest_version, oldest_version, set(results[oldest_version].deprecated_control_properties))]
        changes += [
            (
                f"{v_old} -> {v_new}",
                v_new,
                results[v_new].deprecated_control_properties.keys()
                - results[v_old].deprecated_control_properties.keys(),
            )
            for v_old, v_new in pairwise(state.versions)
        ]

        # Add a rule for each of them, unless an equivalent rule exists
        total_new = 0
        for label, since, names in changes:
            new_count, unchanged_count = 0, 0
            for name in sorted(names):
                rule = make_deprecation_rule(
                    f"{deprecation_file.value.id_prefix}-{next_id:04d}",
                    name,
                    since,
                    results[since].deprecated_control_properties[name],
                )
                sig = pattern_sig_from_rule(rule)
                if sig in existing_patterns:
                    unchanged_count += 1
                    continue
                existing_patterns.add(sig)
                deprecation_rules.append(rule)
                next_id += 1
                new_count += 1
            total_new += new_count
            output_lines.append(format_summary(f"  {label}", new_count, unchanged_count, "no deprecations"))

        output_lines.append(f"    Total: {total_new} new ({len(deprecation_rules)} total)")

        # ---------------------------------------------------------------
        # Removed control properties
        # ---------------------------------------------------------------

        output_lines.append("  Removed control properties:")
        removal_file = RuleFile.python_control_properties_removal
        removal_rules = state.rules[removal_file]
        existing_patterns = {pattern_sig_from_rule(r) for r in removal_rules}
        next_id = next_rule_id(removal_rules, removal_file.value.id_prefix)

        # Add a rule for each control property an OctoPrint version no longer reads, unless an equivalent rule exists
        total_new = 0
        for v_old, v_new in pairwise(state.versions):
            new_count, unchanged_count = 0, 0
            for name in sorted(results[v_old].control_properties - results[v_new].control_properties):
                rule = make_removal_rule(
                    f"{removal_file.value.id_prefix}-{next_id:04d}",
                    name,
                    v_new,
                    results[v_old].deprecated_control_properties.get(name),
                )
                sig = pattern_sig_from_rule(rule)
                if sig in existing_patterns:
                    unchanged_count += 1
                    continue
                existing_patterns.add(sig)
                removal_rules.append(rule)
                next_id += 1
                new_count += 1
            total_new += new_count
            output_lines.append(format_summary(f"  {v_old} -> {v_new}", new_count, unchanged_count, "no removals"))

        output_lines.append(f"    Total: {total_new} new ({len(removal_rules)} total)")

        # ---------------------------------------------------------------
        # Unknown control properties
        # ---------------------------------------------------------------

        # Take the control properties read by any analyzed OctoPrint version, plus those removed
        # in versions analyzed earlier, as recorded by the removal rules
        latest_control_properties = results[state.versions[-1]].control_properties
        removed = {
            ref_from_rule(r): r["metadata"]["since"]
            for r in removal_rules
            if ref_from_rule(r) not in latest_control_properties
        }
        control_properties = set(removed).union(*(result.control_properties for result in results.values()))

        # Add the rule for unknown control properties, or update it in place
        unknown_file = RuleFile.python_control_properties_unknown
        unknown_rules = state.rules[unknown_file]
        index = next(
            (i for i, r in enumerate(unknown_rules) if ref_from_rule(r) == _UNKNOWN_CONTROL_PROPERTY_REF),
            None,
        )
        if index is None:
            next_id = next_rule_id(unknown_rules, unknown_file.value.id_prefix)
            rule_id = f"{unknown_file.value.id_prefix}-{next_id:04d}"
            unknown_rules.append(make_unknown_control_property_rule(rule_id, control_properties, removed))
            status = "1 new"
        else:
            rule = make_unknown_control_property_rule(unknown_rules[index]["id"], control_properties, removed)
            status = "unchanged" if rule == unknown_rules[index] else "1 updated"
            unknown_rules[index] = rule
        output_lines.append(f"  Unknown control properties: {status} ({len(control_properties)} control properties)")

        # ---------------------------------------------------------------
        # Return
        # ---------------------------------------------------------------

        return output_lines
