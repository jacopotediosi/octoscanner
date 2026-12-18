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

from dataclasses import dataclass
from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.output import (
    RuleGenerationRow,
    StepTable,
    count_cell,
    count_column,
    rule_generation_table,
    rules_after_caption,
    step_title,
    text_column,
)
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.python.semgrep_utils import definition_pattern_body
from octoscanner.generator.rules.builder import build_rule, metavariable_regex
from octoscanner.generator.rules.changes import RuleFileChange
from octoscanner.generator.rules.identity import ref_from_rule, rules_by_ref, since_from_rule
from octoscanner.generator.rules.regex import verbose_regex
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from collections.abc import Iterable

    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState
    from octoscanner.generator.rules.collector import RuleCollector

_UNKNOWN_CONTROL_PROPERTY_REF = "__plugin_<name>__"
"""Ref of the rule for names that look like control properties, but that OctoPrint doesn't read."""

_DOCS_URL = "https://docs.octoprint.org/en/dev/plugins/controlproperties.html"
"""URL of OctoPrint's documentation of the control properties."""


# ---------------------------------------------------------------------------
# Deprecated and removed control properties
# ---------------------------------------------------------------------------


def _make_rule(rule_file: RuleFile, rule_id: str, name: str, since: str, replacement: str | None) -> dict:
    """Create a Semgrep rule for a plugin control property that OctoPrint declares deprecated or no longer reads.

    Args:
        rule_file (RuleFile): Rule file the rule belongs to: the deprecation one for a
            control property declared deprecated, the breaking one for a control
            property no longer read.
        rule_id (str): Unique rule ID (e.g. ``"DEP-PY-CTRL-0001"``).
        name (str): Name of the control property.
        since (str): OctoPrint version that declares the control property deprecated,
            or no longer reads it.
        replacement (str | None): Control property replacing ``name``, if any.

    Returns:
        dict: Semgrep rule dict flagging plugin modules that define ``name``,
            unless they also define ``replacement``.

    """
    if rule_file is RuleFile.python_control_properties_deprecation:
        message = f"Since OctoPrint {since}, the `{name}` control property is deprecated."
    else:
        message = f"Since OctoPrint {since}, the `{name}` control property is no longer read and has no effect."

    if replacement:
        suggestion = f"Use `{replacement}` instead. See {_DOCS_URL}."
    else:
        suggestion = f"Remove `{name}`, moving its logic to the control property replacing it, if any. See {_DOCS_URL}."

    return build_rule(
        rule_file,
        rule_id=rule_id,
        ref=name,
        message=message,
        # Skip modules that also define the replacement, e.g. to support older OctoPrint versions
        pattern_body=definition_pattern_body(name, unless_defined=replacement),
        metadata={
            "since": since,
            "suggestion": suggestion,
        },
        languages=["generic"],
        paths={"include": ["*.py"]},
    )


def _generate_deprecation_rules(state: PipelineState, collector: RuleCollector) -> list[RuleGenerationRow]:
    """Add a deprecation rule for each control property that an OctoPrint version declares deprecated.

    Args:
        state (PipelineState): Shared pipeline state.
        collector (RuleCollector): Collector to add the rules to.

    Returns:
        list[RuleGenerationRow]: For the oldest OctoPrint version and each pair of
            consecutive ones, the control properties declared deprecated for the
            first time and the rules offered for them.

    """
    analyses = state.python_analysis_results

    # Take the control properties each OctoPrint version declares deprecated for the first time
    oldest_version = state.versions[0]
    changes = [(oldest_version, oldest_version, set(analyses[oldest_version].deprecated_control_properties))]
    changes += [
        (
            f"{v_old} → {v_new}",
            v_new,
            analyses[v_new].deprecated_control_properties.keys() - analyses[v_old].deprecated_control_properties.keys(),
        )
        for v_old, v_new in pairwise(state.versions)
    ]

    # Add a rule for each of them, unless an equivalent rule exists
    rows = []
    for label, since, names in changes:
        for name in sorted(names):
            rule = _make_rule(
                RuleFile.python_control_properties_deprecation,
                collector.next_id,
                name,
                since,
                analyses[since].deprecated_control_properties[name],
            )
            collector.add(rule)
        rows.append(RuleGenerationRow(label, len(names), collector.take_counts()))

    return rows


def _generate_breaking_rules(state: PipelineState, collector: RuleCollector) -> list[RuleGenerationRow]:
    """Add a breaking rule for each control property that an OctoPrint version no longer reads.

    Args:
        state (PipelineState): Shared pipeline state.
        collector (RuleCollector): Collector to add the rules to.

    Returns:
        list[RuleGenerationRow]: For each pair of consecutive OctoPrint versions,
            the control properties the newer one no longer reads and the rules
            offered for them.

    """
    analyses = state.python_analysis_results

    # Add a rule for each control property an OctoPrint version no longer reads, unless an equivalent rule exists
    rows = []
    for v_old, v_new in pairwise(state.versions):
        names = sorted(analyses[v_old].control_properties - analyses[v_new].control_properties)
        for name in names:
            rule = _make_rule(
                RuleFile.python_control_properties_breaking,
                collector.next_id,
                name,
                v_new,
                analyses[v_old].deprecated_control_properties.get(name),
            )
            collector.add(rule)
        rows.append(RuleGenerationRow(f"{v_old} → {v_new}", len(names), collector.take_counts()))

    return rows


# ---------------------------------------------------------------------------
# Unknown control properties
# ---------------------------------------------------------------------------


def _unknown_control_property_regex(known_control_properties: Iterable[str], removed_since: dict[str, str]) -> str:
    r"""Return a regex matching names that look like control properties, but are none of the given ones.

    Args:
        known_control_properties (Iterable[str]): Names of the control properties,
            e.g. ``"__plugin_name__"``.
        removed_since (dict[str, str]): Control properties that OctoPrint no longer
            reads, each mapped to the OctoPrint version that stopped reading it.

    Returns:
        str: PCRE extended-mode regex matching the names that look like control
            properties, in any case, but are none of ``known_control_properties``.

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
    words = sorted(name.removeprefix("__plugin_").removesuffix("__") for name in known_control_properties)
    return verbose_regex(
        [
            ("(?ix)", "i: ignore case, x: ignore spaces and `#` comments"),
            ("^", None),
            (r"\x{FEFF}?", "(the engines keep a UTF-8 BOM in the first name of a module)"),
            ("(?! (?-i: __plugin_ (?:", "not, with this exact case, one of the control properties"),
            *[
                (
                    f"    {'| ' if index else '  '}{word}",
                    (
                        f"(removed in OctoPrint {removed_since[name]})"
                        if (name := f"__plugin_{word}__") in removed_since
                        else None
                    ),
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


def _make_unknown_control_property_rule(
    rule_id: str,
    known_control_properties: Iterable[str],
    removed_since: dict[str, str],
) -> dict:
    """Create a Semgrep rule for names that look like plugin control properties, but that OctoPrint doesn't read.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"QLT-PY-CTRL-0001"``).
        known_control_properties (Iterable[str]): Names of the control properties,
            e.g. ``"__plugin_name__"``.
        removed_since (dict[str, str]): Control properties that OctoPrint no longer
            reads, each mapped to the OctoPrint version that stopped reading it.

    Returns:
        dict: Semgrep rule dict flagging the definitions of names that look like
            control properties but are none of ``known_control_properties``.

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
        metavariable_regex("$NAME", _unknown_control_property_regex(known_control_properties, removed_since)),
        # Report only the name, not the whole assignment or function
        {"focus-metavariable": "$NAME"},
    ]

    return build_rule(
        RuleFile.python_control_properties_quality,
        rule_id=rule_id,
        ref=_UNKNOWN_CONTROL_PROPERTY_REF,
        message=(
            "This name looks like a plugin control property, but it is not one of those that OctoPrint reads. "
            "It may be misspelled."
        ),
        pattern_body={"patterns": patterns},
        metadata={
            "suggestion": (
                "Rename it to the control property it was meant to be, or remove it. "
                f"See {_DOCS_URL} for the control properties that OctoPrint reads."
            ),
        },
        languages=["python"],
        paths={"include": ["*.py"]},
    )


@dataclass(frozen=True)
class _UnknownControlPropertyRuleUpdate:
    """What updating the rule for names that look like control properties, but that OctoPrint doesn't read, did.

    Attributes:
        rule_id (str): ID of the rule.
        known_count (int): Number of control properties the rule knows.
        read_count (int): Number of those that an analyzed OctoPrint version reads.
        result (RuleFileChange): How the rule changed.

    """

    rule_id: str
    known_count: int
    read_count: int
    result: RuleFileChange


def _update_unknown_control_property_rule(state: PipelineState) -> _UnknownControlPropertyRuleUpdate:
    """Add the rule for names that look like control properties but that OctoPrint doesn't read, or update it in place.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        _UnknownControlPropertyRuleUpdate: What updating the rule did.

    """
    analyses = state.python_analysis_results

    # Take the control properties read by any analyzed OctoPrint version, plus those removed
    # in versions analyzed earlier, as recorded by the breaking rules
    latest_control_properties = state.latest_python_analysis_result.control_properties
    removed_since = {
        ref: since_from_rule(rule)
        for ref, rule in rules_by_ref(state.rules[RuleFile.python_control_properties_breaking]).items()
        if ref not in latest_control_properties
    }
    read_control_properties: set[str] = set().union(*(analysis.control_properties for analysis in analyses.values()))
    known_control_properties = set(removed_since) | read_control_properties

    # Add the rule for unknown control properties, or update it in place
    quality_rules = state.rules[RuleFile.python_control_properties_quality]
    index = next((i for i, r in enumerate(quality_rules) if ref_from_rule(r) == _UNKNOWN_CONTROL_PROPERTY_REF), None)
    if index is None:
        collector = state.collector(RuleFile.python_control_properties_quality)
        rule_id = collector.next_id
        collector.add(_make_unknown_control_property_rule(rule_id, known_control_properties, removed_since))
        result = RuleFileChange.ADDED
    else:
        rule_id = quality_rules[index]["id"]
        rule = _make_unknown_control_property_rule(rule_id, known_control_properties, removed_since)
        result = RuleFileChange.UNCHANGED if rule == quality_rules[index] else RuleFileChange.UPDATED
        quality_rules[index] = rule

    return _UnknownControlPropertyRuleUpdate(
        rule_id=rule_id,
        known_count=len(known_control_properties),
        read_count=len(read_control_properties),
        result=result,
    )


class PythonControlPropertiesProcessor(PipelineStep):
    """Pipeline processor that generates rules for plugin control properties OctoPrint deprecates or doesn't read."""

    title = "Python control properties processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        deprecation_collector = state.collector(RuleFile.python_control_properties_deprecation)
        deprecation_rows = _generate_deprecation_rules(state, deprecation_collector)

        breaking_collector = state.collector(RuleFile.python_control_properties_breaking)
        breaking_rows = _generate_breaking_rules(state, breaking_collector)

        # The rule for unknown names reads the breaking rules, so it is updated after them
        quality_rules = state.rules[RuleFile.python_control_properties_quality]
        quality_rules_before = len(quality_rules)
        update = _update_unknown_control_property_rule(state)

        unknown_names_table = StepTable(
            f"{step_title(self.title, 'unknown names')} → {RuleFile.python_control_properties_quality.path}",
            text_column("Rule", no_wrap=True),
            count_column("Known control properties"),
            count_column("Read by an analyzed version"),
            count_column("Only in removal rules"),
            text_column("Result", no_wrap=True),
            caption=rules_after_caption(quality_rules_before, len(quality_rules)),
        )
        unknown_names_table.add_row(
            update.rule_id,
            count_cell(update.known_count),
            count_cell(update.read_count),
            count_cell(update.known_count - update.read_count),
            update.result.value,
        )

        return [
            rule_generation_table(
                step_title(self.title, "deprecations"),
                deprecation_collector,
                deprecation_rows,
                label_header="Versions",
                found_header="Deprecations found",
            ),
            rule_generation_table(
                step_title(self.title, "removals"),
                breaking_collector,
                breaking_rows,
                label_header="Versions",
                found_header="Removals found",
            ),
            unknown_names_table,
        ]
