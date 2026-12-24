"""Generate Semgrep rules for deprecated members of OctoPrint's JavaScript code."""

from __future__ import annotations

import re
from dataclasses import replace
from typing import TYPE_CHECKING

from packaging.version import Version
from typing_extensions import override

from octoscanner.generator.analyzers.js.models import JSDeprecation, JSRootKind, JSSymbol
from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.rules.builder import build_rule, metavariable_regex, pattern_either
from octoscanner.generator.rules.regex import verbose_regex
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState

_VIEWMODEL_SUFFIX = "ViewModel"
"""Suffix of the names of the viewmodels, e.g. ``settingsViewModel``."""

_RECEIVER = "$RECEIVER"
"""Semgrep metavariable for what precedes a viewmodel member, e.g. ``self.settings`` in ``self.settings.users``."""

_LITERAL_PATTERNS = {
    "boolean": ["true", "false"],
    "string": ['"..."'],
}
"""Semgrep patterns matching a literal value, by JavaScript type, e.g. ``true`` and ``false`` for a boolean."""


def _viewmodel_receiver_regex(symbol: JSSymbol) -> str:
    r"""Return a regex matching the expressions that plugins write before the name of a member of a viewmodel.

    Args:
        symbol (JSSymbol): Member of a viewmodel.

    Returns:
        str: PCRE extended-mode regex matching the source code of the expressions
            that plugins write before the name of ``symbol``, e.g.
            ``self.settings`` before ``users`` for ``settingsViewModel.users``.

    Examples:
        >>> print(_viewmodel_receiver_regex(JSSymbol(JSRootKind.VIEWMODEL, "accessViewModel", ("users", "x"))))
        (?isx)                                         # i: ignore case, s: `.` also matches newlines, x: ...
        ^ (?: .* \. )?                                 # the object holding the viewmodel, if any, e.g. `self.`
        _? (?: core | global | all | g )? _?           # an optional prefix, e.g. `coreSettings` for `settings`
        access                                         # the name of the viewmodel without its suffix
        (?: _? (?: viewmodel | vm | view | model ) )?  # an optional suffix, e.g. `ViewModel` or `VM`
        \.users                                        # the path from the viewmodel to the member's object
        $

    """
    lines = [
        ("(?isx)", "i: ignore case, s: `.` also matches newlines, x: ignore spaces and `#` comments"),
        (r"^ (?: .* \. )?", "the object holding the viewmodel, if any, e.g. `self.`"),
        (r"_? (?: core | global | all | g )? _?", "an optional prefix, e.g. `coreSettings` for `settings`"),
        (re.escape(symbol.root.removesuffix(_VIEWMODEL_SUFFIX)), "the name of the viewmodel without its suffix"),
        (r"(?: _? (?: viewmodel | vm | view | model ) )?", "an optional suffix, e.g. `ViewModel` or `VM`"),
    ]
    if len(symbol.path) > 1:
        path = "".join(rf"\.{re.escape(name)}" for name in symbol.path[:-1])
        lines.append((path, "the path from the viewmodel to the member's object"))
    lines.append(("$", None))
    return verbose_regex(lines)


def _pattern_body(symbol: JSSymbol, uses: list[str]) -> dict:
    """Build the Semgrep pattern block matching some uses of a member in plugin code.

    Args:
        symbol (JSSymbol): The member.
        uses (list[str]): Semgrep patterns of the uses, starting from the name of
            the member, e.g. ``"initSd"`` or ``"update($ARG0, true, ...)"``.

    Returns:
        dict: Semgrep pattern block matching ``uses`` of ``symbol``.

    Examples:
        >>> _pattern_body(JSSymbol(JSRootKind.CLIENT, "OctoPrint", ("printer", "initSd")), ["initSd"])
        {'pattern': 'OctoPrint.printer.initSd'}

    """
    if symbol.root_kind is JSRootKind.CLIENT:
        receiver = ".".join((symbol.root, *symbol.path[:-1]))
        return pattern_either([{"pattern": f"{receiver}.{use}"} for use in uses])

    return {
        "patterns": [
            pattern_either([{"pattern": f"{_RECEIVER}.{use}"} for use in uses]),
            metavariable_regex(_RECEIVER, _viewmodel_receiver_regex(symbol)),
        ],
    }


def _make_rule(rule_id: str, deprecation: JSDeprecation) -> dict | None:
    """Create a Semgrep rule for a deprecated member of OctoPrint's JavaScript code, or a deprecated argument of it.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"DEP-JS-SYM-0001"``).
        deprecation (JSDeprecation): The deprecation.

    Returns:
        dict | None: Semgrep rule dict flagging the plugin code that uses the
            deprecated member, or that passes it the deprecated argument, or
            ``None`` if no pattern can match the type of the deprecated argument.

    Examples:
        >>> from pprint import pprint
        >>> deprecation = JSDeprecation(
        ...     symbol=JSSymbol(JSRootKind.CLIENT, "OctoPrint", ("printer", "initSd")),
        ...     argument=None,
        ...     message="OctoPrint.printer.initSd is deprecated",
        ...     since="2.0.0",
        ...     replacement="OctoPrint.printer.initStorage",
        ...     removal="3.0.0",
        ...     file_path="static/js/app/client/printer.js",
        ...     line_number=296,
        ... )
        >>> pprint(_make_rule("DEP-JS-SYM-0001", deprecation), sort_dicts=False, width=100)
        {'id': 'DEP-JS-SYM-0001',
         'message': 'Since OctoPrint 2.0.0, `OctoPrint.printer.initSd` is deprecated and planned to be '
                    'removed in OctoPrint 3.0.0.',
         'languages': ['js'],
         'severity': 'MEDIUM',
         'pattern': 'OctoPrint.printer.initSd',
         'metadata': {'type': 'deprecation',
                      'since': '2.0.0',
                      'suggestion': 'Use `OctoPrint.printer.initStorage` instead.',
                      '_ref': 'OctoPrint.printer.initSd'}}

    """
    symbol, argument, since, removal = deprecation.symbol, deprecation.argument, deprecation.since, deprecation.removal
    name = symbol.path[-1]

    if argument is None:
        # Match any use of the deprecated member
        uses = [name]
        if removal:
            message = (
                f"Since OctoPrint {since}, `{symbol.ref}` is deprecated and planned to be removed in "
                f"OctoPrint {removal}."
            )
        else:
            message = f"Since OctoPrint {since}, `{symbol.ref}` is deprecated."
        if deprecation.replacement:
            suggestion = f"Use `{deprecation.replacement}` instead."
        else:
            suggestion = f"Remove usage of `{symbol.ref}`."
    else:
        # Skip if no pattern can match the type of the deprecated argument
        literals = _LITERAL_PATTERNS.get(argument.type)
        if literals is None:
            return None

        # Match the calls passing a literal of that type at the position of the argument
        preceding = "".join(f"$ARG{position}, " for position in range(argument.position))
        uses = [f"{name}({preceding}{literal}, ...)" for literal in literals]
        if removal:
            message = (
                f"Since OctoPrint {since}, passing a {argument.type} as argument {argument.position + 1} "
                f"(`{argument.name}`) of `{symbol.ref}` is deprecated, and support for it is planned to be removed "
                f"in OctoPrint {removal}."
            )
        else:
            message = (
                f"Since OctoPrint {since}, passing a {argument.type} as argument {argument.position + 1} "
                f"(`{argument.name}`) of `{symbol.ref}` is deprecated."
            )
        suggestion = f"Update the call to `{symbol.ref}` to match its new signature."

    return build_rule(
        RuleFile.js_symbols_deprecation,
        rule_id=rule_id,
        ref=deprecation.ref,
        message=message,
        pattern_body=_pattern_body(symbol, uses),
        metadata={
            "since": since,
            "suggestion": suggestion,
        },
        languages=["js"],
    )


def _deprecations_by_ref(state: PipelineState) -> dict[str, JSDeprecation]:
    """Return the deprecations found in the analyzed OctoPrint versions, by ref.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        dict[str, JSDeprecation]: Each deprecation, by ref, as found in the latest
            OctoPrint version that has it, with the earliest ``since`` that any
            version states for it.

    """
    # Keep the latest deprecation of each ref, with the earliest `since` seen so far
    deprecations = {}
    for version in state.versions:
        for deprecation in state.js_analysis_results[version].deprecations:
            earlier = deprecations.get(deprecation.ref)
            versions = [found.since for found in (earlier, deprecation) if found is not None and found.since]
            deprecations[deprecation.ref] = replace(deprecation, since=min(versions, key=Version, default=None))
    return deprecations


class JSSymbolsDeprecationProcessor(PipelineStep):
    """Pipeline processor that generates rules for OctoPrint's deprecated JavaScript symbols."""

    title = "JS symbols processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.js_symbols_deprecation)

        deprecations_by_ref = _deprecations_by_ref(state)

        # Create a rule for each deprecation of each version, from its latest form
        rows = []
        for version in state.versions:
            deprecations = state.js_analysis_results[version].deprecations
            for deprecation in deprecations:
                rule = _make_rule(collector.next_id, deprecations_by_ref[deprecation.ref])
                if rule is not None:
                    collector.add(rule)
            rows.append(RuleGenerationRow(version, len(deprecations), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "deprecations"),
                collector,
                rows,
                label_header="Version",
                found_header="Deprecations found",
                skip_reasons="deprecations of arguments whose type can't be matched",
            ),
        ]
