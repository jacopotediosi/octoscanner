"""Generate Semgrep rules for deprecated OctoPrint JavaScript symbols."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.js.call_forms import argument_count_phrase, typed_argument_phrase
from octoscanner.generator.processors.js.semgrep_utils import call_form_uses, symbol_pattern_body
from octoscanner.generator.rules.builder import build_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.js.models import JSDeprecation
    from octoscanner.generator.processors.js.receivers import ViewmodelReceivers


def make_deprecation_rule(rule_id: str, deprecation: JSDeprecation, receivers: ViewmodelReceivers) -> dict | None:
    """Create a Semgrep rule for a deprecated symbol of OctoPrint's JavaScript code, or a deprecated call form of it.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"DEP-JS-SYM-0001"``).
        deprecation (JSDeprecation): The deprecation.
        receivers (ViewmodelReceivers): How to recognize the expressions that
            reach the viewmodel of the deprecated symbol, if it belongs to one.

    Returns:
        dict | None: Semgrep rule dict flagging the plugin code that uses the
            deprecated symbol, or that calls it in the deprecated form, or
            ``None`` if no pattern can match the calls of that form.

    Examples:
        >>> from pprint import pprint
        >>> from octoscanner.generator.analyzers.js.models import JSDeprecation, JSRootKind, JSSymbol
        >>> from octoscanner.generator.processors.js.receivers import ViewmodelReceivers
        >>> deprecation = JSDeprecation(
        ...     symbol=JSSymbol(JSRootKind.CLIENT, "OctoPrint", ("printer", "initSd")),
        ...     call_form=None,
        ...     message="OctoPrint.printer.initSd is deprecated",
        ...     since="2.0.0",
        ...     replacement="OctoPrint.printer.initStorage",
        ...     removal="3.0.0",
        ...     file_path="static/js/app/client/printer.js",
        ...     line_number=296,
        ... )
        >>> rule = make_deprecation_rule("DEP-JS-SYM-0001", deprecation, ViewmodelReceivers())
        >>> pprint(rule, sort_dicts=False, width=100)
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
    symbol, call_form = deprecation.symbol, deprecation.call_form
    since, removal = deprecation.since, deprecation.removal
    name = symbol.path[-1]

    if call_form is None:
        # Match any use of the deprecated symbol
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
        # Skip if no pattern can match the calls of the deprecated form
        uses = call_form_uses(name, call_form)
        if not uses:
            return None

        # Describe the form by the first argument it requires a type of, or else by the number of arguments
        if call_form.typed_arguments and removal:
            message = (
                f"Since OctoPrint {since}, passing {typed_argument_phrase(call_form.typed_arguments[0])} of "
                f"`{symbol.ref}` is deprecated, and support for it is planned to be removed in OctoPrint {removal}."
            )
        elif call_form.typed_arguments:
            message = (
                f"Since OctoPrint {since}, passing {typed_argument_phrase(call_form.typed_arguments[0])} of "
                f"`{symbol.ref}` is deprecated."
            )
        elif removal:
            message = (
                f"Since OctoPrint {since}, passing {argument_count_phrase(call_form)} to `{symbol.ref}` is "
                f"deprecated, and support for it is planned to be removed in OctoPrint {removal}."
            )
        else:
            message = (
                f"Since OctoPrint {since}, passing {argument_count_phrase(call_form)} to `{symbol.ref}` is deprecated."
            )
        suggestion = f"Update the call to `{symbol.ref}` to match its new signature."

    return build_rule(
        RuleFile.js_symbols_deprecation,
        rule_id=rule_id,
        ref=deprecation.ref,
        message=message,
        pattern_body=symbol_pattern_body(symbol, uses, receivers),
        metadata={
            "since": since,
            "suggestion": suggestion,
        },
        languages=["js"],
    )
