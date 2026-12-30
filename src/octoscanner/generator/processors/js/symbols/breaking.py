"""Generate Semgrep rules for removed OctoPrint JavaScript symbols."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.js.receivers import stored_viewmodel_regex
from octoscanner.generator.processors.js.semgrep_utils import (
    EXCLUDE_HANDLED_ERRORS,
    compatible_code_exclusions,
    compatible_viewmodel_code_exclusions,
    symbol_expression,
    symbol_pattern_body,
    viewmodel_pattern_body,
)
from octoscanner.generator.rules.builder import build_rule, narrow_pattern_body
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.js.models import JSDeprecation, JSSymbol
    from octoscanner.generator.processors.js.models import JSRemoval
    from octoscanner.generator.processors.js.receivers import ViewmodelReceivers


def make_viewmodel_removal_rule(rule_id: str, removal: JSRemoval, replacement: str | None) -> dict:
    """Create a Semgrep breaking rule for a removed viewmodel of OctoPrint.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"BRK-JS-SYM-0001"``).
        removal (JSRemoval): The removal of the viewmodel.
        replacement (str | None): Dotted name of what replaces the viewmodel, if known.

    Returns:
        dict: Semgrep rule dict flagging the plugin code that names the removed
            viewmodel, e.g. among the dependencies of a viewmodel.

    """
    name, since = removal.symbol.root, removal.since

    # Suggest the replacement, or else how to stay compatible with older versions
    suggestion = f"Use `{replacement}` instead." if replacement else f"Remove usage of the `{name}` viewmodel."
    suggestion += (
        " If there is no other way to support older OctoPrint versions, list it in `optional` instead of "
        "`dependencies` and put `?.` after it wherever it is used."
    )

    return build_rule(
        RuleFile.js_symbols_breaking,
        rule_id=rule_id,
        ref=removal.symbol.ref,
        message=f"The `{name}` viewmodel has been removed in OctoPrint {since}.",
        pattern_body=narrow_pattern_body(viewmodel_pattern_body(name), compatible_code_exclusions(f"$OBJECT.{name}")),
        metadata={
            "since": since,
            "suggestion": suggestion,
        },
        languages=["js"],
    )


def make_member_removal_rule(
    rule_id: str,
    removal: JSRemoval,
    deprecation: JSDeprecation | None,
    replacement: str | None,
    receivers: ViewmodelReceivers,
    removed_members: list[str],
    removed_object: JSSymbol,
) -> dict:
    """Create a Semgrep breaking rule for a removed member of OctoPrint's JavaScript client or of a viewmodel.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"BRK-JS-SYM-0001"``).
        removal (JSRemoval): The removal of the member.
        deprecation (JSDeprecation | None): Deprecation of the member in the
            versions before its removal, if any.
        replacement (str | None): Dotted name of what replaces the member, if known.
        receivers (ViewmodelReceivers): How to recognize the expressions that
            reach the viewmodel of the removed member, if it belongs to one.
        removed_members (list[str]): Names of the members of the removed member
            that have rules of their own, whose uses the rule must not match.
        removed_object (JSSymbol): The outermost removed object that holds the
            removed member, which may be its viewmodel, or the member itself.

    Returns:
        dict: Semgrep rule dict flagging the plugin code that uses the removed
            member.

    Examples:
        >>> from pprint import pprint
        >>> from octoscanner.generator.analyzers.js.models import JSRootKind, JSSymbol
        >>> from octoscanner.generator.processors.js.models import JSRemoval
        >>> from octoscanner.generator.processors.js.receivers import ViewmodelReceivers
        >>> symbol = JSSymbol(JSRootKind.CLIENT, "OctoPrint", ("files", "pathForElement"))
        >>> removal = JSRemoval(symbol, "1.6.0")
        >>> rule = make_member_removal_rule("BRK-JS-SYM-0001", removal, None, None, ViewmodelReceivers(), [], symbol)
        >>> pprint(rule, sort_dicts=False, width=100)
        {'id': 'BRK-JS-SYM-0001',
         'message': '`OctoPrint.files.pathForElement` has been removed in OctoPrint 1.6.0.',
         'languages': ['js'],
         'severity': 'CRITICAL',
         'patterns': [{'pattern': 'OctoPrint.files.pathForElement'}, ...],
         'metadata': {'type': 'breaking',
                      'since': '1.6.0',
                      'suggestion': 'Remove usage of `OctoPrint.files.pathForElement`. If there is no '
                                    'other way to support older OctoPrint versions, put `?.` after every '
                                    'part that may be missing, e.g. `?.()` to call it.',
                      '_ref': 'OctoPrint.files.pathForElement'}}

    """
    symbol, since = removal.symbol, removal.since

    if deprecation is None:
        message = f"`{symbol.ref}` has been removed in OctoPrint {since}."
    else:
        message = (
            f"`{symbol.ref}` was deprecated since OctoPrint {deprecation.since} and has been removed in "
            f"OctoPrint {since}."
        )

    # Suggest the replacement, or else how to stay compatible with older versions
    suggestion = f"Use `{replacement}` instead." if replacement else f"Remove usage of `{symbol.ref}`."
    suggestion += (
        " If there is no other way to support older OctoPrint versions, put `?.` after every part that may be "
        "missing, e.g. `?.()` to call it."
    )

    # Leave out the code that works without the removed object too
    if removed_object.path:
        exclusions = compatible_code_exclusions(symbol_expression(removed_object))
    else:
        exclusions = compatible_viewmodel_code_exclusions(
            symbol_expression(symbol, removed_object),
            stored_viewmodel_regex([removed_object.root, *receivers.additional_names]),
        )
    if removed_object == symbol:
        exclusions.append(EXCLUDE_HANDLED_ERRORS)

    pattern_body = narrow_pattern_body(
        symbol_pattern_body(symbol, [symbol.path[-1]], receivers, removed_members, removed_object),
        exclusions,
    )

    return build_rule(
        RuleFile.js_symbols_breaking,
        rule_id=rule_id,
        ref=symbol.ref,
        message=message,
        pattern_body=pattern_body,
        metadata={
            "since": since,
            "suggestion": suggestion,
        },
        languages=["js"],
    )
