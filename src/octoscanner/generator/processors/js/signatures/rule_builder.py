"""Build the Semgrep rules of the signature breakages of JavaScript functions."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.processors.js.call_forms import argument_count_phrase, typed_argument_phrase
from octoscanner.generator.processors.js.models import JSSignatureBreakageKind
from octoscanner.generator.processors.js.semgrep_utils import (
    EXCLUDE_CODE_FOR_OLDER_VERSIONS,
    call_form_uses,
    symbol_pattern_body,
)
from octoscanner.generator.rules.builder import build_rule, narrow_pattern_body
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.js.models import JSSignature
    from octoscanner.generator.processors.js.models import JSSignatureBreakage
    from octoscanner.generator.processors.js.receivers import ViewmodelReceivers


_READ_ONLY = "read-only"
"""Text standing for the signature of an observable that can only be read."""


def signature_text(signature: JSSignature | None, *, is_writable: bool | None = None) -> str | None:
    """Return the text standing for how a symbol can be called.

    Args:
        signature (JSSignature | None): Signature of the symbol, if it is a function.
        is_writable (bool | None): Whether the symbol is an observable that can
            be written, or ``None`` if it is not known to be an observable.

    Returns:
        str | None: Parameter list of ``signature``, e.g. ``"(method, additional, opts)"``,
            ``"read-only"`` for an observable that can't be written, or ``None``
            for anything else.

    """
    if signature is not None:
        return f"({', '.join(parameter or '?' for parameter in signature.parameters)})"
    return _READ_ONLY if is_writable is False else None


def make_rule(rule_id: str, breakage: JSSignatureBreakage, receivers: ViewmodelReceivers) -> dict | None:
    """Create a Semgrep rule for a signature breakage of a function of OctoPrint's JavaScript code.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"BRK-JS-SIG-0001"``).
        breakage (JSSignatureBreakage): The breakage.
        receivers (ViewmodelReceivers): How to recognize the expressions that
            reach the viewmodel of the function, if it belongs to one.

    Returns:
        dict | None: Semgrep rule dict flagging the calls that ``breakage``
            affects, or ``None`` if no pattern can match them.

    Examples:
        >>> from pprint import pprint
        >>> from octoscanner.generator.analyzers.js.models import JSCallForm, JSRootKind, JSSignature, JSSymbol
        >>> from octoscanner.generator.processors.js.models import JSSignatureBreakage
        >>> from octoscanner.generator.processors.js.receivers import ViewmodelReceivers
        >>> breakage = JSSignatureBreakage(
        ...     symbol=JSSymbol(JSRootKind.CLIENT, "OctoPrint", ("job", "start")),
        ...     kind=JSSignatureBreakageKind.ARGUMENT_REBOUND,
        ...     since="2.0.0",
        ...     signature=JSSignature(("parameters", "opts"), 2, True, False),
        ...     call_form=JSCallForm(min_arguments=1, max_arguments=1),
        ...     position=0,
        ...     parameter="opts",
        ...     rebound_parameter="parameters",
        ... )
        >>> pprint(make_rule("BRK-JS-SIG-0001", breakage, ViewmodelReceivers()), sort_dicts=False, width=100)
        {'id': 'BRK-JS-SIG-0001',
         'message': 'Since OctoPrint 2.0.0, argument 1 of `OctoPrint.job.start` is `parameters` instead of '
                    '`opts`: calls written for earlier versions pass their `opts` value as `parameters`.',
         'languages': ['js'],
         'severity': 'HIGH',
         'patterns': [{'pattern': 'OctoPrint.job.start($ARG0)'},
                      {'pattern-not': 'OctoPrint.job.start(..., ...$UNPACKED, ...)'},
                      ...],
         'metadata': {'type': 'breaking',
                      'since': '2.0.0',
                      'suggestion': 'Update the call to `OctoPrint.job.start` to match its new signature. '
                                    'If there is no other way to support older OctoPrint versions, check '
                                    '`VERSION` and keep the old call only for versions before 2.0.0.',
                      '_symbol': 'OctoPrint.job.start',
                      '_signature': '(parameters, opts)',
                      '_ref': 'OctoPrint.job.start(argument 1)'}}

    """
    symbol, since, call_form = breakage.symbol, breakage.since, breakage.call_form

    # Skip if no pattern can match the calls
    uses = call_form_uses(symbol.path[-1], call_form)
    if not uses:
        return None

    if breakage.kind is JSSignatureBreakageKind.ARGUMENT_REBOUND:
        # Describe the argument that sets a different parameter
        position = breakage.position or 0
        message = (
            f"Since OctoPrint {since}, argument {position + 1} of `{symbol.ref}` is `{breakage.rebound_parameter}` "
            f"instead of `{breakage.parameter}`: calls written for earlier versions pass their "
            f"`{breakage.parameter}` value as `{breakage.rebound_parameter}`."
        )
    elif breakage.kind is JSSignatureBreakageKind.WRITE_UNSUPPORTED:
        message = f"Since OctoPrint {since}, `{symbol.ref}` is read-only: calls passing it a value raise an error."
    elif call_form.typed_arguments:
        # Describe the call form by the first argument it requires a type of
        message = (
            f"Since OctoPrint {since}, `{symbol.ref}` no longer accepts "
            f"{typed_argument_phrase(call_form.typed_arguments[0])}."
        )
    elif call_form.max_arguments is None:
        # Describe the call form by the number of arguments that the function still reads
        read = call_form.min_arguments - 1
        if read > 0:
            message = (
                f"Since OctoPrint {since}, `{symbol.ref}` reads only {read} argument{'' if read == 1 else 's'} and "
                "ignores the others."
            )
        else:
            message = f"Since OctoPrint {since}, `{symbol.ref}` ignores its arguments."
    else:
        # Describe the call form by its number of arguments
        message = f"Since OctoPrint {since}, `{symbol.ref}` no longer accepts {argument_count_phrase(call_form)}."

    # Suggest how to fix the calls, or else how to stay compatible with older versions
    if breakage.signature is None:
        suggestion = f"Remove the calls that write to `{symbol.ref}`."
    else:
        suggestion = f"Update the call to `{symbol.ref}` to match its new signature."
    suggestion += (
        " If there is no other way to support older OctoPrint versions, check `VERSION` and keep the old call only "
        f"for versions before {since}."
    )

    return build_rule(
        RuleFile.js_signatures_breaking,
        rule_id=rule_id,
        ref=breakage.ref,
        message=message,
        pattern_body=narrow_pattern_body(
            symbol_pattern_body(symbol, uses, receivers),
            [EXCLUDE_CODE_FOR_OLDER_VERSIONS],
        ),
        metadata={
            "since": since,
            "suggestion": suggestion,
            "_symbol": symbol.ref,
            "_signature": signature_text(breakage.signature, is_writable=False),
        },
        languages=["js"],
    )
