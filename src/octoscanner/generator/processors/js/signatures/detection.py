"""Find the JavaScript functions whose way of being called broke between two OctoPrint versions."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.js.call_forms import conjoin_call_forms
from octoscanner.generator.analyzers.js.models import JSCallForm
from octoscanner.generator.processors.js.models import JSSignatureBreakage, JSSignatureBreakageKind

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.js.models import JSAnalysisResult, JSSignature, JSSymbol


def _deprecated_call_forms(analysis: JSAnalysisResult) -> dict[str, list[JSCallForm]]:
    """Return the deprecated call forms of the functions of an OctoPrint version, by dotted name of the function."""
    call_forms: dict[str, list[JSCallForm]] = {}
    for deprecation in analysis.deprecations:
        if deprecation.call_form is not None:
            call_forms.setdefault(deprecation.symbol.ref, []).append(deprecation.call_form)
    return call_forms


def _max_arguments(signature: JSSignature) -> int | None:
    """Return the greatest number of arguments that a function reads or declares, or ``None`` if it has no limit."""
    if signature.max_read_arguments is None:
        return None
    return max(signature.max_read_arguments, len(signature.parameters))


def _rebound_position(old_signature: JSSignature, new_signature: JSSignature) -> int | None:
    """Return the position of the first argument that sets a different parameter because a parameter moved.

    Args:
        old_signature (JSSignature): How the function took its arguments.
        new_signature (JSSignature): How the function takes its arguments.

    Returns:
        int | None: Zero-based position of the argument, or ``None`` if no
            parameter moved.

    Examples:
        >>> from octoscanner.generator.analyzers.js.models import JSSignature
        >>> old_signature = JSSignature(("name", "password", "opts"), 3, False, False)
        >>> _rebound_position(old_signature, JSSignature(("name", "password", "oldpw", "opts"), 4, False, False))
        2
        >>> _rebound_position(old_signature, JSSignature(("user", "password", "opts"), 3, False, False)) is None
        True

    """
    for position, (former, current) in enumerate(zip(old_signature.parameters, new_signature.parameters, strict=False)):
        # Skip the positions whose parameter is the same, or is not a plain name
        if former is None or current is None or former == current:
            continue

        # Check that either parameter is in both signatures, i.e. it moved and was not just renamed
        if any(name in old_signature.parameters and name in new_signature.parameters for name in (former, current)):
            return position

    return None


def _call_breakages(
    symbol: JSSymbol,
    old_signature: JSSignature,
    old_deprecated_forms: list[JSCallForm],
    new_signature: JSSignature,
    new_deprecated_forms: list[JSCallForm],
    since: str,
) -> list[JSSignatureBreakage]:
    """Find how the calls written for a signature of a function break against another signature of it.

    Args:
        symbol (JSSymbol): The function.
        old_signature (JSSignature): Signature the calls were written for.
        old_deprecated_forms (list[JSCallForm]): Deprecated call forms that the
            function accepted when it had ``old_signature``.
        new_signature (JSSignature): Signature the calls are made against.
        new_deprecated_forms (list[JSCallForm]): Deprecated call forms that the
            function accepts with ``new_signature``.
        since (str): OctoPrint version from which the calls break.

    Returns:
        list[JSSignatureBreakage]: Breakages of the calls, empty when they all
            may still work.

    """
    breakages = []

    # Report a moved parameter, unless the function may still accept the arguments in the former order
    position = _rebound_position(old_signature, new_signature)
    if position is not None and not new_signature.remaps_arguments:
        # Leave out the calls passing more arguments than the function took, as they weren't written for it
        form = JSCallForm(min_arguments=position + 1, max_arguments=_max_arguments(old_signature))
        breakages.append(
            JSSignatureBreakage(
                symbol,
                JSSignatureBreakageKind.ARGUMENT_REBOUND,
                since,
                new_signature,
                form,
                position=position,
                parameter=old_signature.parameters[position],
                rebound_parameter=new_signature.parameters[position],
            ),
        )

    # Report the calls passing more arguments than the function reads or declares, if it read them before
    old_max, new_max = old_signature.max_read_arguments, _max_arguments(new_signature)
    reads_fewer = position is None and old_max is not None and new_max is not None and new_max < old_max
    if reads_fewer and new_max is not None:
        form = JSCallForm(min_arguments=new_max + 1)
        breakages.append(
            JSSignatureBreakage(symbol, JSSignatureBreakageKind.CALL_FORM_UNSUPPORTED, since, new_signature, form),
        )

    # Report the deprecated call forms that the function no longer accepts, unless it may still tell them apart
    if new_signature.checks_arguments or new_signature.remaps_arguments:
        return breakages
    for old_form in old_deprecated_forms:
        if old_form in new_deprecated_forms:
            continue

        # Leave out the calls that pass more arguments than the function reads, already reported above
        form = conjoin_call_forms(old_form, JSCallForm(max_arguments=new_max)) if reads_fewer else old_form
        if form is not None:
            breakages.append(
                JSSignatureBreakage(symbol, JSSignatureBreakageKind.CALL_FORM_UNSUPPORTED, since, new_signature, form),
            )
    return breakages


def find_signature_breakages(
    since: str,
    old_analysis: JSAnalysisResult,
    new_analysis: JSAnalysisResult,
) -> list[JSSignatureBreakage]:
    """Find how the calls written for an OctoPrint version break against another version.

    Args:
        since (str): OctoPrint version from which the calls break.
        old_analysis (JSAnalysisResult): JavaScript analysis result of the version
            the calls were written for.
        new_analysis (JSAnalysisResult): JavaScript analysis result of the version
            the calls are made against.

    Returns:
        list[JSSignatureBreakage]: Breakages of the calls to the functions that
            both versions define with a known signature, and to the observables
            that only the first version lets write.

    """
    old_deprecated_forms = _deprecated_call_forms(old_analysis)
    new_deprecated_forms = _deprecated_call_forms(new_analysis)

    breakages = []
    for ref, old in old_analysis.symbols.items():
        new = new_analysis.symbols.get(ref)
        if new is None:
            continue

        # Report an observable that can no longer be written, i.e. called with one argument
        if old.is_writable and new.is_writable is False:
            form = JSCallForm(min_arguments=1, max_arguments=1)
            breakages.append(
                JSSignatureBreakage(old.symbol, JSSignatureBreakageKind.WRITE_UNSUPPORTED, since, None, form),
            )

        # Report how the calls to a function break
        if old.signature is None or new.signature is None:
            continue
        breakages += _call_breakages(
            old.symbol,
            old.signature,
            old_deprecated_forms.get(ref, []),
            new.signature,
            new_deprecated_forms.get(ref, []),
            since,
        )
    return breakages
