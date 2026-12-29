"""Restate signature breakages for the latest OctoPrint version."""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING

import griffe

from octoscanner.generator.analyzers.python.griffe_utils import has_reliable_definition
from octoscanner.generator.processors.python.models import (
    ACCESS_FORM_BREAKAGE_KINDS,
    POSITIONAL_BREAKAGE_KINDS,
    PythonSignatureBreakage,
    PythonSignatureBreakageKind,
)

from .breakages import CallComparison
from .call_signatures import VARIADIC_PARAMETER_KINDS, call_signature
from .refs import member_from_ref

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.python.models import PythonAnalysisResult

    from .call_signatures import CallSignature


def _access_form_breakage_holds(
    breakage: PythonSignatureBreakage,
    latest_member: griffe.Object | griffe.Alias,
    latest_property_shims: set[tuple[str, str, str]],
) -> bool:
    """Return whether a breakage in how a member is accessed holds in the latest OctoPrint version.

    Args:
        breakage (PythonSignatureBreakage): Breakage of kind ``CALL_FORM_REMOVED`` or
            ``VALUE_FORM_REMOVED``.
        latest_member (griffe.Object | griffe.Alias): Member ``breakage`` is
            about, as defined in the OctoPrint version to check ``breakage``
            against.
        latest_property_shims (set[tuple[str, str, str]]): Properties returning
            a callable shim in the OctoPrint version to check ``breakage``
            against, as ``(module_path, class_name, name)`` triples.

    Returns:
        bool: Whether ``breakage`` still holds in the OctoPrint version of ``latest_member``.

    """
    # Check whether a member that stopped being callable is still not callable
    if breakage.kind is PythonSignatureBreakageKind.CALL_FORM_REMOVED:
        return not (
            isinstance(latest_member, griffe.Function)
            or (breakage.module_path, breakage.class_name, breakage.name) in latest_property_shims
        )

    # Check whether a member that stopped being readable as a value is still a method
    return isinstance(latest_member, griffe.Function)


def _restate_required_breakage(
    parameter: str,
    position: int | None,
    comparison: CallComparison,
) -> PythonSignatureBreakage | None:
    """Restate a required argument breakage for the latest OctoPrint version.

    Args:
        parameter (str): Name of the parameter the breakage is about.
        position (int | None): Zero-based position of the positional argument
            that sets ``parameter``, or ``None`` when no positional argument can
            set ``parameter``.
        comparison (CallComparison): Comparison of the signature that calls are
            written against with the latest signature, to restate the breakage for.

    Returns:
        PythonSignatureBreakage | None: Breakage of the calls lacking ``parameter``,
            or its replacement, in the latest signature, or ``None`` when the
            latest signature requires neither.

    """
    expected, actual = comparison.expected, comparison.actual

    # Look the parameter up in the latest signature
    actual_parameter = actual.parameter(parameter)

    # Take the new parameter at the same position when the latest signature lacks the parameter
    if actual_parameter is None and position is not None and position < len(actual.positional):
        candidate = actual.positional[position]
        if expected.parameter(candidate.name) is None:
            actual_parameter = candidate

    # Rule out a parameter the latest signature doesn't require
    if actual_parameter is None or actual_parameter.kind in VARIADIC_PARAMETER_KINDS or not actual_parameter.required:
        return None

    # Report the breakage
    return comparison.make_breakage(
        kind=PythonSignatureBreakageKind.ARGUMENT_REQUIRED,
        parameter=actual_parameter.name,
        position=actual.position(actual_parameter.name),
    )


def _restate_keyword_breakage(keyword: str, comparison: CallComparison) -> PythonSignatureBreakage | None:
    """Restate a keyword argument breakage for the latest OctoPrint version.

    Args:
        keyword (str): Name of the keyword argument.
        comparison (CallComparison): Comparison of the signature that calls are
            written against with the latest signature, to restate the breakage for.

    Returns:
        PythonSignatureBreakage | None: Breakage of the calls passing ``keyword`` to
            the latest signature, or ``None`` when the latest signature may
            accept ``keyword``.

    """
    expected, actual = comparison.expected, comparison.actual

    # Check the keyword argument against the latest signature
    keyword_breakage = comparison.keyword_argument_breakage(keyword)

    # Report the keyword argument breakage, unless `**kwargs` now absorbs a keyword that set a required parameter
    expected_parameter = expected.parameter(keyword)
    absorbed = actual.var_keyword is not None and keyword not in actual.named_keywords
    if not absorbed or expected_parameter is None or not expected_parameter.required:
        return keyword_breakage

    # Report the new required parameter replacing the keyword, falling back to the keyword argument breakage
    required_breakage = _restate_required_breakage(keyword, expected.position(keyword), comparison)
    return required_breakage or keyword_breakage


def _restate_call_breakage(
    breakage: PythonSignatureBreakage,
    old: CallSignature,
    latest: CallSignature,
) -> PythonSignatureBreakage | None:
    """Restate a breakage about call arguments for the latest OctoPrint version.

    Args:
        breakage (PythonSignatureBreakage): Breakage about keyword, positional or required
            arguments.
        old (CallSignature): Signature that calls are written against.
        latest (CallSignature): Signature to restate ``breakage`` for.

    Returns:
        PythonSignatureBreakage | None: ``breakage`` restated for ``latest``, or
            ``None`` when ``latest`` undid ``breakage``.

    """
    # Build the breakage factory for the member
    make_breakage = partial(
        PythonSignatureBreakage,
        name=breakage.name,
        since=breakage.since,
        class_name=breakage.class_name,
        module_path=breakage.module_path,
    )
    comparison = CallComparison(old, latest, make_breakage)

    # Restate arbitrary keyword argument breakages
    if breakage.kind is PythonSignatureBreakageKind.UNKNOWN_KEYWORDS_REJECTED:
        return comparison.unknown_keywords_breakage()

    # Report breakages without a parameter unchanged, since they can't be restated
    if breakage.parameter is None:
        return breakage

    # Restate required argument breakages
    if breakage.kind is PythonSignatureBreakageKind.ARGUMENT_REQUIRED:
        return _restate_required_breakage(breakage.parameter, breakage.position, comparison)

    # Restate positional argument breakages
    if breakage.kind in POSITIONAL_BREAKAGE_KINDS and breakage.position is not None:
        return comparison.positional_argument_breakage(breakage.position, breakage.parameter)

    # Restate keyword argument breakages
    return _restate_keyword_breakage(breakage.parameter, comparison)


def restate_signature_breakage(
    breakage: PythonSignatureBreakage,
    old_analysis: PythonAnalysisResult,
    latest_analysis: PythonAnalysisResult,
) -> PythonSignatureBreakage | None:
    """Restate a breakage for the latest OctoPrint version.

    Args:
        breakage (PythonSignatureBreakage): Breakage to restate.
        old_analysis (PythonAnalysisResult): Analysis result of the OctoPrint
            version that calls are written against.
        latest_analysis (PythonAnalysisResult): Analysis result of the OctoPrint
            version to restate ``breakage`` for.

    Returns:
        PythonSignatureBreakage | None: ``breakage`` restated for the OctoPrint
            version of ``latest_analysis``, ``breakage`` itself when ``breakage``
            can't be checked against ``latest_analysis``, or ``None`` when
            ``breakage`` may no longer hold.

    """
    # Look the member up in both versions
    ref = breakage.ref
    old_member = member_from_ref(old_analysis.griffe_module, ref)
    latest_member = member_from_ref(latest_analysis.griffe_module, ref)

    # Report the breakage unchanged when the latest version lacks the member: removal rules cover it
    if latest_member is None:
        return breakage

    # Rule out breakages whose member may be defined differently at run time in either version
    if not all(has_reliable_definition(member) for member in (old_member, latest_member) if member is not None):
        return None

    # Restate breakages about whether the member is called or read
    if breakage.kind in ACCESS_FORM_BREAKAGE_KINDS:
        holds = _access_form_breakage_holds(breakage, latest_member, latest_analysis.callable_property_shims)
        return breakage if holds else None

    # Report the breakage unchanged when the member isn't a function in both versions: access form breakages cover it
    if not isinstance(old_member, griffe.Function) or not isinstance(latest_member, griffe.Function):
        return breakage

    # Restate the breakage of a member that became a coroutine function
    if breakage.kind is PythonSignatureBreakageKind.BECAME_COROUTINE:
        return breakage if "async" in latest_member.labels else None

    # Restate breakages about call arguments
    return _restate_call_breakage(breakage, call_signature(old_member), call_signature(latest_member))
