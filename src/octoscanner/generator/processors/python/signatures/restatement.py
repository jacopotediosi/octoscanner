"""Restate signature breakages for the latest OctoPrint version."""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING

import griffe

from octoscanner.generator.analyzers.python.griffe_utils import has_reliable_definition
from octoscanner.generator.processors.python.models import (
    ACCESS_FORM_BREAKAGE_KINDS,
    POSITIONAL_BREAKAGE_KINDS,
    SignatureBreakage,
    SignatureBreakageKind,
)

from .breakages import CallComparison
from .call_signatures import VARIADIC_PARAMETER_KINDS, call_signature
from .refs import member_from_ref

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.python.models import PythonAnalysisResult

    from .call_signatures import CallSignature


def _access_form_breakage_holds(
    breakage: SignatureBreakage,
    latest_member: griffe.Object | griffe.Alias,
    latest_property_shims: set[tuple[str, str, str]],
) -> bool:
    """Return whether a breakage in how a member is accessed holds in the latest OctoPrint version.

    Args:
        breakage (SignatureBreakage): Breakage of kind ``CALL_FORM_REMOVED`` or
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
    if breakage.kind is SignatureBreakageKind.CALL_FORM_REMOVED:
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
) -> SignatureBreakage | None:
    """Restate a required argument breakage for the latest OctoPrint version.

    Args:
        parameter (str): Name of the parameter the breakage is about.
        position (int | None): Zero-based position of the positional argument
            that sets ``parameter``, or ``None`` when no positional argument can
            set ``parameter``.
        comparison (CallComparison): Comparison of the signature that calls are
            written against with the latest signature, to restate the breakage for.

    Returns:
        SignatureBreakage | None: Breakage of the calls lacking ``parameter``,
            or its replacement, in the latest signature, or ``None`` when the
            latest signature requires neither.

    """
    base, latest = comparison.expected, comparison.actual

    # Look the parameter up in the latest signature
    latest_parameter = latest.parameter(parameter)

    # Take the new parameter at the same position when the latest signature lacks the parameter
    if latest_parameter is None and position is not None and position < len(latest.positional):
        candidate = latest.positional[position]
        if base.parameter(candidate.name) is None:
            latest_parameter = candidate

    # Rule out a parameter the latest signature doesn't require
    if latest_parameter is None or latest_parameter.kind in VARIADIC_PARAMETER_KINDS or not latest_parameter.required:
        return None

    # Report the breakage
    return comparison.make_breakage(
        kind=SignatureBreakageKind.ARGUMENT_REQUIRED,
        parameter=latest_parameter.name,
        position=latest.position(latest_parameter.name),
    )


def _restate_keyword_breakage(keyword: str, comparison: CallComparison) -> SignatureBreakage | None:
    """Restate a keyword argument breakage for the latest OctoPrint version.

    Args:
        keyword (str): Name of the keyword argument.
        comparison (CallComparison): Comparison of the signature that calls are
            written against with the latest signature, to restate the breakage for.

    Returns:
        SignatureBreakage | None: Breakage of the calls passing ``keyword`` to
            the latest signature, or ``None`` when the latest signature may
            accept ``keyword``.

    """
    base, latest = comparison.expected, comparison.actual

    # Check the keyword argument against the latest signature
    keyword_breakage = comparison.keyword_argument_breakage(keyword)

    # Report the keyword argument breakage, unless `**kwargs` now absorbs a keyword that set a required parameter
    base_parameter = base.parameter(keyword)
    absorbed = latest.var_keyword is not None and keyword not in latest.named_keywords
    if not absorbed or base_parameter is None or not base_parameter.required:
        return keyword_breakage

    # Report the new required parameter replacing the keyword, falling back to the keyword argument breakage
    required_breakage = _restate_required_breakage(keyword, base.position(keyword), comparison)
    return required_breakage or keyword_breakage


def _restate_call_breakage(
    breakage: SignatureBreakage,
    base: CallSignature,
    latest: CallSignature,
) -> SignatureBreakage | None:
    """Restate a breakage about call arguments for the latest OctoPrint version.

    Args:
        breakage (SignatureBreakage): Breakage about keyword, positional or required
            arguments.
        base (CallSignature): Signature that calls are written against.
        latest (CallSignature): Signature to restate ``breakage`` for.

    Returns:
        SignatureBreakage | None: ``breakage`` restated for ``latest``, or
            ``None`` when ``latest`` undid ``breakage``.

    """
    # Build the breakage factory for the member
    make_breakage = partial(
        SignatureBreakage,
        name=breakage.name,
        since=breakage.since,
        class_name=breakage.class_name,
        module_path=breakage.module_path,
    )
    comparison = CallComparison(base, latest, make_breakage)

    # Restate arbitrary keyword argument breakages
    if breakage.kind is SignatureBreakageKind.UNKNOWN_KEYWORDS_REJECTED:
        return comparison.unknown_keywords_breakage()

    # Report breakages without a parameter unchanged, since they can't be restated
    if breakage.parameter is None:
        return breakage

    # Restate required argument breakages
    if breakage.kind is SignatureBreakageKind.ARGUMENT_REQUIRED:
        return _restate_required_breakage(breakage.parameter, breakage.position, comparison)

    # Restate positional argument breakages
    if breakage.kind in POSITIONAL_BREAKAGE_KINDS and breakage.position is not None:
        return comparison.positional_argument_breakage(breakage.position, breakage.parameter)

    # Restate keyword argument breakages
    return _restate_keyword_breakage(breakage.parameter, comparison)


def restate_signature_breakage(
    breakage: SignatureBreakage,
    base_results: PythonAnalysisResult,
    latest_results: PythonAnalysisResult,
) -> SignatureBreakage | None:
    """Restate a breakage for the latest OctoPrint version.

    Args:
        breakage (SignatureBreakage): Breakage to restate.
        base_results (PythonAnalysisResult): Analysis result of the OctoPrint
            version that calls are written against.
        latest_results (PythonAnalysisResult): Analysis result of the OctoPrint
            version to restate ``breakage`` for.

    Returns:
        SignatureBreakage | None: ``breakage`` restated for the OctoPrint
            version of ``latest_results``, ``breakage`` itself when ``breakage``
            can't be checked against ``latest_results``, or ``None`` when
            ``breakage`` may no longer hold.

    """
    # Look the member up in both versions
    ref = breakage.ref
    base_member = member_from_ref(base_results.griffe_module, ref)
    latest_member = member_from_ref(latest_results.griffe_module, ref)

    # Report the breakage unchanged when the latest version lacks the member: removal rules cover it
    if latest_member is None:
        return breakage

    # Rule out breakages whose member may be defined differently at run time in either version
    if not all(has_reliable_definition(member) for member in (base_member, latest_member) if member is not None):
        return None

    # Restate breakages about whether the member is called or read
    if breakage.kind in ACCESS_FORM_BREAKAGE_KINDS:
        holds = _access_form_breakage_holds(breakage, latest_member, latest_results.callable_property_shims)
        return breakage if holds else None

    # Report the breakage unchanged when the member isn't a function in both versions: access form breakages cover it
    if not isinstance(base_member, griffe.Function) or not isinstance(latest_member, griffe.Function):
        return breakage

    # Restate the breakage of a member that became a coroutine function
    if breakage.kind is SignatureBreakageKind.BECAME_COROUTINE:
        return breakage if "async" in latest_member.labels else None

    # Restate breakages about call arguments
    return _restate_call_breakage(breakage, call_signature(base_member), call_signature(latest_member))
