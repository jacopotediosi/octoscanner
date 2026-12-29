"""Breakages in how a member can be called or accessed."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

import griffe

from octoscanner.generator.processors.python.models import PythonSignatureBreakage, PythonSignatureBreakageKind

from .call_signatures import VARIADIC_PARAMETER_KINDS, VariadicParameter, call_signature

if TYPE_CHECKING:
    from collections.abc import Callable

    from .call_signatures import CallSignature


@dataclass(frozen=True)
class CallComparison:
    """Comparison of the calls written against a signature with another signature.

    Attributes:
        expected (CallSignature): Signature that calls are written against.
        actual (CallSignature): Signature to check the calls against.
        make_breakage (Callable[..., PythonSignatureBreakage]): Factory of
            breakages, taking only the breakage-specific fields, such as
            ``kind``.

    """

    expected: CallSignature
    actual: CallSignature
    make_breakage: Callable[..., PythonSignatureBreakage]

    def keyword_argument_breakage(self, keyword: str) -> PythonSignatureBreakage | None:
        """Detect how passing a keyword argument breaks against the actual signature.

        Args:
            keyword (str): Name of the keyword argument.

        Returns:
            PythonSignatureBreakage | None: Breakage of passing ``keyword``, or ``None``
                when the actual signature may accept ``keyword``.

        """
        actual = self.actual

        # Rule out keyword arguments a named parameter accepts
        if keyword in actual.named_keywords:
            return None

        # Report keyword arguments rejected for lack of `**kwargs`
        if actual.var_keyword is None:
            return self.make_breakage(kind=PythonSignatureBreakageKind.KEYWORD_REJECTED, parameter=keyword)

        # Report keyword arguments landing in a `**kwargs` that never reads them
        if not actual.var_keyword.undecidable and keyword not in actual.var_keyword.read_keys:
            return self.make_breakage(kind=PythonSignatureBreakageKind.KEYWORD_IGNORED, parameter=keyword)

        # Rule out keyword arguments `**kwargs` reads, or uses in ways that can't be known
        return None

    def unknown_keywords_breakage(self) -> PythonSignatureBreakage | None:
        """Detect whether arbitrary keyword arguments accepted by the expected signature break against the actual one.

        Returns:
            PythonSignatureBreakage | None: Breakage of passing the actual signature the
                arbitrary keyword arguments that the expected one accepts, or
                ``None`` when the actual signature accepts them too.

        """
        expected, actual = self.expected, self.actual

        # Rule out calls that couldn't pass arbitrary keyword arguments, or still can
        if expected.var_keyword is None or actual.var_keyword is not None:
            return None

        # Report breakages
        return self.make_breakage(
            kind=PythonSignatureBreakageKind.UNKNOWN_KEYWORDS_REJECTED,
            known_keywords=tuple(sorted({*actual.named_keywords, *expected.accepted_keywords})),
        )

    def positional_argument_breakage(self, position: int, intended_parameter: str) -> PythonSignatureBreakage | None:
        """Detect how a positional argument breaks against the actual signature.

        Args:
            position (int): Zero-based position of the argument.
            intended_parameter (str): Name of the parameter the argument is meant to set.

        Returns:
            PythonSignatureBreakage | None: Breakage of the positional argument at
                ``position``, or ``None`` when that argument may still set
                ``intended_parameter``.

        """
        actual = self.actual

        # Find the parameter the argument binds to
        bound_parameter = actual.positional[position] if position < len(actual.positional) else actual.var_positional

        # Report arguments with no parameter to bind to
        if bound_parameter is None:
            return self.make_breakage(
                kind=PythonSignatureBreakageKind.POSITIONAL_REJECTED,
                parameter=intended_parameter,
                position=position,
            )

        # Rule out arguments that still set the intended parameter
        if bound_parameter.name == intended_parameter:
            return None

        # Report arguments landing in an `*args` the body never uses
        if isinstance(bound_parameter, VariadicParameter):
            if bound_parameter.used:
                return None
            return self.make_breakage(
                kind=PythonSignatureBreakageKind.POSITIONAL_IGNORED,
                parameter=intended_parameter,
                position=position,
            )

        # Report a differently named parameter only when a `**kwargs` shim sends the intended one elsewhere,
        # since otherwise it may be a rename
        destinations = actual.var_keyword.key_destinations.get(intended_parameter) if actual.var_keyword else None
        if destinations and bound_parameter.name not in destinations:
            return self.make_breakage(
                kind=PythonSignatureBreakageKind.POSITIONAL_REBOUND,
                parameter=intended_parameter,
                position=position,
                rebound_parameter=bound_parameter.name,
            )

        return None

    def _replaces_removed_parameter(self, position: int | None) -> bool:
        """Return whether a parameter added to the actual signature replaces a required parameter removed from it.

        Args:
            position (int | None): Zero-based position of the added parameter, or
                ``None`` when it is keyword-only.

        Returns:
            bool: Whether the parameter added at ``position`` replaces a required
                parameter that the actual signature removed from the expected one.

        """
        expected, actual = self.expected, self.actual

        # Rule out a `**kwargs` accepting the removed name, which leaves the added parameter unset
        if actual.var_keyword is not None:
            return False

        # Take the parameters the added one may replace: the one at its position, or any keyword-only one
        if position is None:
            candidates = [p for p in expected.parameters if p.kind is griffe.ParameterKind.keyword_only]
        else:
            candidates = expected.positional[position : position + 1]

        # Check whether one of them was required and removed
        return any(p.required and actual.parameter(p.name) is None for p in candidates)

    def required_breakages(self) -> list[PythonSignatureBreakage]:
        """Detect the parameters that the actual signature requires but calls don't pass.

        For example, a parameter that the actual signature adds without a default value.

        Returns:
            list[PythonSignatureBreakage]: One breakage for each parameter that the actual
                signature requires but calls written against the expected one
                don't pass.

        """
        expected, actual = self.expected, self.actual
        breakages = []

        # Collect one breakage per required parameter calls don't pass
        for parameter in actual.parameters:
            # Rule out the parameters calls don't have to pass
            if parameter.kind in VARIADIC_PARAMETER_KINDS or not parameter.required:
                continue

            # Look the parameter up in both signatures
            position = actual.position(parameter.name)
            expected_parameter = expected.parameter(parameter.name)

            # Rule out a parameter taking the place of a required one, which calls already pass
            if expected_parameter is None and self._replaces_removed_parameter(position):
                continue

            # Rule out a parameter calls already had to pass, unless it moved out of reach of its positional argument
            if expected_parameter is not None and expected_parameter.required:
                expected_position = expected.position(parameter.name)
                if position is None or expected_position is None or position <= expected_position:
                    continue

            # Report the parameter
            breakages.append(
                self.make_breakage(
                    kind=PythonSignatureBreakageKind.ARGUMENT_REQUIRED,
                    parameter=parameter.name,
                    position=position,
                ),
            )

        return breakages


def call_breakages(
    old_function: griffe.Function,
    new_function: griffe.Function,
    make_breakage: Callable[..., PythonSignatureBreakage],
) -> list[PythonSignatureBreakage]:
    """Detect how calls written against ``old_function`` break against ``new_function``.

    Args:
        old_function (griffe.Function): Function that calls are written against.
        new_function (griffe.Function): Function to check the calls against.
        make_breakage (Callable[..., PythonSignatureBreakage]): Factory of
            breakages, taking only the breakage-specific fields, such as
            ``kind``.

    Returns:
        list[PythonSignatureBreakage]: The ways calls written against ``old_function``
            break against ``new_function``.

    """
    # Read how each version of the function binds call arguments
    old, new = call_signature(old_function), call_signature(new_function)
    comparison = CallComparison(old, new, make_breakage)

    # Check keyword arguments: named parameters, plus keys a `**kwargs` shim read
    breakages = [comparison.keyword_argument_breakage(keyword) for keyword in old.accepted_keywords]

    # Check arbitrary keyword arguments
    breakages.append(comparison.unknown_keywords_breakage())

    # Check positional arguments
    positional_breakages = (
        comparison.positional_argument_breakage(position, parameter.name)
        for position, parameter in enumerate(old.positional)
    )
    positional_breakage = next(filter(None, positional_breakages), None)
    if positional_breakage is None and old.var_positional is not None and new.var_positional is None:
        positional_breakage = make_breakage(
            kind=PythonSignatureBreakageKind.POSITIONAL_REJECTED,
            parameter=old.var_positional.name,
            position=len(new.positional),
        )
    breakages.append(positional_breakage)

    # Check required parameters
    breakages.extend(comparison.required_breakages())

    # Check whether the function became a coroutine function
    if "async" in new_function.labels and "async" not in old_function.labels:
        breakages.append(make_breakage(kind=PythonSignatureBreakageKind.BECAME_COROUTINE))

    # Return only breakages
    return [breakage for breakage in breakages if breakage is not None]
