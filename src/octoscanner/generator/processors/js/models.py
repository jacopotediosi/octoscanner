"""Changes between OctoPrint versions that break plugin JavaScript code."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.js.models import JSCallForm, JSSignature, JSSymbol


@dataclass(frozen=True)
class JSRemoval:
    """A symbol removed between two OctoPrint versions.

    Attributes:
        symbol (JSSymbol): Removed symbol.
        since (str): OctoPrint version where the symbol was removed (e.g. ``"2.0.0"``).

    """

    symbol: JSSymbol
    since: str


class JSSignatureBreakageKind(StrEnum):
    """Kinds of breakage in how a function can be called.

    - ``CALL_FORM_UNSUPPORTED``: the function no longer handles a way of
      calling it, either because it reads fewer arguments than before, or
      because it dropped the code that accepted a deprecated call form: calls
      of that form have their arguments ignored or taken for something else.
    - ``ARGUMENT_REBOUND``: a parameter moved to another position, and the
      function doesn't accept the arguments in the former order: the argument
      passed in the former place of the parameter sets a different one.
    - ``WRITE_UNSUPPORTED``: a Knockout observable that could be written by
      calling it with a value became one that can only be read: calls passing
      a value raise an error.
    """

    CALL_FORM_UNSUPPORTED = "call_form_unsupported"
    ARGUMENT_REBOUND = "argument_rebound"
    WRITE_UNSUPPORTED = "write_unsupported"


@dataclass(frozen=True)
class JSSignatureBreakage:
    """A way calls to a function misbehave, e.g. an argument that the function takes for a different parameter.

    Attributes:
        symbol (JSSymbol): The function.
        kind (JSSignatureBreakageKind): How calls break.
        since (str): OctoPrint version from which calls written for the
            previous version break (e.g. ``"2.0.0"``).
        signature (JSSignature | None): How the function takes its arguments in
            the OctoPrint version the breakage is described for, or ``None`` for
            an observable.
        call_form (JSCallForm): Call form of the calls that break.
        position (int | None): Zero-based position of the argument that sets a
            different parameter, for ``ARGUMENT_REBOUND``, or ``None`` for other
            kinds.
        parameter (str | None): Name of the parameter that the argument at
            ``position`` set before, or ``None`` for other kinds.
        rebound_parameter (str | None): Name of the parameter that the argument
            at ``position`` sets instead, or ``None`` for other kinds.

    """

    symbol: JSSymbol
    kind: JSSignatureBreakageKind
    since: str
    signature: JSSignature | None
    call_form: JSCallForm
    position: int | None = None
    parameter: str | None = None
    rebound_parameter: str | None = None

    @property
    def ref(self) -> str:
        """Unique name of what breaks, e.g. ``"settingsViewModel.requestData(local: function)"``."""
        if self.kind is JSSignatureBreakageKind.WRITE_UNSUPPORTED:
            return f"{self.symbol.ref}(write)"
        if self.position is not None:
            return f"{self.symbol.ref}(argument {self.position + 1})"
        return f"{self.symbol.ref}({self.call_form.label})"


@dataclass(frozen=True)
class JSCallbackRemoval:
    """A callback that OctoPrint stopped calling on the viewmodels between two versions.

    Attributes:
        name (str): Name of the callback, e.g. ``"onWizardTabChange"``.
        since (str): OctoPrint version that no longer calls the callback.

    """

    name: str
    since: str
