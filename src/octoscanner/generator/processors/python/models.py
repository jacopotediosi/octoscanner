"""Changes between OctoPrint versions that break plugin Python code."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from octoscanner.generator.analyzers.python.models import PythonSymbol, build_fqn


class PythonSignatureBreakageKind(StrEnum):
    """Kinds of breakage in how a member can be called or accessed.

    - ``KEYWORD_REJECTED``: a keyword argument the member accepted, as a
      parameter or as a key read from ``**kwargs``, can no longer be passed by
      name (the parameter was removed or made positional-only, or ``**kwargs``
      was removed) and the member has no ``**kwargs``: ``member(kw=...)``
      raises ``TypeError``.
    - ``KEYWORD_IGNORED``: a keyword argument the member accepted, as a
      parameter or as a key read from ``**kwargs``, now lands in a ``**kwargs``
      that neither reads that key nor is forwarded: ``member(kw=...)`` is
      accepted, but the value is silently ignored.
    - ``POSITIONAL_REJECTED``: the member accepts fewer positional arguments
      than before (a positional parameter was removed or made keyword-only, or
      ``*args`` was removed), with no ``*args`` to receive the extra ones:
      calls passing them raise ``TypeError``.
    - ``POSITIONAL_IGNORED``: a positional parameter was removed or made
      keyword-only, so the argument passed in its place lands in an ``*args``
      the member never uses: that argument is silently ignored.
    - ``POSITIONAL_REBOUND``: a positional parameter was replaced by another
      one, while a ``**kwargs`` shim, i.e. code reading the old parameter from
      ``**kwargs``, still accepts it by name and assigns it elsewhere: the
      argument passed in its place sets a different parameter than before.
    - ``ARGUMENT_REQUIRED``: a parameter was added without a default, lost its
      default, or moved to a later position, out of reach of the positional
      argument that set it: calls that don't pass it raise ``TypeError``.
    - ``UNKNOWN_KEYWORDS_REJECTED``: ``**kwargs`` was removed: keyword
      arguments other than the named parameters raise ``TypeError``.
    - ``CALL_FORM_REMOVED``: a method became a property that doesn't return a
      callable shim, or a property stopped returning one: ``member()`` no
      longer works while ``member`` still does.
    - ``VALUE_FORM_REMOVED``: a property, or an attribute assigned a literal
      or a container display, became a method: reading ``member`` returns the
      method instead of a value.
    - ``BECAME_COROUTINE``: a function became a coroutine function
      (``async def``): ``member(...)`` returns a coroutine that does nothing
      until awaited.
    """

    KEYWORD_REJECTED = "keyword_rejected"
    KEYWORD_IGNORED = "keyword_ignored"
    POSITIONAL_REJECTED = "positional_rejected"
    POSITIONAL_IGNORED = "positional_ignored"
    POSITIONAL_REBOUND = "positional_rebound"
    ARGUMENT_REQUIRED = "argument_required"
    UNKNOWN_KEYWORDS_REJECTED = "unknown_keywords_rejected"
    CALL_FORM_REMOVED = "call_form_removed"
    VALUE_FORM_REMOVED = "value_form_removed"
    BECAME_COROUTINE = "became_coroutine"


KEYWORD_BREAKAGE_KINDS = frozenset(
    (PythonSignatureBreakageKind.KEYWORD_REJECTED, PythonSignatureBreakageKind.KEYWORD_IGNORED),
)
"""Kinds of the breakages about a keyword argument."""

POSITIONAL_BREAKAGE_KINDS = frozenset(
    (
        PythonSignatureBreakageKind.POSITIONAL_REJECTED,
        PythonSignatureBreakageKind.POSITIONAL_IGNORED,
        PythonSignatureBreakageKind.POSITIONAL_REBOUND,
    ),
)
"""Kinds of the breakages about a positional argument."""

ACCESS_FORM_BREAKAGE_KINDS = frozenset(
    (PythonSignatureBreakageKind.CALL_FORM_REMOVED, PythonSignatureBreakageKind.VALUE_FORM_REMOVED),
)
"""Kinds of the breakages about whether a member is called or read."""


@dataclass(frozen=True)
class PythonRemoval:
    """A symbol removed between two OctoPrint versions.

    Attributes:
        symbol (PythonSymbol): Removed symbol.
        since (str): OctoPrint version where the symbol was removed (e.g. ``"1.8.0"``).

    Examples:
        >>> removal = PythonRemoval(
        ...     symbol=PythonSymbol("oldMethod", PythonSymbolKind.FUNCTION, "PrinterInterface", "octoprint.printer"),
        ...     since="1.8.0",
        ... )

    """

    symbol: PythonSymbol
    since: str


@dataclass(frozen=True)
class PythonSignatureBreakage:
    """A way calls or accesses to a member fail or misbehave, e.g. a keyword argument the member rejects.

    Attributes:
        name (str): Member name (e.g. ``"add_file"``).
        kind (PythonSignatureBreakageKind): How calls or accesses break.
        since (str): OctoPrint version from which calls written for the
            previous version break (e.g. ``"1.8.0"``).
        class_name (str | None): Enclosing class name, or ``None`` for
            module-level members.
        module_path (str): Dotted module path (e.g. ``"octoprint.filemanager"``).
        parameter (str | None): Name of the parameter the breakage is about (e.g.
            the rejected keyword, or the parameter a positional argument is
            meant to set), or ``None`` for kinds not about a single parameter.
        position (int | None): Zero-based index of the positional argument the
            breakage is about, or, for ``ARGUMENT_REQUIRED``, of the positional
            argument that would set the required parameter. ``None`` for kinds
            not about a positional argument, and for keyword-only required
            parameters.
        rebound_parameter (str | None): Name of the parameter that the
            positional argument at ``position`` sets instead of ``parameter``,
            for ``POSITIONAL_REBOUND``, or ``None`` for other kinds.
        known_keywords (tuple[str, ...]): Keyword arguments an
            ``UNKNOWN_KEYWORDS_REJECTED`` breakage leaves out: those the member
            accepts by name, and those a ``KEYWORD_REJECTED`` breakage reports.
            Empty for other kinds.

    Examples:
        >>> breakage = PythonSignatureBreakage(
        ...     name="add_file",
        ...     kind=PythonSignatureBreakageKind.KEYWORD_REJECTED,
        ...     since="1.10.0",
        ...     class_name="FileManager",
        ...     module_path="octoprint.filemanager",
        ...     parameter="destination",
        ... )
        >>> breakage = PythonSignatureBreakage(
        ...     name="connect",
        ...     kind=PythonSignatureBreakageKind.POSITIONAL_REBOUND,
        ...     since="2.0.0",
        ...     class_name="Printer",
        ...     module_path="octoprint.printer.standard",
        ...     parameter="port",
        ...     position=0,
        ...     rebound_parameter="connector",
        ... )

    """

    name: str
    kind: PythonSignatureBreakageKind
    since: str
    class_name: str | None
    module_path: str
    parameter: str | None = None
    position: int | None = None
    rebound_parameter: str | None = None
    known_keywords: tuple[str, ...] = ()

    @property
    def constructor_class(self) -> str | None:
        """Name of the class whose constructor the breakage is about, or ``None`` when it isn't about a constructor."""
        return self.class_name if self.name == "__init__" else None

    @property
    def ref(self) -> str:
        """FQN of the member the breakage is about, or of its class for a constructor, called as ``ClassName(...)``."""
        constructor_class = self.constructor_class
        if constructor_class is not None:
            return build_fqn(constructor_class, None, self.module_path)
        return build_fqn(self.name, self.class_name, self.module_path)
