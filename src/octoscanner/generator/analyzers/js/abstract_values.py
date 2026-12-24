"""Abstract values of JavaScript code, i.e. what is known of its values without running it."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, ClassVar

from .tree_sitter_utils import parameter_names

if TYPE_CHECKING:
    from tree_sitter import Node

    from .models import JSSymbol


UNKNOWN = object()
"""A value that can't be known from the code, e.g. the result of a call to a function of the browser."""

UNDEFINED = object()
"""JavaScript's ``undefined`` or ``null``, e.g. an argument not passed."""


@dataclass(eq=False)
class Scope:
    """The variables declared by a piece of JavaScript code, e.g. a file, a function call or a block, and their values.

    Attributes:
        parent (Scope | None): Enclosing scope, if any.
        this (object): Value of ``this``.
        file_path (str): Path of the file containing the code.
        names (dict[str, object]): Value of each name declared in the scope.
        serial (int): Number of scopes created before the scope.

    """

    created: ClassVar[int] = 0
    """Number of scopes created."""

    parent: Scope | None
    this: object
    file_path: str
    names: dict[str, object] = field(default_factory=dict)
    serial: int = field(init=False)

    def __post_init__(self) -> None:
        """Set the serial of the scope."""
        self.serial = Scope.created
        Scope.created += 1

    def lookup(self, name: str) -> object | None:
        """Return the value of a name declared in this scope or in an enclosing one, or ``None`` if none declares it."""
        scope = self
        while scope is not None:
            if name in scope.names:
                return scope.names[name]
            scope = scope.parent
        return None

    def declare(self, name: str, value: object) -> None:
        """Declare a name in the scope."""
        self.names[name] = value

    def declaring_scope(self, name: str) -> Scope:
        """Return the closest scope that declares a name, or else this one."""
        scope = self
        while scope is not None:
            if name in scope.names:
                return scope
            scope = scope.parent
        return self


@dataclass(frozen=True, eq=False)
class Closure:
    """A function, with the scope it was created in.

    Attributes:
        node (Node): Syntax node of the function.
        scope (Scope): Scope the function was created in.

    """

    node: Node
    scope: Scope

    @property
    def key(self) -> tuple[str, int, int]:
        """File path, start and end of the function in the source code, which identify its code."""
        return (self.scope.file_path, self.node.start_byte, self.node.end_byte)

    def call_scope(self, this: object, arguments: list[object] | None) -> Scope:
        """Create the scope of a call of the function.

        Args:
            this (object): Value of ``this`` in the call. Ignored for an arrow
                function, which keeps the ``this`` of the scope it was created in.
            arguments (list[object] | None): Values of the arguments of the call,
                or ``None`` if unknown.

        Returns:
            Scope: Scope of the call, declaring the parameters of the function.

        """
        # Keep the `this` of the enclosing scope for an arrow function, which has none of its own
        is_arrow_function = self.node.type == "arrow_function"
        scope = Scope(self.scope, self.scope.this if is_arrow_function else this, self.scope.file_path)

        # Declare `arguments`, through which a function reads its arguments by position, unless it is an arrow function
        if not is_arrow_function:
            scope.declare("arguments", UNKNOWN if arguments is None else Arguments(tuple(arguments)))

        # Declare each parameter with its argument: unknown if the arguments are, undefined if not passed
        for position, name in enumerate(parameter_names(self.node)):
            if name is None:
                continue
            if arguments is None:
                scope.declare(name, UNKNOWN)
            else:
                scope.declare(name, arguments[position] if position < len(arguments) else UNDEFINED)
        return scope


@dataclass(eq=False)
class ObjectLiteral:
    """An object literal, with the scope it was created in.

    Attributes:
        node (Node): Syntax node of the object literal.
        scope (Scope): Scope the object literal was created in.
        assigned (dict[str, object]): Values given to its properties after its
            creation, by name.
        has_unknown_properties (bool): Whether a value was assigned to a property
            of unknown name after its creation, e.g. ``o[key] = 1``, so that any
            property may have changed.

    """

    node: Node
    scope: Scope
    assigned: dict[str, object] = field(default_factory=dict)
    has_unknown_properties: bool = False


@dataclass(frozen=True)
class ClientClass:
    """A class of OctoPrint's JavaScript client, e.g. ``OctoPrintPrinterClient``.

    Attributes:
        name (str): Name of the class.
        instance (JSSymbol): Symbol holding the instance of the class, e.g.
            ``OctoPrint.printer`` for ``OctoPrintPrinterClient``, or ``OctoPrint``
            for ``OctoPrintClient``.

    """

    name: str
    instance: JSSymbol


@dataclass(frozen=True)
class ViewmodelDependencies:
    """The viewmodels that OctoPrint passes to the constructor of a viewmodel, by position.

    Attributes:
        names (tuple[str | None, ...]): Name of each of those viewmodels, in
            order, or ``None`` for those whose name is unknown.

    """

    names: tuple[str | None, ...]


@dataclass(frozen=True)
class Arguments:
    """JavaScript's ``arguments`` object, i.e. the values passed to a function call.

    Attributes:
        values (tuple[object, ...]): Values of the arguments, in order.

    """

    values: tuple[object, ...]


@dataclass(frozen=True)
class Alternatives:
    """A value known to be one of several, e.g. the value of a variable assigned in a branch of an ``if``.

    Attributes:
        values (tuple[object, ...]): The different values that the value may be.

    """

    values: tuple[object, ...]


def truthiness(value: object) -> bool | None:
    """Return whether a value is truthy.

    Args:
        value (object): The value.

    Returns:
        bool | None: Whether ``value`` is truthy, or ``None`` if that is not known.

    Examples:
        >>> truthiness("a"), truthiness(0), truthiness(UNKNOWN)
        (True, False, None)

    """
    # Evaluate strings, booleans and numbers as Python does, and `undefined` as false
    if isinstance(value, (str, bool, int)):
        return bool(value)
    if value is UNDEFINED:
        return False

    # Take functions and objects as truthy, even when empty, as JavaScript does
    if isinstance(value, (Closure, ObjectLiteral, ClientClass, ViewmodelDependencies, Arguments)):
        return True

    # Take the truthiness that all the alternatives share, if they do
    if isinstance(value, Alternatives):
        truths = {truthiness(alternative) for alternative in value.values}
        return truths.pop() if len(truths) == 1 else None
    return None


def alternatives(value: object) -> tuple[object, ...]:
    """Return the values that a value may be.

    Args:
        value (object): The value.

    Returns:
        tuple[object, ...]: Each value that ``value`` may be, or ``value`` alone.

    Examples:
        >>> alternatives("a"), alternatives(Alternatives(("a", "b")))
        (('a',), ('a', 'b'))

    """
    return value.values if isinstance(value, Alternatives) else (value,)


def one_of(values: list[object]) -> object:
    """Combine some possible values into a single value.

    Args:
        values (list[object]): The values, at least one.

    Returns:
        object: The single value when all ``values`` are equal, or else an
            ``Alternatives`` of the different values.

    Examples:
        >>> one_of(["a", "a"]), one_of(["a", "b", "a"]), one_of([1, True])
        ('a', Alternatives(values=('a', 'b')), Alternatives(values=(1, True)))

    """
    # Collect the different values, comparing their types too, as `1 == True` in Python
    different: list[object] = []
    for value in values:
        for alternative in alternatives(value):
            if not any(type(alternative) is type(other) and alternative == other for other in different):
                different.append(alternative)
    return different[0] if len(different) == 1 else Alternatives(tuple(different))
