"""Results of the analysis of OctoPrint's JavaScript sources."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class JSRootKind(StrEnum):
    """Kinds of the objects that symbols start from."""

    CLIENT = "client"
    """OctoPrint's JavaScript client, reached through the ``OctoPrint`` global."""

    VIEWMODEL = "viewmodel"
    """A viewmodel, reached through the dependencies of the plugin's viewmodels."""


@dataclass(frozen=True)
class JSSymbol:
    """A JavaScript object OctoPrint exposes to plugins, or a member of it.

    Attributes:
        root_kind (JSRootKind): Kind of the object the symbol starts from.
        root (str): Name by which plugins reach the object the symbol starts
            from, e.g. ``"OctoPrint"`` or ``"settingsViewModel"``.
        path (tuple[str, ...]): Names leading from ``root`` to the member, e.g.
            ``("printer", "issueSdCommand")``, or ``()`` for the object itself.

    Examples:
        >>> JSSymbol(JSRootKind.CLIENT, "OctoPrint", ("printer", "issueSdCommand")).ref
        'OctoPrint.printer.issueSdCommand'

    """

    root_kind: JSRootKind
    root: str
    path: tuple[str, ...] = ()

    @property
    def ref(self) -> str:
        """Dotted name of the symbol, e.g. ``"OctoPrint.printer.issueSdCommand"``."""
        return ".".join((self.root, *self.path))

    @property
    def parent(self) -> JSSymbol:
        """Object the member belongs to, e.g. ``OctoPrint.printer`` for ``OctoPrint.printer.issueSdCommand``."""
        return JSSymbol(self.root_kind, self.root, self.path[:-1])

    def member(self, name: str) -> JSSymbol:
        """Return a member of the symbol.

        Args:
            name (str): Name of the member.

        Returns:
            JSSymbol: Member ``name`` of the symbol.

        Examples:
            >>> JSSymbol(JSRootKind.VIEWMODEL, "accessViewModel").member("users").ref
            'accessViewModel.users'

        """
        return JSSymbol(self.root_kind, self.root, (*self.path, name))


OCTOPRINT_CLIENT = JSSymbol(JSRootKind.CLIENT, "OctoPrint")
"""The default instance of OctoPrint's JavaScript client, i.e. the ``OctoPrint`` global."""

OCTOPRINT_CLIENT_CLASS = "OctoPrintClient"
"""Name of the class of OctoPrint's JavaScript client."""


class JSArgumentType(StrEnum):
    """Types that a call form can require of an argument."""

    ARRAY = "array"
    BOOLEAN = "boolean"
    FUNCTION = "function"
    NUMBER = "number"
    OBJECT = "object"
    STRING = "string"


@dataclass(frozen=True)
class JSTypedArgument:
    """An argument that a call form requires to have one of the given types, e.g. a boolean as the third argument.

    Attributes:
        position (int): Zero-based position of the argument.
        name (str | None): Name of the parameter that receives the argument, if any.
        types (tuple[JSArgumentType, ...]): Types the argument may have, sorted,
            e.g. ``(JSArgumentType.BOOLEAN,)``.

    """

    position: int
    name: str | None
    types: tuple[JSArgumentType, ...]


@dataclass(frozen=True)
class JSCallForm:
    """A way of calling a function, defined by the number and the types of the arguments passed.

    Attributes:
        typed_arguments (tuple[JSTypedArgument, ...]): Arguments required to have
            some types, sorted by position.
        min_arguments (int): Least number of arguments passed.
        max_arguments (int | None): Greatest number of arguments passed, or
            ``None`` if there is no limit.

    Examples:
        >>> JSCallForm((JSTypedArgument(2, "permissions", (JSArgumentType.BOOLEAN,)),)).label
        'permissions: boolean'
        >>> JSCallForm(min_arguments=2, max_arguments=2).label
        '2 arguments'

    """

    typed_arguments: tuple[JSTypedArgument, ...] = ()
    min_arguments: int = 0
    max_arguments: int | None = None

    @property
    def label(self) -> str:
        """Short text that identifies the call form among those of a function, e.g. ``"permissions: boolean"``."""
        parts = [
            f"{argument.name or f'argument {argument.position + 1}'}: {'|'.join(argument.types)}"
            for argument in self.typed_arguments
        ]

        # Add the number of arguments, unless the typed arguments already imply it
        implied_min = max((argument.position + 1 for argument in self.typed_arguments), default=0)
        if self.max_arguments is not None and self.max_arguments == self.min_arguments:
            parts.append(f"{self.max_arguments} argument{'' if self.max_arguments == 1 else 's'}")
        elif self.max_arguments is not None and self.min_arguments > implied_min:
            parts.append(f"{self.min_arguments} to {self.max_arguments} arguments")
        elif self.max_arguments is not None:
            parts.append(f"up to {self.max_arguments} argument{'' if self.max_arguments == 1 else 's'}")
        elif self.min_arguments > implied_min:
            parts.append(f"{self.min_arguments}+ arguments")
        return ", ".join(parts)


@dataclass(frozen=True)
class JSDefinedSymbol:
    """A symbol that an OctoPrint version defines.

    Attributes:
        symbol (JSSymbol): The symbol.
        alias_of (JSSymbol | None): Symbol that the symbol is another name of,
            e.g. ``accessViewModel.users`` for ``settingsViewModel.users``, or
            ``None`` when it is not known to be one.
        file_path (str): Path of the source file that defines the symbol,
            relative to the OctoPrint package.

    """

    symbol: JSSymbol
    alias_of: JSSymbol | None
    file_path: str


@dataclass
class JSDeprecation:
    """A deprecation detected in OctoPrint's JavaScript source code.

    Attributes:
        symbol (JSSymbol): Deprecated symbol.
        call_form (JSCallForm | None): Deprecated way of calling ``symbol``, or
            ``None`` when ``symbol`` itself is deprecated.
        message (str): Human-readable deprecation message from the source code.
        since (str | None): OctoPrint version that introduced the deprecation
            (e.g. ``"2.0.0"``), or ``None`` if unknown.
        replacement (str | None): Dotted name of what replaces ``symbol``, e.g.
            ``"OctoPrint.printer.issueStorageCommand"``, or ``None`` if unknown.
        removal (str | None): OctoPrint version in which ``symbol`` or
            ``call_form`` is planned to be removed, or ``None`` if unknown.
        file_path (str): Path of the source file where the deprecation was
            detected, relative to the OctoPrint package.
        line_number (int): Source line number where the deprecation was detected.

    """

    symbol: JSSymbol
    call_form: JSCallForm | None
    message: str
    since: str | None
    replacement: str | None
    removal: str | None
    file_path: str
    line_number: int

    @property
    def ref(self) -> str:
        """Unique name of what is deprecated, e.g. ``"OctoPrint.access.users.update(permissions: boolean)"``."""
        if self.call_form is None:
            return self.symbol.ref
        return f"{self.symbol.ref}({self.call_form.label})"


@dataclass
class JSAnalysisResult:
    """JavaScript analysis result for a single OctoPrint version.

    Attributes:
        file_count (int): Number of JavaScript files analyzed.
        client_components (dict[str, str]): Dotted name of each component of the
            JavaScript client, e.g. ``"OctoPrint.printer"``, mapped to the name
            of its class, e.g. ``"OctoPrintPrinterClient"``.
        viewmodels (dict[str, str]): Dependency name of each viewmodel, e.g.
            ``"settingsViewModel"``, mapped to the name of its constructor,
            e.g. ``"SettingsViewModel"``.
        additional_viewmodel_names (dict[str, str]): Other names that viewmodels
            are registered by, e.g. ``"gcodeFilesViewModel"``, each mapped to the
            dependency name of its viewmodel, e.g. ``"filesViewModel"``.
        deprecations (list[JSDeprecation]): All detected deprecations.
        symbols (dict[str, JSDefinedSymbol]): Symbols that the version defines,
            by dotted name.

    """

    file_count: int
    client_components: dict[str, str]
    viewmodels: dict[str, str]
    additional_viewmodel_names: dict[str, str]
    deprecations: list[JSDeprecation]
    symbols: dict[str, JSDefinedSymbol]
