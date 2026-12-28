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

    GLOBAL = "global"
    """A global of OctoPrint's JavaScript code, reached by its name, e.g. the ``OctoPrintClient`` class."""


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

OCTOPRINT_CLIENT_CLASS_SYMBOL = JSSymbol(JSRootKind.GLOBAL, OCTOPRINT_CLIENT_CLASS)
"""The class of OctoPrint's JavaScript client, i.e. the ``OctoPrintClient`` global."""

BUNDLED_PLUGINS_DIRECTORY = "plugins"
"""Directory of the plugins bundled with OctoPrint, relative to the OctoPrint package."""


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
class JSSignature:
    """How a function takes its arguments.

    Attributes:
        parameters (tuple[str | None, ...]): Name of each parameter, in order, or
            ``None`` for a parameter that is not a plain name.
        max_read_arguments (int | None): Greatest number of arguments that the
            function reads, or ``None`` when it may read any number of them.
        checks_arguments (bool): Whether the function checks the number or the
            types of its arguments, e.g. to accept several call forms.
        remaps_arguments (bool): Whether the function gives a parameter the value
            of another argument, e.g. to accept the arguments in a former order.

    """

    parameters: tuple[str | None, ...]
    max_read_arguments: int | None
    checks_arguments: bool
    remaps_arguments: bool


@dataclass(frozen=True)
class JSDefinedSymbol:
    """A symbol that an OctoPrint version defines.

    Attributes:
        symbol (JSSymbol): The symbol.
        signature (JSSignature | None): How the symbol takes its arguments, or
            ``None`` when the symbol is not known to be a single function.
        alias_of (JSSymbol | None): Symbol that the symbol is another name of,
            e.g. ``accessViewModel.users`` for ``settingsViewModel.users``, or
            ``None`` when it is not known to be one.
        is_writable (bool | None): Whether the symbol is a Knockout observable
            that can be written by calling it, or ``None`` when the symbol is
            not known to be an observable.
        file_path (str): Path of the source file that defines the symbol,
            relative to the OctoPrint package.

    """

    symbol: JSSymbol
    signature: JSSignature | None
    alias_of: JSSymbol | None
    is_writable: bool | None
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


@dataclass(frozen=True)
class JSViewmodel:
    """A viewmodel that an OctoPrint version registers.

    Attributes:
        constructor (str): Name of the constructor of the viewmodel, e.g.
            ``"SettingsViewModel"``.
        additional_names (tuple[str, ...]): Other names the viewmodel is
            registered by, e.g. ``("gcodeFilesViewModel",)`` for ``filesViewModel``.
        file_path (str): Path of the source file that registers the viewmodel,
            relative to the OctoPrint package.

    """

    constructor: str
    additional_names: tuple[str, ...]
    file_path: str


@dataclass(frozen=True)
class JSMentionedNames:
    """Names that appear in the code of an OctoPrint version.

    Attributes:
        spelled_out (frozenset[str]): Every name that the code spells out, as an
            identifier, as a property or as a string.
        computed_prefixes (frozenset[str]): Texts that the names computed by the
            code start with, e.g. ``"onEvent"`` for ``"onEvent" + type``.

    Examples:
        >>> names = JSMentionedNames(frozenset({"onStartup"}), frozenset({"onEvent"}))
        >>> names.is_possibly_mentioned("onStartup"), names.is_possibly_mentioned("onEventConnected")
        (True, True)
        >>> names.is_possibly_mentioned("onTabChange")
        False

    """

    spelled_out: frozenset[str]
    computed_prefixes: frozenset[str]

    def is_possibly_mentioned(self, name: str) -> bool:
        """Return whether a name may appear in the code, spelled out or computed."""
        return name in self.spelled_out or any(name.startswith(prefix) for prefix in self.computed_prefixes)


@dataclass
class JSAnalysisResult:
    """JavaScript analysis result for a single OctoPrint version.

    Attributes:
        file_count (int): Number of JavaScript files analyzed.
        client_components (dict[str, str]): Dotted name of each component of the
            JavaScript client, e.g. ``"OctoPrint.printer"``, mapped to the name
            of its class, e.g. ``"OctoPrintPrinterClient"``.
        viewmodels (dict[str, JSViewmodel]): Viewmodels that the version
            registers, by dependency name, e.g. ``"settingsViewModel"``.
        deprecations (list[JSDeprecation]): All detected deprecations.
        symbols (dict[str, JSDefinedSymbol]): Symbols that the version defines,
            by dotted name.
        symbols_with_unknown_members (frozenset[str]): Dotted names of the
            symbols that may have members missing from ``symbols``, e.g. an
            object received from the server.
        callbacks (dict[str, str | None]): Names of the callbacks that the version
            calls on the viewmodels, e.g. ``"onStartup"``, each mapped to the
            deprecation message that the code has for it, if any.
        mentioned_names (JSMentionedNames): Names that appear in the code of
            the version.
        plugins_considered_bundled (frozenset[str]): Identifiers of the plugins
            that the version considers bundled even when installed as separate
            packages, e.g. ``"pi_support"``.

    """

    file_count: int
    client_components: dict[str, str]
    viewmodels: dict[str, JSViewmodel]
    deprecations: list[JSDeprecation]
    symbols: dict[str, JSDefinedSymbol]
    symbols_with_unknown_members: frozenset[str]
    callbacks: dict[str, str | None]
    mentioned_names: JSMentionedNames
    plugins_considered_bundled: frozenset[str]
