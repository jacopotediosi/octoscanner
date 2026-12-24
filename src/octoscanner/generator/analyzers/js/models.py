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


@dataclass(frozen=True)
class JSArgument:
    """An argument of a given type passed to a function, e.g. a boolean passed as the third argument.

    Attributes:
        position (int): Zero-based position of the argument.
        name (str): Name of the parameter that receives the argument.
        type (str): Type of the argument, as given by JavaScript's ``typeof``,
            e.g. ``"boolean"``.

    """

    position: int
    name: str
    type: str


@dataclass
class JSDeprecation:
    """A deprecation detected in OctoPrint's JavaScript source code.

    Attributes:
        symbol (JSSymbol): Deprecated symbol.
        argument (JSArgument | None): Deprecated argument of ``symbol``, or
            ``None`` when ``symbol`` itself is deprecated.
        message (str): Human-readable deprecation message from the source code.
        since (str | None): OctoPrint version that introduced the deprecation
            (e.g. ``"2.0.0"``), or ``None`` if unknown.
        replacement (str | None): Dotted name of what replaces ``symbol``, e.g.
            ``"OctoPrint.printer.issueStorageCommand"``, or ``None`` if unknown.
        removal (str | None): OctoPrint version in which ``symbol`` or
            ``argument`` is planned to be removed, or ``None`` if unknown.
        file_path (str): Path of the source file where the deprecation was
            detected, relative to the OctoPrint package.
        line_number (int): Source line number where the deprecation was detected.

    """

    symbol: JSSymbol
    argument: JSArgument | None
    message: str
    since: str | None
    replacement: str | None
    removal: str | None
    file_path: str
    line_number: int

    @property
    def ref(self) -> str:
        """Unique name of what is deprecated, e.g. ``"OctoPrint.access.users.update(permissions: boolean)"``."""
        if self.argument is None:
            return self.symbol.ref
        return f"{self.symbol.ref}({self.argument.name}: {self.argument.type})"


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
        deprecations (list[JSDeprecation]): All detected deprecations.

    """

    file_count: int
    client_components: dict[str, str]
    viewmodels: dict[str, str]
    deprecations: list[JSDeprecation]
