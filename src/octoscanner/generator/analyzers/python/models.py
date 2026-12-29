"""Results of the analysis of OctoPrint's Python sources."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import griffe


class PythonSymbolKind(StrEnum):
    """Kinds of Python symbols.

    Matches Griffe's ``Kind`` enum.
    """

    ATTRIBUTE = "attribute"
    CLASS = "class"
    FUNCTION = "function"
    MODULE = "module"


@dataclass
class PythonAnalysisResult:
    """Python analysis result for a single OctoPrint version.

    Attributes:
        deprecations (list[PythonDeprecation]): All detected deprecations.
        class_hierarchy (dict[str, list[str]]): Class name -> list of base
            class names.
        griffe_module (griffe.Module): The loaded Griffe module tree.
        settings_paths (set[tuple[str, ...]]): All leaf settings paths extracted
            from the configuration schema, e.g. ``{("serial", "port"), ...}``.
        compat_settings_paths (dict[tuple[str, ...], str]): Settings paths covered
            by a deprecated compatibility overlay. Maps the path (or wildcard prefix
            ending in ``"*"``) to the deprecation message declared on the overlay.
        callable_property_shims (set[tuple[str, str, str]]): Properties returning a
            callable compatibility shim, as ``(module_path, class_name, name)``
            triples. These keep the ``member()`` call form working alongside the
            plain ``member`` attribute access.
        python_requires (str): Python versions OctoPrint runs on, as a PEP 440
            specifier, e.g. ``">=3.9, <3.16"``.
        default_pythoncompat (str): Python versions OctoPrint assumes a plugin
            supports when the plugin doesn't declare them, as a PEP 440
            specifier, e.g. ``">=2.7,<3"``.
        control_properties (set[str]): Names of the plugin control properties
            OctoPrint reads from plugin modules, e.g. ``{"__plugin_name__", ...}``.
        deprecated_control_properties (dict[str, str | None]): Names of the plugin
            control properties OctoPrint declares deprecated, each mapped to the
            control property replacing it, if any, otherwise to ``None``.
        supported_hooks (set[str]): Names of the plugin hooks OctoPrint supports,
            i.e. whose handlers it looks up and calls, e.g.
            ``{"octoprint.comm.protocol.gcode.sent", ...}``.
        hook_handler_keywords (dict[str, frozenset[str]]): Names of the keyword
            arguments OctoPrint passes to the handlers of each plugin hook, e.g.
            ``{"octoprint.comm.protocol.action": frozenset({"name", "params"}), ...}``.
        obsolete_hooks (set[str]): Names (or :func:`fnmatch.fnmatch` patterns)
            of the plugin hooks OctoPrint declares obsolete, refusing to enable
            plugins that implement them.

    """

    deprecations: list[PythonDeprecation]
    class_hierarchy: dict[str, list[str]]
    griffe_module: griffe.Module
    settings_paths: set[tuple[str, ...]]
    compat_settings_paths: dict[tuple[str, ...], str]
    callable_property_shims: set[tuple[str, str, str]]
    python_requires: str
    default_pythoncompat: str
    control_properties: set[str]
    deprecated_control_properties: dict[str, str | None]
    supported_hooks: set[str]
    hook_handler_keywords: dict[str, frozenset[str]]
    obsolete_hooks: set[str]


def build_fqn(name: str, class_name: str | None, module_path: str | None) -> str:
    """Build a fully qualified name from components.

    Args:
        name (str): Symbol name, relative to ``class_name`` and ``module_path``.
        class_name (str | None): Enclosing class name, or ``None`` for symbols
            not defined in a class.
        module_path (str | None): Module path, or ``None``.

    Returns:
        str: Fully qualified name like ``"octoprint.access.User.getApiKey"``.

    Examples:
        >>> build_fqn(name="getApiKey", class_name="User", module_path="octoprint.access")
        'octoprint.access.User.getApiKey'
        >>> build_fqn(name="some_func", class_name=None, module_path="octoprint.util")
        'octoprint.util.some_func'
        >>> build_fqn(name="method", class_name="Class", module_path=None)
        'Class.method'

    """
    if class_name:
        if module_path:
            return f"{module_path}.{class_name}.{name}"
        return f"{class_name}.{name}"
    if module_path:
        return f"{module_path}.{name}"
    return name


@dataclass(frozen=True)
class PythonSymbol:
    """A Python symbol of OctoPrint, e.g. a module, a class or one of their members.

    Attributes:
        name (str): Symbol name (e.g. ``"getApiKey"``) or dotted module path
            for modules.
        kind (PythonSymbolKind): Symbol kind.
        class_name (str | None): Enclosing class name, or ``None`` for symbols
            not defined in a class.
        module_path (str | None): Dotted path of the module defining the symbol
            (e.g. ``"octoprint.printer"``), or ``None`` for modules, whose
            ``name`` is already the full dotted path.

    Examples:
        >>> symbol = PythonSymbol("getApiKey", PythonSymbolKind.FUNCTION, "UserManager", "octoprint.access.users")
        >>> symbol.ref
        'octoprint.access.users.UserManager.getApiKey'

    """

    name: str
    kind: PythonSymbolKind
    class_name: str | None
    module_path: str | None

    @property
    def ref(self) -> str:
        """Fully qualified name of the symbol, e.g. ``"octoprint.access.User.getApiKey"``."""
        return build_fqn(self.name, self.class_name, self.module_path)


@dataclass
class PythonDeprecation:
    """A deprecation detected in OctoPrint source code.

    Attributes:
        symbol (PythonSymbol): Deprecated symbol.
        message (str): Human-readable deprecation message from the source code.
        since (str | None): OctoPrint version that introduced the deprecation
            (e.g. ``"1.8.0"``), or ``None`` if unknown.
        line_number (int): Source line number where the deprecation was detected.

    Examples:
        >>> deprecation = PythonDeprecation(
        ...     symbol=PythonSymbol("getApiKey", PythonSymbolKind.FUNCTION, "UserManager", "octoprint.access.users"),
        ...     message="Replaced by apikey.",
        ...     since="1.8.0",
        ...     line_number=42,
        ... )

    """

    symbol: PythonSymbol
    message: str
    since: str | None
    line_number: int
