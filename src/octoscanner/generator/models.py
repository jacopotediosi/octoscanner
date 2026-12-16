from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, StrEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import griffe


class SymbolKind(StrEnum):
    """Kinds of Python symbols.

    Matches Griffe's ``Kind`` enum.
    """

    ATTRIBUTE = "attribute"
    CLASS = "class"
    FUNCTION = "function"
    MODULE = "module"


class SignatureBreakageKind(StrEnum):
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


@dataclass(frozen=True)
class RuleFileSpec:
    """Metadata describing a Semgrep rule file.

    Attributes:
        path (str): Relative path under ``RULES_DIR``
            (e.g. ``"deprecation/python_symbols.yaml"``).
        title (str): Human-readable title of the rule file.
        rules_type (str): Rules type (e.g. ``"deprecation"``, ``"breaking"``).
        id_prefix (str): ID prefix of the rules in the file (e.g. ``"DEP-PY-SYM"``,
            ``"BRK-PY-STG"``).
        severity (str): Default Semgrep severity for rules in this file
            (e.g. ``"MEDIUM"``, ``"HIGH"``, ``"CRITICAL"``).

    Examples:
        >>> spec = RuleFileSpec(
        ...     path="deprecation/python_symbols.yaml",
        ...     title="Octoscanner deprecation rules: Python symbols",
        ...     rules_type="deprecation",
        ...     id_prefix="DEP-PY-SYM",
        ...     severity="MEDIUM",
        ... )

    """

    path: str
    title: str
    rules_type: str
    id_prefix: str
    severity: str


class RuleFile(Enum):
    """Rule file registry.

    Each member's value is a :class:`RuleFileSpec` carrying the file's
    relative path, rule ID prefix and default severity.

    Examples:
        >>> RuleFile.python_deprecation.value.path
        'deprecation/python_symbols.yaml'
        >>> RuleFile.python_deprecation.value.id_prefix
        'DEP-PY-SYM'
        >>> RuleFile.python_deprecation.value.severity
        'MEDIUM'

    """

    python_deprecation = RuleFileSpec(
        path="deprecation/python_symbols.yaml",
        title="Octoscanner deprecation rules: Python symbols",
        rules_type="deprecation",
        id_prefix="DEP-PY-SYM",
        severity="MEDIUM",
    )
    python_removal = RuleFileSpec(
        path="breaking/python_symbols.yaml",
        title="Octoscanner breaking rules: Python symbols",
        rules_type="breaking",
        id_prefix="BRK-PY-SYM",
        severity="CRITICAL",
    )
    python_signature_change = RuleFileSpec(
        path="breaking/python_signatures.yaml",
        title="Octoscanner breaking rules: Python signatures",
        rules_type="breaking",
        id_prefix="BRK-PY-SIG",
        severity="HIGH",
    )
    python_settings_deprecation = RuleFileSpec(
        path="deprecation/python_settings.yaml",
        title="Octoscanner deprecation rules: Python settings",
        rules_type="deprecation",
        id_prefix="DEP-PY-STG",
        severity="MEDIUM",
    )
    python_settings_removal = RuleFileSpec(
        path="breaking/python_settings.yaml",
        title="Octoscanner breaking rules: Python settings",
        rules_type="breaking",
        id_prefix="BRK-PY-STG",
        severity="CRITICAL",
    )
    python_compatibility = RuleFileSpec(
        path="breaking/python_compatibility.yaml",
        title="Octoscanner breaking rules: Python compatibility",
        rules_type="breaking",
        id_prefix="BRK-PY-COM",
        severity="CRITICAL",
    )
    python_control_properties_deprecation = RuleFileSpec(
        path="deprecation/python_control_properties.yaml",
        title="Octoscanner deprecation rules: Python control properties",
        rules_type="deprecation",
        id_prefix="DEP-PY-CTRL",
        severity="MEDIUM",
    )
    python_control_properties_removal = RuleFileSpec(
        path="breaking/python_control_properties.yaml",
        title="Octoscanner breaking rules: Python control properties",
        rules_type="breaking",
        id_prefix="BRK-PY-CTRL",
        severity="CRITICAL",
    )
    python_control_properties_unknown = RuleFileSpec(
        path="quality/python_control_properties.yaml",
        title="Octoscanner quality rules: Python control properties",
        rules_type="quality",
        id_prefix="QLT-PY-CTRL",
        severity="MEDIUM",
    )
    python_hooks_removal = RuleFileSpec(
        path="breaking/python_hooks.yaml",
        title="Octoscanner breaking rules: Python hooks",
        rules_type="breaking",
        id_prefix="BRK-PY-HOOK",
        severity="CRITICAL",
    )


@dataclass
class PythonAnalysisResult:
    """Python analysis result for a single OctoPrint version.

    Attributes:
        deprecations (list[Deprecation]): All detected deprecations.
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
        obsolete_hooks (set[str]): Names (or :func:`fnmatch.fnmatch` patterns)
            of the plugin hooks OctoPrint declares obsolete, refusing to enable
            plugins that implement them.

    """

    deprecations: list[Deprecation]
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
    obsolete_hooks: set[str]


@dataclass
class PipelineState:
    """Mutable state of a rule generation run.

    Attributes:
        versions (list[str]): Ordered OctoPrint version strings analyzed.
        python_analysis_results (dict[str, PythonAnalysisResult]): Python analysis
            result of each OctoPrint version.
        rules (dict[RuleFile, list[dict]]): Rule file -> list of rule dicts.

    """

    versions: list[str]
    python_analysis_results: dict[str, PythonAnalysisResult]
    rules: dict[RuleFile, list[dict]]


@dataclass
class Deprecation:
    """A deprecation detected in OctoPrint source code.

    Attributes:
        name (str): Symbol name (e.g. ``"getApiKey"``) or dotted module path
            for module-level deprecations.
        kind (SymbolKind): Symbol kind - see :class:`SymbolKind` for values.
        message (str): Human-readable deprecation message from the source code.
        since (str | None): OctoPrint version that introduced the deprecation
            (e.g. ``"1.8.0"``), or ``None`` if unknown.
        class_name (str | None): Enclosing class name, or ``None`` for
            module-level symbols.
        module_path (str | None): Dotted path of the module defining the symbol
            (e.g. ``"octoprint.printer"``), or ``None`` for module-level
            deprecations, whose ``name`` is already the full dotted path.
        line_number (int): Source line number where the deprecation was detected.

    Examples:
        >>> dep = Deprecation(
        ...     name="getApiKey", kind=SymbolKind.FUNCTION,
        ...     message="Replaced by apikey.", since="1.8.0",
        ...     class_name="UserManager", module_path="octoprint.access.users",
        ...     line_number=42,
        ... )

    """

    name: str
    kind: SymbolKind
    message: str
    since: str | None
    class_name: str | None
    module_path: str | None
    line_number: int


@dataclass(frozen=True)
class Removal:
    """A symbol removed between two OctoPrint versions.

    Attributes:
        name (str): Symbol name (e.g. ``"oldMethod"``) or dotted module path
            for module-level removals.
        kind (SymbolKind): Symbol kind - see :class:`SymbolKind` for values.
        since (str): OctoPrint version where the symbol was removed (e.g. ``"1.8.0"``).
        class_name (str | None): Enclosing class name, or ``None`` for
            top-level symbols.
        module_path (str | None): Dotted path of the module defining the symbol
            (e.g. ``"octoprint.server"``), or ``None`` for module-level removals,
            whose ``name`` is already the full dotted path.

    Examples:
        >>> rem = Removal("oldMethod", SymbolKind.FUNCTION, "1.8.0", "PrinterInterface", "octoprint.printer")

    """

    name: str
    kind: SymbolKind
    since: str
    class_name: str | None
    module_path: str | None


@dataclass(frozen=True)
class SignatureBreakage:
    """A way calls or accesses to a member fail or misbehave, e.g. a keyword argument the member rejects.

    Attributes:
        name (str): Member name (e.g. ``"add_file"``).
        kind (SignatureBreakageKind): How calls or accesses break - see
            :class:`SignatureBreakageKind` for values.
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
        >>> breakage = SignatureBreakage(
        ...     name="add_file",
        ...     kind=SignatureBreakageKind.KEYWORD_REJECTED,
        ...     since="1.10.0",
        ...     class_name="FileManager",
        ...     module_path="octoprint.filemanager",
        ...     parameter="destination",
        ... )
        >>> breakage = SignatureBreakage(
        ...     name="connect",
        ...     kind=SignatureBreakageKind.POSITIONAL_REBOUND,
        ...     since="2.0.0",
        ...     class_name="Printer",
        ...     module_path="octoprint.printer.standard",
        ...     parameter="port",
        ...     position=0,
        ...     rebound_parameter="connector",
        ... )

    """

    name: str
    kind: SignatureBreakageKind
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
