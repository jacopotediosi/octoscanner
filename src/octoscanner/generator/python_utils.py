"""Python-specific helpers shared between Python analyzer and processors."""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import fields
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar

import griffe

from .models import Removal, SignatureBreakage, SymbolKind
from .regex_utils import verbose_regex

if TYPE_CHECKING:
    from collections.abc import Iterator

RemovalOrBreakage = TypeVar("RemovalOrBreakage", Removal, SignatureBreakage)

# ---------------------------------------------------------------------------
# Class hierarchy helpers
# ---------------------------------------------------------------------------


def ancestry_depth(cls: str, hierarchy: dict[str, list[str]], seen: set[str] | None = None) -> int:
    """Count how many ancestors a class has in the hierarchy.

    Args:
        cls (str): Class name to look up.
        hierarchy (dict[str, list[str]]): Class -> base-names mapping.
        seen (set[str] | None): Classes already visited (cycle guard).

    Returns:
        int: Number of ancestors in the hierarchy. ``0`` for base classes or
            classes not in the hierarchy.

    Examples:
        >>> hierarchy = {"AnonymousUser": ["User"], "SessionUser": ["User"]}
        >>> ancestry_depth("User", hierarchy)
        0
        >>> ancestry_depth("AnonymousUser", hierarchy)
        1

    """
    # Initialize cycle guard on first call
    if seen is None:
        seen = set()

    # Cycle detected - treat as base class
    if cls in seen:
        return 0
    seen.add(cls)

    # No parents in hierarchy - this is a base class (depth 0)
    bases = hierarchy.get(cls, [])
    if not bases:
        return 0

    # Depth = 1 (for this level) + max depth among parents
    return 1 + max(ancestry_depth(b, hierarchy, set(seen)) for b in bases)


def is_subclass_of(cls: str, base: str, hierarchy: dict[str, list[str]], seen: set[str] | None = None) -> bool:
    """Check if ``cls`` is a subclass of ``base`` using the hierarchy.

    Args:
        cls (str): Class name to check.
        base (str): Potential base class name.
        hierarchy (dict[str, list[str]]): Class -> base-names mapping.
        seen (set[str] | None): Classes already visited (cycle guard).

    Returns:
        bool: ``True`` if ``cls`` inherits from ``base``.

    Examples:
        >>> hierarchy = {"ApiUser": ["User"], "AnonymousUser": ["User"]}
        >>> is_subclass_of("ApiUser", "User", hierarchy)
        True
        >>> is_subclass_of("User", "ApiUser", hierarchy)
        False

    """
    # Initialize cycle guard on first call
    if seen is None:
        seen = set()

    # Cycle detected - not a subclass
    if cls in seen:
        return False
    seen.add(cls)

    # Check direct inheritance
    bases = hierarchy.get(cls, [])
    if base in bases:
        return True

    # Check transitive inheritance through ancestors
    return any(is_subclass_of(b, base, hierarchy, set(seen)) for b in bases)


def filter_subclass_duplicates(
    items: list[RemovalOrBreakage],
    hierarchy: dict[str, list[str]],
) -> list[RemovalOrBreakage]:
    """Filter out items that duplicate, on a subclass, an item of a base class.

    Items are duplicates when they differ only in ``class_name``. If a member is
    removed from class A and class B, and B is a subclass of A, keep only the
    removal for A (the base).

    Args:
        items (list[RemovalOrBreakage]): Items to filter.
        hierarchy (dict[str, list[str]]): Class -> base-names mapping.

    Returns:
        list[RemovalOrBreakage]: Filtered list with subclass duplicates removed.

    Examples:
        >>> hierarchy = {"ApiUser": ["User"]}
        >>> removals = [
        ...     Removal(
        ...         name="is_anonymous",
        ...         kind=SymbolKind.ATTRIBUTE,
        ...         since="2.0.0",
        ...         class_name="User",
        ...         module_path="octoprint.access.users",
        ...     ),
        ...     Removal(
        ...         name="is_anonymous",
        ...         kind=SymbolKind.ATTRIBUTE,
        ...         since="2.0.0",
        ...         class_name="ApiUser",
        ...         module_path="octoprint.access.users",
        ...     ),
        ... ]
        >>> filter_subclass_duplicates(removals, hierarchy)
        [Removal(name='is_anonymous',
                 kind=<SymbolKind.ATTRIBUTE: 'attribute'>,
                 since='2.0.0',
                 class_name='User',
                 module_path='octoprint.access.users')]

    """
    result = []

    # Group items
    groups = {}
    for item in items:
        key = tuple(getattr(item, field.name) for field in fields(item) if field.name != "class_name")
        groups.setdefault(key, []).append(item)

    # Process groups
    for group in groups.values():
        # Single item - no duplicate to filter
        if len(group) == 1:
            result.append(group[0])
            continue

        # Find "covered" classes: those that inherit from another in the group
        class_names = {item.class_name for item in group if item.class_name}
        covered = {
            class_name
            for class_name in class_names
            if any(other != class_name and is_subclass_of(class_name, other, hierarchy) for other in class_names)
        }

        # Keep only items for base classes (not covered by another)
        result.extend(item for item in group if item.class_name not in covered)

    return result


# ---------------------------------------------------------------------------
# Griffe helpers
# ---------------------------------------------------------------------------


def griffe_to_symbolkind(member: griffe.Object | griffe.Alias) -> SymbolKind | None:
    """Map a Griffe object to a :class:`.SymbolKind`.

    Args:
        member (griffe.Object | griffe.Alias): A Griffe object.

    Returns:
        SymbolKind | None: The symbol kind, or ``None`` if the kind is unknown
            or cannot be determined.

    Examples:
        >>> api = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.10.0/src")])
        >>> griffe_to_symbolkind(api["printer.PrinterInterface"])
        <SymbolKind.CLASS: 'class'>
        >>> griffe_to_symbolkind(api["access.users.User.is_active"])
        <SymbolKind.ATTRIBUTE: 'attribute'>
        >>> griffe_to_symbolkind(api["access.users.UserManager.check_password"])
        <SymbolKind.FUNCTION: 'function'>

    """
    try:
        if member.is_class:
            return SymbolKind.CLASS
        if member.is_function:
            return SymbolKind.FUNCTION
        if member.is_attribute:
            return SymbolKind.ATTRIBUTE
        if member.is_module:
            return SymbolKind.MODULE
    except griffe.AliasResolutionError:
        pass
    return None


def griffe_mod_path(member: griffe.Object | griffe.Alias) -> str:
    """Return the dotted module path for a Griffe object.

    Args:
        member (griffe.Object | griffe.Alias): A Griffe object.

    Returns:
        str: Dotted path of the module containing ``member``, or of ``member``
            itself when it is a module, e.g. ``"octoprint.printer"``.

    Examples:
        >>> api = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.10.0/src")])
        >>> griffe_mod_path(api["access.users.User.is_active"])
        'octoprint.access.users'
        >>> griffe_mod_path(api["printer"])
        'octoprint.printer'

    """
    if member.is_module:
        return member.path
    return member.module.path if member.module else ""


def resolve_griffe_object(parent: griffe.Object, path: str) -> griffe.Object | None:
    """Return the Griffe object at a dotted path under another one, through aliases.

    Args:
        parent (griffe.Object): Griffe object to search, e.g. a module or a class.
        path (str): Dotted path of the object to find, either absolute or
            relative to ``parent``.

    Returns:
        griffe.Object | None: Object at ``path``, with an alias resolved to its
            final target, or ``None`` when ``path`` doesn't exist under ``parent``
            or leads to an unresolvable alias.

    Examples:
        >>> api = griffe.load("octoprint", search_paths=[Path("octoprint_src/2.1.0/src")])
        >>> resolve_griffe_object(api, "octoprint.util.comm.MachineCom").path
        'octoprint.plugins.serial_connector.serial_comm.MachineCom'
        >>> resolve_griffe_object(api, "octoprint.util.missing") is None
        True

    """
    try:
        found = parent[path.removeprefix(f"{parent.path}.")]
        return found.final_target if isinstance(found, griffe.Alias) else found
    except (KeyError, griffe.AliasResolutionError, griffe.CyclicAliasError):
        return None


def is_conditionally_defined(member: griffe.Object | griffe.Alias) -> bool:
    """Return whether a Griffe object is defined inside a conditional block.

    Args:
        member (griffe.Object | griffe.Alias): Griffe object.

    Returns:
        bool: Whether ``member``, or a class enclosing it, is defined inside a conditional
            block (e.g., ``if``, ``try``, ``for``, ``while``, ``match``).

    """
    filepath = member.filepath
    if not isinstance(filepath, Path) or member.lineno is None:
        return False
    return member.lineno in _conditional_definition_lines(filepath)


def is_click_command(member: griffe.Object | griffe.Alias) -> bool:
    """Return whether the decorators of a function turn it into a click command.

    Click decorators replace the function with a command object, which takes
    command line arguments rather than the function's parameters.

    Args:
        member (griffe.Object | griffe.Alias): Griffe object.

    Returns:
        bool: Whether ``member`` is a function decorated by click, directly
            (e.g. ``@click.option(...)``) or through a click group or command
            (e.g. ``@cli.command()``, where ``cli`` is decorated by
            ``@click.group()``).

    """
    if not isinstance(member, griffe.Function):
        return False

    package_prefix = f"{member.package.path}."
    decorators = list(member.decorators)

    for decorator in member.decorators:
        owner_path = decorator.callable_path.rpartition(".")[0]
        if not owner_path.startswith(package_prefix):
            continue
        try:
            owner = member.package[owner_path.removeprefix(package_prefix)]
        except (KeyError, griffe.AliasResolutionError, griffe.CyclicAliasError):
            continue
        if isinstance(owner, griffe.Function):
            decorators.extend(owner.decorators)

    return any(decorator.callable_path.partition(".")[0] == "click" for decorator in decorators)


def has_reliable_definition(member: griffe.Object | griffe.Alias) -> bool:
    """Return whether the definition Griffe has of a member matches the member at run time.

    A member defined inside a conditional block may be defined differently, or
    not at all, at run time. A function decorated by click is replaced at run
    time by a command object.

    Args:
        member (griffe.Object | griffe.Alias): Griffe object.

    Returns:
        bool: Whether the definition Griffe has of ``member`` matches ``member``
            at run time.

    """
    return not (is_conditionally_defined(member) or is_click_command(member))


# ---------------------------------------------------------------------------
# AST helpers
# ---------------------------------------------------------------------------


def callee_name(call: ast.Call) -> str | None:
    """Return the name of the function or method called by ``call``, e.g. ``"get_hooks"`` for ``pm.get_hooks(...)``.

    Args:
        call (ast.Call): Call node.

    Returns:
        str | None: Name of the called function or method, or ``None`` when the
            callee is not a plain name or attribute.

    Examples:
        >>> callee_name(ast.parse("pm.get_hooks('x')").body[0].value)
        'get_hooks'
        >>> callee_name(ast.parse("deprecated('msg')(func)").body[0].value) is None
        True

    """
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    if isinstance(call.func, ast.Name):
        return call.func.id
    return None


def is_deprecation_warning_call(call: ast.Call) -> bool:
    """Return whether a call emits a deprecation warning, e.g. ``warnings.warn("...", DeprecationWarning)``.

    Args:
        call (ast.Call): Call node.

    Returns:
        bool: Whether ``call`` emits a deprecation warning.

    Examples:
        >>> is_deprecation_warning_call(ast.parse("warnings.warn('x', DeprecationWarning)").body[0].value)
        True
        >>> is_deprecation_warning_call(ast.parse("warn('x', category=PendingDeprecationWarning)").body[0].value)
        True
        >>> is_deprecation_warning_call(ast.parse("warnings.warn('x', UserWarning)").body[0].value)
        False

    """
    if callee_name(call) != "warn":
        return False

    categories = call.args[1:2] + [keyword.value for keyword in call.keywords if keyword.arg == "category"]
    return any(ast.unparse(category).endswith("DeprecationWarning") for category in categories)


def string_literals(node: ast.expr) -> list[str]:
    """Return the literal parts of a string expression.

    Args:
        node (ast.expr): Expression building a string, e.g. a string literal, an
            f-string, a ``"...".format(...)`` call, a ``%`` formatting or a
            concatenation.

    Returns:
        list[str]: Literal parts of the string built by ``node``, in order.

    Examples:
        >>> string_literals(ast.parse('f"{name} uses " + "__plugin_init__".upper()').body[0].value)
        [' uses ', '__plugin_init__']

    """
    strings = sorted(
        (string.lineno, string.col_offset, string.value)
        for string in ast.walk(node)
        if isinstance(string, ast.Constant) and isinstance(string.value, str)
    )
    return [value for _, _, value in strings]


def octoprint_module_trees(source_dir: Path) -> Iterator[ast.Module]:
    """Yield the syntax trees of the Python modules of an OctoPrint source tree.

    Args:
        source_dir (Path): OctoPrint source directory.

    Yields:
        ast.Module: Syntax tree of each Python module of OctoPrint in ``source_dir``.

    """
    for module_file in sorted((source_dir / "src" / "octoprint").rglob("*.py")):
        # Some OctoPrint modules contain invalid escape sequences
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            yield ast.parse(module_file.read_text(encoding="utf-8"))


_DEFINITION_STATEMENTS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Assign, ast.AnnAssign)
"""Statements defining a module or class member."""

_CONDITIONAL_STATEMENTS = (ast.If, ast.Try, ast.TryStar, ast.For, ast.AsyncFor, ast.While, ast.Match)
"""Statements whose blocks may run or not, or run more than once."""


@cache
def _conditional_definition_lines(filepath: Path) -> frozenset[int]:
    """Return the lines of the member definitions inside conditional blocks of a Python file.

    Definitions are the functions, classes and assignments that a conditional
    block of a module or class body contains, at any depth. The lines of a
    definition are those of its statement and of each of its decorators.

    Args:
        filepath (Path): Python source file.

    Returns:
        frozenset[int]: 1-based line numbers of the member definitions inside
            conditional blocks of ``filepath``, empty when ``filepath`` can't be
            read or parsed.

    Examples:
        For a ``module.py`` file containing::

            X = True                 # line 1
            if X:                    # line 2
                def to_str(b): ...   # line 3
            else:                    # line 4
                @cache               # line 5
                def to_str(s): ...   # line 6
            class Reader:            # line 7
                try:                 # line 8
                    timeout = 5      # line 9
                except ImportError:  # line 10
                    timeout = None   # line 11

        >>> sorted(_conditional_definition_lines(Path("module.py")))
        [3, 5, 6, 9, 11]

    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(filepath.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError):
        return frozenset()

    lines = set()
    statements = list(tree.body)
    while statements:
        statement = statements.pop()
        if isinstance(statement, ast.ClassDef):
            statements.extend(statement.body)
        elif isinstance(statement, _CONDITIONAL_STATEMENTS):
            for node in ast.walk(statement):
                if isinstance(node, _DEFINITION_STATEMENTS):
                    lines.add(node.lineno)
                    lines.update(decorator.lineno for decorator in getattr(node, "decorator_list", ()))
    return frozenset(lines)


# ---------------------------------------------------------------------------
# Regex helpers
# ---------------------------------------------------------------------------

FIRST_PLUGIN_CONTROL_PROPERTY_REGEX = verbose_regex(
    [
        ("(?msx)", "m: `^` at each line, s: `.` also matches newlines, x: ignore spaces and `#` comments"),
        (r"\A .*? ^", "skip to the first line that starts with"),
        (r"\K", "(the finding starts here)"),
        ("(?:", None),
        (r"    def \s+ __plugin_\w+__ \s* \(", "`def __plugin_<name>__(`"),
        (r"  | __plugin_\w+__ \s* =", "or `__plugin_<name>__ =`"),
        (")", None),
    ],
)
"""Regex matching the first top-level plugin control property (e.g. ``__plugin_hooks__ =``) of a Python module."""


def module_with_top_level_string_assignment_regex(name: str) -> str:
    r"""Return a regex matching a whole Python module that assigns a non-empty string to a name at the top level.

    Args:
        name (str): Name of the assigned variable.

    Returns:
        str: PCRE extended-mode regex matching a whole Python module when one of
            its lines starts with an assignment of a non-empty string to ``name``.

    Examples:
        >>> regex = module_with_top_level_string_assignment_regex("__plugin_pythoncompat__")
        >>> bool(re.search(regex, 'import os\n__plugin_pythoncompat__ = ">=3,<4"\n'))
        True
        >>> bool(re.search(regex, 'def f():\n    __plugin_pythoncompat__ = ">=3,<4"\n'))
        False

    """
    return verbose_regex(
        [
            ("(?msx)", "m: `^` at each line, s: `.` also matches newlines, x: ignore spaces and `#` comments"),
            (r"\A", "match from the start of the module"),
            ("(?=", "if, somewhere after it,"),
            (rf"""    .* ^ {re.escape(name)} \s* = \s* ["'] [^"']""", f'a line starts with `{name} = "<x>`'),
            (")", None),
            (".*", "up to the end of the module"),
        ],
    )


# ---------------------------------------------------------------------------
# Semgrep pattern helpers
# ---------------------------------------------------------------------------

EXCLUDE_CALLS_WITH_UNPACKED_ARGUMENTS = (
    {"pattern-not": "$CALLEE(..., *$ARGS, ...)"},
    {"pattern-not": "$CALLEE(..., **$KWARGS, ...)"},
)
"""Semgrep ``pattern-not`` clauses excluding calls that unpack arguments, e.g. ``f(*args)`` or ``f(**kwargs)``."""


def definition_pattern_body(name: str, unless_defined: str | None) -> dict:
    r"""Return a Semgrep pattern block matching the definitions of a name in modules that don't define another one.

    Args:
        name (str): Defined name.
        unless_defined (str | None): Name whose definition anywhere in a module
            excludes the module, if any.

    Returns:
        dict: Semgrep ``generic`` pattern block matching the definitions of
            ``name`` in modules that don't define ``unless_defined``.

    Examples:
        >>> body = definition_pattern_body("__plugin_init__", unless_defined="__plugin_load__")
        >>> print(body["patterns"][0]["pattern-regex"])
        (?mx)                                                # m: `^` at each line, x: ignore spaces and `#` comments
        ^ [ \t]*                                             # a line that starts, after its indentation, with
        \K                                                   # (the finding starts here)
        (?:
            (?: async \s+ )? def \s+ __plugin_init__ \s* \(  # `def __plugin_init__(`
          | __plugin_init__ \s* (?: : [^=\n]* )? = (?!=)     # or `__plugin_init__ =`, also annotated
        )
        >>> print(body["patterns"][1]["pattern-not-regex"])
        (?msx)                                                   # m: `^` at each line, ...
        \A                                                       # match from the start of the module
        (?=                                                      # if, somewhere after it,
            .* ^ [ \t]*                                          # a line starts, after its indentation, with
            (?:
                (?: async \s+ )? def \s+ __plugin_load__ \s* \(  # `def __plugin_load__(`
              | __plugin_load__ \s* (?: : [^=\n]* )? = (?!=)     # or `__plugin_load__ =`, also annotated
            )
        )
        .*                                                       # up to the end of the module

    """
    # Take the lines of a regex matching `def <name>(` or `<name> =`, for each name
    definition_lines = {
        defined_name: [
            ("(?:", None),
            (rf"    (?: async \s+ )? def \s+ {re.escape(defined_name)} \s* \(", f"`def {defined_name}(`"),
            (rf"  | {re.escape(defined_name)} \s* (?: : [^=\n]* )? = (?!=)", f"or `{defined_name} =`, also annotated"),
            (")", None),
        ]
        for defined_name in filter(None, (name, unless_defined))
    }

    patterns = [
        {
            "pattern-regex": verbose_regex(
                [
                    ("(?mx)", "m: `^` at each line, x: ignore spaces and `#` comments"),
                    (r"^ [ \t]*", "a line that starts, after its indentation, with"),
                    (r"\K", "(the finding starts here)"),
                    *definition_lines[name],
                ],
            ),
        },
    ]

    if unless_defined:
        patterns.append(
            {
                "pattern-not-regex": verbose_regex(
                    [
                        (
                            "(?msx)",
                            "m: `^` at each line, s: `.` also matches newlines, x: ignore spaces and `#` comments",
                        ),
                        (r"\A", "match from the start of the module"),
                        ("(?=", "if, somewhere after it,"),
                        (r"    .* ^ [ \t]*", "a line starts, after its indentation, with"),
                        *[(f"    {code}", comment) for code, comment in definition_lines[unless_defined]],
                        (")", None),
                        (".*", "up to the end of the module"),
                    ],
                ),
            },
        )

    return {"patterns": patterns} if len(patterns) > 1 else patterns[0]
