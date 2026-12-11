"""Python-specific helpers shared between Python analyzer and processors."""

from __future__ import annotations

import ast
import re
from dataclasses import fields
from typing import TypeVar

import griffe

from .models import Removal, SignatureChange, SymbolKind
from .regex_utils import verbose_regex

ClassMemberChangeType = TypeVar("ClassMemberChangeType", Removal, SignatureChange)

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
    items: list[ClassMemberChangeType],
    hierarchy: dict[str, list[str]],
) -> list[ClassMemberChangeType]:
    """Filter out items describing the same change on both a base class and a subclass.

    If a member is removed from class A and class B, and B is a subclass of A,
    keep only the removal for A (the base).

    Args:
        items (list[ClassMemberChangeType]): Items to filter.
        hierarchy (dict[str, list[str]]): Class -> base-names mapping.

    Returns:
        list[ClassMemberChangeType]: Filtered list with subclass duplicates removed.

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
        >>> griffe_to_symbolkind(api["octoprint.printer.PrinterInterface"])
        <SymbolKind.CLASS: 'class'>
        >>> griffe_to_symbolkind(api["octoprint.access.users.UserManager.apikey"])
        <SymbolKind.ATTRIBUTE: 'attribute'>
        >>> griffe_to_symbolkind(api["octoprint.access.users.UserManager.check_password"])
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
        str: Dotted module path (e.g. ``"octoprint.printer"``). For modules,
        returns ``member.path`` directly. For other objects, returns the
        owning module's path.

    Examples:
        >>> api = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.10.0/src")])
        >>> griffe_mod_path(api["octoprint.access.users.UserManager.apikey"])
        'octoprint.access.users'
        >>> griffe_mod_path(api["octoprint.printer"])
        'octoprint.printer'

    """
    if member.is_module:
        return member.path
    return member.module.path if member.module else ""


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
