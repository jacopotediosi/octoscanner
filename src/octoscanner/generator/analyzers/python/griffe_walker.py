"""Griffe tree walker: populates deprecations and class hierarchy from a loaded module."""

from __future__ import annotations

import contextlib

import griffe

from .griffe_utils import griffe_class_name, griffe_module_path
from .models import PythonDeprecation, PythonSymbol, PythonSymbolKind


def walk_griffe(
    member: griffe.Object,
    deprecations: list[PythonDeprecation],
    class_hierarchy: dict[str, list[str]],
) -> None:
    """Populate ``deprecations`` and ``class_hierarchy`` from Griffe's tree.

    Detects ``@deprecated`` / ``@variable_deprecated`` decorators and collects
    class inheritance (class name -> list of base names).

    Args:
        member (griffe.Object): Root Griffe object to walk.
        deprecations (list[PythonDeprecation]): List to populate with the detected
            deprecations (modified in place).
        class_hierarchy (dict[str, list[str]]): Dict to populate with
            class -> base-names mappings (modified in place).

    Examples:
        >>> deprecations, hierarchy = [], {}
        >>> walk_griffe(griffe_module, deprecations, hierarchy)
        >>> len(deprecations)
        12
        >>> hierarchy["AnonymousUser"]
        ['AnonymousUserMixin', 'User']

    """
    # Populate class_hierarchy
    if isinstance(member, griffe.Class):
        # Griffe stores bases as dotted paths (e.g. "flask.views.View").
        # We extract just the class name for simpler hierarchy matching.
        class_hierarchy[member.name] = [str(base).split(".")[-1] for base in member.bases]

    # Populate deprecations
    if isinstance(member, griffe.Class | griffe.Function) and member.decorators:
        kind = PythonSymbolKind.CLASS if isinstance(member, griffe.Class) else PythonSymbolKind.FUNCTION
        class_name = griffe_class_name(member)
        module_path = griffe_module_path(member)

        for decorator in member.decorators:
            path = decorator.callable_path
            if path and (
                path.endswith((".deprecated", ".variable_deprecated")) or path in ("deprecated", "variable_deprecated")
            ):
                message, since = "", None
                with contextlib.suppress(Exception):
                    if isinstance(decorator.value, griffe.ExprCall):
                        for arg in decorator.value.arguments:
                            if isinstance(arg, griffe.ExprKeyword) and arg.name == "message":
                                message = str(arg.value).strip("'\"")
                            elif isinstance(arg, griffe.ExprKeyword) and arg.name == "since":
                                since = str(arg.value).strip("'\"")
                            elif not hasattr(arg, "name") and not message:
                                message = str(arg).strip("'\"")
                deprecations.append(
                    PythonDeprecation(
                        PythonSymbol(member.name, kind, class_name, module_path),
                        message,
                        since or None,
                        member.lineno or 0,
                    ),
                )

    # Recursive walking
    if member.is_module or member.is_class:
        for sub in member.members.values():
            if not isinstance(sub, griffe.Alias):
                walk_griffe(sub, deprecations, class_hierarchy)
