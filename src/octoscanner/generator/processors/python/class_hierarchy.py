"""Helpers for class hierarchies."""

from __future__ import annotations

from typing import TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
    from collections.abc import Callable, Hashable

_Item = TypeVar("_Item")


def ancestry_depth(class_name: str, hierarchy: dict[str, list[str]], seen: set[str] | None = None) -> int:
    """Measure how deep a class is in the hierarchy.

    Args:
        class_name (str): Class name to look up.
        hierarchy (dict[str, list[str]]): Class -> base-names mapping.
        seen (set[str] | None): Classes already visited (cycle guard).

    Returns:
        int: Length of the longest chain of base classes above the class. ``0``
            for base classes or classes not in the hierarchy.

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
    if class_name in seen:
        return 0
    seen.add(class_name)

    # No parents in hierarchy - this is a base class (depth 0)
    bases = hierarchy.get(class_name, [])
    if not bases:
        return 0

    # Depth = 1 (for this level) + max depth among parents
    return 1 + max(ancestry_depth(b, hierarchy, set(seen)) for b in bases)


def is_subclass_of(
    class_name: str,
    base_name: str,
    hierarchy: dict[str, list[str]],
    seen: set[str] | None = None,
) -> bool:
    """Check if a class is a subclass of another one using the hierarchy.

    Args:
        class_name (str): Class name to check.
        base_name (str): Potential base class name.
        hierarchy (dict[str, list[str]]): Class -> base-names mapping.
        seen (set[str] | None): Classes already visited (cycle guard).

    Returns:
        bool: ``True`` if ``class_name`` inherits from ``base_name``.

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
    if class_name in seen:
        return False
    seen.add(class_name)

    # Check direct inheritance
    bases = hierarchy.get(class_name, [])
    if base_name in bases:
        return True

    # Check transitive inheritance through ancestors
    return any(is_subclass_of(b, base_name, hierarchy, set(seen)) for b in bases)


def filter_subclass_duplicates(
    items: list[_Item],
    hierarchy: dict[str, list[str]],
    class_name_of: Callable[[_Item], str | None],
    key: Callable[[_Item], Hashable],
) -> list[_Item]:
    """Filter out items that duplicate, on a subclass, an item of a base class.

    Items are duplicates when they differ only in the class they are about. If
    a member is removed from class A and class B, and B is a subclass of A, keep
    only the removal for A (the base).

    Args:
        items (list[_Item]): Items to filter.
        hierarchy (dict[str, list[str]]): Class -> base-names mapping.
        class_name_of (Callable[[_Item], str | None]): Returns the name of the
            class an item is about, or ``None`` for an item not about a class.
        key (Callable[[_Item], Hashable]): Returns what identifies an item apart
            from the class it is about.

    Returns:
        list[_Item]: Filtered list with subclass duplicates removed.

    Examples:
        >>> hierarchy = {"ApiUser": ["User"]}
        >>> removed_members = [("User", "is_anonymous"), ("ApiUser", "is_anonymous"), ("ApiUser", "apikey")]
        >>> filter_subclass_duplicates(
        ...     removed_members,
        ...     hierarchy,
        ...     class_name_of=lambda member: member[0],
        ...     key=lambda member: member[1],
        ... )
        [('User', 'is_anonymous'), ('ApiUser', 'apikey')]

    """
    result = []

    # Group items
    groups = {}
    for item in items:
        groups.setdefault(key(item), []).append(item)

    # Process groups
    for group in groups.values():
        # Single item - no duplicate to filter
        if len(group) == 1:
            result.append(group[0])
            continue

        # Find "covered" classes: those that inherit from another in the group
        class_names = {class_name for class_name in map(class_name_of, group) if class_name}
        covered = {
            class_name
            for class_name in class_names
            if any(other != class_name and is_subclass_of(class_name, other, hierarchy) for other in class_names)
        }

        # Keep only items for base classes (not covered by another)
        result.extend(item for item in group if class_name_of(item) not in covered)

    return result
