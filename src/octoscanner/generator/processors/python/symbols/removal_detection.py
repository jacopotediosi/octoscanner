"""Find the Python symbols removed between two OctoPrint versions.

The work happens in :func:`find_removals`, which extends the breaking changes
found by ``griffe.find_breaking_changes`` with a custom tree-walking that also
detects private member removals and includes OctoPrint-specific tuning.
"""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING

import griffe

from octoscanner.generator.analyzers.python.griffe_utils import (
    find_griffe_member,
    griffe_class_name,
    griffe_classes_by_name,
    griffe_module_path,
    griffe_symbol_kind,
    resolve_griffe_member,
)
from octoscanner.generator.analyzers.python.models import PythonSymbol, PythonSymbolKind
from octoscanner.generator.processors.python.models import PythonRemoval

if TYPE_CHECKING:
    from collections.abc import Iterable


def possibly_defined_refs(refs: Iterable[str], module: griffe.Module) -> set[str]:
    """Return the refs of the symbols that an OctoPrint version may define.

    Args:
        refs (Iterable[str]): Refs of Python symbols, e.g.
            ``"octoprint.printer.PrinterInterface.connect"``.
        module (griffe.Module): Griffe module for the OctoPrint version.

    Returns:
        set[str]: Those of ``refs`` whose symbol the version defines, possibly in
            a class moved to another module, or may define, in an object whose
            members are unknown.

    Examples:
        >>> from pathlib import Path
        >>> octoprint = griffe.load("octoprint", search_paths=[Path("octoprint_src/2.0.0/src")])
        >>> refs = ["octoprint.util.TemporaryDirectory", "octoprint.users", "octoprint.util.missing"]
        >>> sorted(possibly_defined_refs(refs, octoprint))
        ['octoprint.util.TemporaryDirectory']

    """
    classes = griffe_classes_by_name(module)

    def is_possibly_defined(ref: str) -> bool:
        _, *owner_names, name = ref.split(".")

        owner = module
        for owner_name in owner_names:
            # Find the next module or class of the ref, or the class if it moved to another module
            member = find_griffe_member(owner, owner_name) or classes.get(owner_names[-1])
            if member is None:
                return False

            # Assume that an object whose members are unknown has the symbol
            owner = resolve_griffe_member(member)
            if owner is None or not (owner.is_module or owner.is_class):
                return True

        return find_griffe_member(owner, name) is not None

    return {ref for ref in refs if is_possibly_defined(ref)}


def _removal_of(member: griffe.Object | griffe.Alias, kind: PythonSymbolKind, since: str) -> PythonRemoval | None:
    """Build the removal of a member that an OctoPrint version no longer has.

    Args:
        member (griffe.Object | griffe.Alias): Removed member.
        kind (PythonSymbolKind): Symbol kind of ``member``.
        since (str): OctoPrint version that no longer has ``member``.

    Returns:
        PythonRemoval | None: Removal of ``member``, or ``None`` if the removal isn't reported.

    """
    # Check if the parent is a class
    class_name = None
    with contextlib.suppress(Exception):
        class_name = griffe_class_name(member)

    # Skip nested classes (e.g. BaseModel.Config) - they can't be imported
    # directly and are usually internal implementation details
    if kind == PythonSymbolKind.CLASS and class_name is not None:
        return None

    # Skip __init__: the class is still instantiable via the inherited constructor
    if member.name == "__init__":
        return None

    symbol = PythonSymbol(
        name=member.path if member.is_module else member.name,
        kind=kind,
        class_name=class_name,
        module_path=None if member.is_module else griffe_module_path(member),
    )
    return PythonRemoval(symbol, since)


def _find_griffe_removals(
    _v_old: str,
    old_module: griffe.Module,
    v_new: str,
    new_module: griffe.Module,
) -> list[PythonRemoval]:
    """Find removals between two OctoPrint versions using ``griffe.find_breaking_changes``.

    Args:
        _v_old (str): The older OctoPrint version string.
        old_module (griffe.Module): Griffe module for the older OctoPrint version.
        v_new (str): The newer OctoPrint version string.
        new_module (griffe.Module): Griffe module for the newer OctoPrint version.

    Returns:
        list[PythonRemoval]: PythonRemovals reported by Griffe's breaking changes
            analysis.

    """
    removals = []

    for breakage in griffe.find_breaking_changes(old_module, new_module):
        if breakage.kind != griffe.BreakageKind.OBJECT_REMOVED:
            continue

        # Get the removed object and its kind
        removed = breakage.old_value
        kind = griffe_symbol_kind(removed)
        if not kind:
            continue

        # Add to removals
        removal = _removal_of(removed, kind, v_new)
        if removal is not None:
            removals.append(removal)

    return removals


def _find_custom_removals(
    _v_old: str,
    old_module: griffe.Module,
    v_new: str,
    new_module: griffe.Module,
) -> list[PythonRemoval]:
    """Find removals between two OctoPrint versions with custom tree-walking.

    Walks Griffe's ``.members`` trees recursively.
    Compared to ``griffe.find_breaking_changes``, this applies the following
    OctoPrint-specific behaviors:

    - Includes private members (e.g. ``PrinterInterface._comm``) that plugins may use.
    - Detects relocated classes (e.g. ``octoprint.access.User`` -> ``octoprint.access.users.User``)
      and diffs old members against them.
    - Resolves alias targets (e.g. ``PrinterInterface = PrinterMixin``).
    - Cascades module removals, emitting rules for all nested members.
    - Skips alias members (re-exports) to avoid noise.
    - Checks ``inherited_members`` to avoid detecting a false removal when a method
      moves to a base class.

    Args:
        _v_old (str): The older OctoPrint version string.
        old_module (griffe.Module): Griffe module for the older OctoPrint version.
        v_new (str): The newer OctoPrint version string.
        new_module (griffe.Module): Griffe module for the newer OctoPrint version.

    Returns:
        list[PythonRemoval]: Symbols removed in the newer version.

    Examples:
        >>> from pathlib import Path
        >>> old = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.10.0/src")])
        >>> new = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.11.0/src")])
        >>> removals = _find_custom_removals("1.10.0", old, "1.11.0", new)

    """

    def diff(
        old: griffe.Object | griffe.Alias,
        new: griffe.Object | griffe.Alias | None,
        new_class_index: dict[str, griffe.Object | griffe.Alias],
    ) -> list[PythonRemoval]:
        """Recursively compare old and new module trees, returning found removals.

        Walks through all members of ``old`` and checks if they exist in ``new``.
        Missing members are recorded as removals. For classes and modules,
        recursion continues to find nested removals.

        Args:
            old (griffe.Object | griffe.Alias): The object from the older OctoPrint version.
            new (griffe.Object | griffe.Alias | None): The corresponding object in the newer
                OctoPrint version, or ``None`` if the object was removed.
            new_class_index (dict[str, griffe.Object | griffe.Alias]): Classes of the
                newer OctoPrint version by name, to find where a removed class was
                relocated.

        Returns:
            list[PythonRemoval]: List of detected removals.

        Example:
            >>> removals = diff(old_module, new_module, new_class_index)
            >>> len(removals) > 0
            True

        """
        removals = []

        for old_member in old.members.values():
            # Skip if the old member is an alias
            if old_member.is_alias:
                continue

            # Get the old member kind
            old_member_kind = griffe_symbol_kind(old_member)
            if not old_member_kind:
                continue

            # Search the new member corresponding to the old member
            new_member = find_griffe_member(new, old_member.name) if new else None

            # Member has been removed
            if new_member is None:
                # Add member to removals
                removal = _removal_of(old_member, old_member_kind, v_new)
                if removal is None:
                    continue
                removals.append(removal)

                # If the removed member was a class, check if it was relocated elsewhere
                # and diff the class members against the new location
                if old_member.is_class:
                    relocated = new_class_index.get(old_member.name)
                    removals.extend(diff(old_member, relocated, new_class_index))

                # If the removed member was a module, descend recursively
                # to mark all its children as removed too
                elif old_member.is_module:
                    removals.extend(diff(old_member, None, new_class_index))

            # Member still exists - recurse to search for deeper differences
            elif old_member.is_module or old_member.is_class:
                new_object = resolve_griffe_member(new_member)

                # Skip objects whose members are unknown, e.g. a class now imported from another package
                if new_object is None or (old_member.is_class and not new_object.is_class):
                    continue
                removals.extend(diff(old_member, new_object, new_class_index))

        return removals

    return diff(old_module, new_module, griffe_classes_by_name(new_module))


def find_removals(v_old: str, old_module: griffe.Module, v_new: str, new_module: griffe.Module) -> list[PythonRemoval]:
    """Find all removals by merging ``_find_griffe_removals`` and ``_find_custom_removals`` results.

    Combines our custom diffing with Griffe's breaking changes.

    Args:
        v_old (str): The older OctoPrint version string.
        old_module (griffe.Module): Griffe module for the older OctoPrint version.
        v_new (str): The newer OctoPrint version string.
        new_module (griffe.Module): Griffe module for the newer OctoPrint version.

    Returns:
        list[PythonRemoval]: PythonRemovals from both sources, without duplicates.

    Examples:
        >>> from pathlib import Path
        >>> old_module = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.10.0/src")])
        >>> new_module = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.11.0/src")])
        >>> removals = find_removals("1.10.0", old_module, "1.11.0", new_module)
        >>> removals[0]
        PythonRemoval(symbol=PythonSymbol(name='trustedDownstream', ...), since='1.11.0')

    """
    # Get removals
    custom_removals = _find_custom_removals(v_old, old_module, v_new, new_module)
    griffe_removals = _find_griffe_removals(v_old, old_module, v_new, new_module)

    # Merge and deduplicate
    merged = list(custom_removals)
    seen = {removal.symbol for removal in custom_removals}
    for removal in griffe_removals:
        if removal.symbol not in seen:
            seen.add(removal.symbol)
            merged.append(removal)

    # Return
    return merged
