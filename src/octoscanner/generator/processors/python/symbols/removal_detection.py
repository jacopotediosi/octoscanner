"""Find the Python symbols removed between two OctoPrint versions.

The work happens in :func:`find_removals`, which extends the breaking changes
found by ``griffe.find_breaking_changes`` with a custom tree-walking that also
detects private member removals and includes OctoPrint-specific tuning.
"""

from __future__ import annotations

import contextlib

import griffe

from octoscanner.generator.analyzers.python.griffe_utils import (
    griffe_class_name,
    griffe_module_path,
    griffe_symbol_kind,
)
from octoscanner.generator.analyzers.python.models import PythonSymbol, PythonSymbolKind
from octoscanner.generator.processors.python.models import PythonRemoval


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
        >>> old = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.10.0/src")])
        >>> new = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.11.0/src")])
        >>> removals = _find_custom_removals("1.10.0", old, "1.11.0", new)

    """

    def build_class_index(root: griffe.Object) -> dict[str, griffe.Object | griffe.Alias]:
        """Build a name -> class mapping by walking the module tree.

        Args:
            root (griffe.Object): The root module to index.

        Returns:
            dict[str, griffe.Object | griffe.Alias]: Mapping from class name to class object.
                Only the first occurrence of each class name is stored.

        Examples:
            >>> index = build_class_index(new_module)
            >>> index["User"].is_class
            True

        """
        index = {}

        def walk(obj: griffe.Object | griffe.Alias) -> None:
            for member in obj.members.values():
                with contextlib.suppress(Exception):
                    if member.is_class and member.name not in index:
                        index[member.name] = member
                    if member.is_module and not member.is_alias:
                        walk(member)

        walk(root)
        return index

    def resolve_alias_target(attr: griffe.Object | griffe.Alias) -> griffe.Object | griffe.Alias | None:
        """Resolve an attribute that aliases a class to its target class.

        For example, the attribute ``PrinterInterface = PrinterMixin`` resolves to
        the class ``PrinterMixin``.

        Args:
            attr (griffe.Object | griffe.Alias): The attribute to check.

        Returns:
            griffe.Object | griffe.Alias | None: The target class if ``attr`` is an alias
                to a class, otherwise ``None``.

        Example:
            >>> # Given: PrinterInterface = PrinterMixin
            >>> attr = new_module["printer"].members["PrinterInterface"]
            >>> target = resolve_alias_target(attr)
            >>> target.name
            'PrinterMixin'

        """
        # If attr is not an attribute that aliases a class, return None
        if not attr.is_attribute or not hasattr(attr, "value") or attr.value is None:
            return None

        # Get the name of the aliased class
        attr_value_str = str(attr.value).strip()
        if not attr_value_str or not attr_value_str.isidentifier():
            return None

        # Look for the target class among siblings in the same module
        parent = attr.parent
        if parent:
            sibling = parent.members.get(attr_value_str)
            if sibling is not None:
                with contextlib.suppress(Exception):
                    if sibling.is_class:
                        return sibling

        # Aliased class not found - return None
        return None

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
            new_member = None
            if new:
                new_member = new.members.get(old_member.name)
                # For classes, also check inherited members (e.g. method moved to base class)
                if new_member is None and new.is_class:
                    with contextlib.suppress(Exception):
                        new_member = new.inherited_members.get(old_member.name)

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

            # Member was a class and its type changed - it might be aliased
            elif old_member.is_class and not new_member.is_class:
                # Check if the new member is an alias to another class (e.g. PrinterInterface = PrinterMixin)
                alias_target = resolve_alias_target(new_member)
                if alias_target is None:
                    # Not an alias to another class - actually removed
                    symbol = PythonSymbol(
                        name=old_member.name,
                        kind=PythonSymbolKind.CLASS,
                        class_name=None,
                        module_path=griffe_module_path(old_member),
                    )
                    removals.append(PythonRemoval(symbol, v_new))
                else:
                    # It's an alias - class name still usable, check internal differences
                    removals.extend(diff(old_member, alias_target, new_class_index))

            # Member still exists - recurse to search for deeper differences
            elif old_member.is_module or old_member.is_class:
                removals.extend(diff(old_member, new_member, new_class_index))

        return removals

    new_module_class_index = build_class_index(new_module)
    return diff(old_module, new_module, new_module_class_index)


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
