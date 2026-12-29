"""Refs of Python symbols."""

from __future__ import annotations

from typing import TYPE_CHECKING

from packaging.version import Version

if TYPE_CHECKING:
    from collections.abc import Iterable

    from octoscanner.generator.analyzers.python.models import PythonDeprecation


def ref_earliest_since_map(deprecations: Iterable[PythonDeprecation]) -> dict[str, str | None]:
    """Build a map of ref -> earliest ``since`` version.

    Keeps the earliest ``since`` when several deprecations have the same ref.

    Args:
        deprecations (Iterable[PythonDeprecation]): Deprecations, possibly several
            with the same ref.

    Returns:
        dict[str, str | None]: Dict mapping refs (FQNs) to the earliest
            ``since`` version string, or ``None`` if no version is known.

    Examples:
        >>> deprecations = [
        ...     PythonDeprecation(PythonSymbol("foo", PythonSymbolKind.FUNCTION, "Cls", "mod"), "msg", "1.8.0", 1),
        ...     PythonDeprecation(PythonSymbol("foo", PythonSymbolKind.FUNCTION, "Cls", "mod"), "msg", "1.6.0", 1),
        ... ]
        >>> refs = ref_earliest_since_map(deprecations)
        >>> refs["mod.Cls.foo"]
        '1.6.0'

    """
    refs = {}
    for deprecation in deprecations:
        ref = deprecation.symbol.ref
        existing = refs.get(ref)
        if existing is None or (deprecation.since is not None and Version(deprecation.since) < Version(existing)):
            refs[ref] = deprecation.since
    return refs
