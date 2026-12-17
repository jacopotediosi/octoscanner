"""Formatting helpers for the log lines of pipeline processors."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

    from octoscanner.generator.rules.collector import RuleCollector


def format_summary(label: str, new_count: int, unchanged_count: int, empty_message: str) -> str:
    """Format a summary line for rules modified by a processor.

    Formats non-zero counts as ``"N new"``, ``"N unchanged"``
    joined by commas. Returns ``empty_message`` when both are zero.

    Args:
        label (str): Version label prefix (e.g. ``"1.10.0"`` or ``"1.9.0 -> 1.10.0"``).
        new_count (int): Number of new rules generated.
        unchanged_count (int): Number of rules that already existed.
        empty_message (str): Message to show when both counts are zero.

    Returns:
        str: Formatted summary line like ``"  1.10.0: 3 new"``.

    Examples:
        >>> format_summary("1.10.0", 3, 0, "no deprecations")
        '  1.10.0: 3 new'
        >>> format_summary("1.9.0 -> 1.10.0", 0, 0, "no removals")
        '  1.9.0 -> 1.10.0: no removals'
        >>> format_summary("1.5.0", 2, 4, "no rules")
        '  1.5.0: 2 new, 4 unchanged'

    """
    parts = []
    if new_count:
        parts.append(f"{new_count} new")
    if unchanged_count:
        parts.append(f"{unchanged_count} unchanged")
    return f"  {label}: {', '.join(parts) if parts else empty_message}"


def format_total(collector: RuleCollector) -> str:
    """Format the line with the totals of the rules of a collector.

    Args:
        collector (RuleCollector): Collector of the rules to count.

    Returns:
        str: Formatted total line like ``"  Total: 3 new (45 total)"``.

    Examples:
        >>> from octoscanner.generator.rules.collector import RuleCollector
        >>> from octoscanner.generator.rules.registry import RuleFile
        >>> collector = RuleCollector(RuleFile.python_hooks_breaking, [{"id": "BRK-PY-HOOK-0001", "pattern": "a"}])
        >>> collector.add({"id": collector.next_id, "pattern": "b"})
        >>> format_total(collector)
        '  Total: 1 new (2 total)'

    """
    return f"  Total: {collector.new_count} new ({len(collector.rules)} total)"


def format_section(header: str, items: Sequence[str]) -> list[str]:
    """Format a header line followed by indented items (or "None" if empty).

    Args:
        header (str): Header of the section.
        items (Sequence[str]): Items of the section.

    Returns:
        list[str]: Formatted lines of the section.

    Examples:
        >>> format_section("Stale deprecations (1 rules):", ["DEP-PY-SYM-0007"])
        ['  Stale deprecations (1 rules):', '    DEP-PY-SYM-0007']
        >>> format_section("Stale deprecations (0 rules):", [])
        ['  Stale deprecations (0 rules):', '    None']

    """
    return [f"  {header}", *(f"    {item}" for item in items or ["None"])]
