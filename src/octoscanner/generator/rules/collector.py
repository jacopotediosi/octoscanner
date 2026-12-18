"""Collect the new rules generated for rule files."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .identity import pattern_sig_from_rule

if TYPE_CHECKING:
    from collections.abc import Iterable

    from .registry import RuleFile


@dataclass(frozen=True)
class RuleCounts:
    """Counts of the rules offered to a collector, by what the collector did with them.

    Attributes:
        new (int): Rules added.
        existing (int): Rules not added, since they match the same code as a rule
            there before any rule was added.
        repeated (int): Rules not added, since they match the same code as a rule
            added earlier.

    """

    new: int
    existing: int
    repeated: int

    @property
    def total(self) -> int:
        """Number of rules offered to the collector."""
        return self.new + self.existing + self.repeated


def _next_rule_number(existing_rules: list[dict], prefix: str) -> int:
    """Return the number of the next rule ID with the given prefix.

    Args:
        existing_rules (list[dict]): Existing rules to scan for the highest ID.
        prefix (str): Rule ID prefix (e.g. ``"DEP-PY-SYM"``, ``"BRK-PY-SYM"``).

    Returns:
        int: Number that the next available rule ID ends with.

    Examples:
        >>> _next_rule_number([{"id": "DEP-PY-SYM-0001"}, {"id": "DEP-PY-SYM-0007"}], "DEP-PY-SYM")
        8
        >>> _next_rule_number([], "DEP-PY-SYM")
        1

    """
    pattern = re.compile(rf"^{re.escape(prefix)}[-_](\d+)$", re.IGNORECASE)
    numbers = [int(m.group(1)) for r in existing_rules for m in [pattern.match(r.get("id", ""))] if m]
    return max(numbers, default=0) + 1


class RuleCollector:
    """Collector of the new rules generated for a rule file.

    Attributes:
        rule_file (RuleFile): Rule file the rules belong to.
        rules (list[dict]): Rules of ``rule_file``, including the added ones.
        new_count (int): Number of rules added.

    Examples:
        >>> from octoscanner.generator.rules.registry import RuleFile
        >>> collector = RuleCollector(RuleFile.python_hooks_breaking, [{"id": "BRK-PY-HOOK-0001", "pattern": "a"}])
        >>> collector.next_id
        'BRK-PY-HOOK-0002'
        >>> collector.add({"id": collector.next_id, "pattern": "b"})  # added
        >>> collector.add({"id": collector.next_id, "pattern": "a"})  # already there
        >>> collector.add({"id": collector.next_id, "pattern": "b"})  # duplicate of the rule added
        >>> [rule["id"] for rule in collector.rules]
        ['BRK-PY-HOOK-0001', 'BRK-PY-HOOK-0002']
        >>> collector.take_counts()
        RuleCounts(new=1, existing=1, repeated=1)

    """

    def __init__(self, rule_file: RuleFile, rules: list[dict], *, other_rules: Iterable[dict] = ()) -> None:
        """Initialize the collector.

        Args:
            rule_file (RuleFile): Rule file the rules belong to.
            rules (list[dict]): Rules of ``rule_file``, extended in place by :meth:`add`.
            other_rules (Iterable[dict]): Other rules, whose code the added rules
                must not match and whose IDs they must not reuse.

        """
        known_rules = [*rules, *other_rules]

        self.rule_file = rule_file
        """Rule file the rules belong to."""

        self.rules = rules
        """Rules of the rule file, including the added ones."""

        self.new_count = 0
        """Number of rules added."""

        self._existing_patterns = {pattern_sig_from_rule(rule) for rule in known_rules}
        """Pattern signatures of the rules that were there before any rule was added."""

        self._added_patterns: set[str] = set()
        """Pattern signatures of the added rules."""

        self._next_number = _next_rule_number(known_rules, rule_file.id_prefix)
        """Number that the ID of the next added rule ends with."""

        self._untaken_new_count = 0
        """Number of rules added since the counts were last taken."""

        self._untaken_existing_count = 0
        """Number of rules matching a rule there before any was added, since the counts were last taken."""

        self._untaken_repeated_count = 0
        """Number of rules matching a rule added earlier, since the counts were last taken."""

    @property
    def next_id(self) -> str:
        """ID that the next added rule must have."""
        return f"{self.rule_file.id_prefix}-{self._next_number:04d}"

    def add(self, rule: dict) -> None:
        """Add a rule, unless it duplicates one already there.

        Args:
            rule (dict): Rule to add, built with :attr:`next_id` as its ID.

        """
        pattern_sig = pattern_sig_from_rule(rule)
        if pattern_sig in self._added_patterns:
            self._untaken_repeated_count += 1
            return
        if pattern_sig in self._existing_patterns:
            self._untaken_existing_count += 1
            return

        self._added_patterns.add(pattern_sig)
        self.rules.append(rule)
        self._next_number += 1
        self.new_count += 1
        self._untaken_new_count += 1

    def take_counts(self) -> RuleCounts:
        """Count the rules offered to the collector since the counts were last taken.

        Returns:
            RuleCounts: Counts of the rules offered since the counts were last
                taken, by what the collector did with them.

        """
        counts = RuleCounts(
            new=self._untaken_new_count,
            existing=self._untaken_existing_count,
            repeated=self._untaken_repeated_count,
        )
        self._untaken_new_count = self._untaken_existing_count = self._untaken_repeated_count = 0
        return counts
