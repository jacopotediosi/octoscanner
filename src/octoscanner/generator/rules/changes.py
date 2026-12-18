"""Compare the rules of a rule file before and after a run of the generator."""

from __future__ import annotations

from enum import StrEnum


class RuleFileChange(StrEnum):
    """How a rule of a rule file changed during a run of the generator."""

    ADDED = "added"
    REMOVED = "removed"
    UPDATED = "updated"
    UNCHANGED = "unchanged"


def rule_file_changes(loaded_rules: list[dict], rules: list[dict]) -> dict[RuleFileChange, list[dict]]:
    """Compare the rules of a rule file before and after a run of the generator, by ID.

    Args:
        loaded_rules (list[dict]): Rules of the rule file when the run started.
        rules (list[dict]): Rules of the rule file when the run ended.

    Returns:
        dict[RuleFileChange, list[dict]]: The rules that the run changed, by how it
            changed them, each as it is at the end of the run, or as it was at
            the start if the run removed it.

    Examples:
        >>> changes = rule_file_changes([{"id": "A", "x": 1}, {"id": "B"}], [{"id": "A", "x": 2}, {"id": "C"}])
        >>> changes[RuleFileChange.ADDED], changes[RuleFileChange.REMOVED], changes[RuleFileChange.UPDATED]
        ([{'id': 'C'}], [{'id': 'B'}], [{'id': 'A', 'x': 2}])

    """
    loaded_by_id = {rule["id"]: rule for rule in loaded_rules}
    rule_ids = {rule["id"] for rule in rules}
    return {
        RuleFileChange.ADDED: [rule for rule in rules if rule["id"] not in loaded_by_id],
        RuleFileChange.REMOVED: [rule for rule in loaded_rules if rule["id"] not in rule_ids],
        RuleFileChange.UPDATED: [
            rule for rule in rules if rule["id"] in loaded_by_id and loaded_by_id[rule["id"]] != rule
        ],
    }
