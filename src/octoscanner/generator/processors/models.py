"""Models of what happens to the rules during a run of the generator."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from octoscanner.generator.rules.identity import ref_from_rule

if TYPE_CHECKING:
    from octoscanner.generator.rules.registry import RuleFile


class RuleRework(StrEnum):
    """How a processor reworked a rule."""

    DROPPED = "dropped"
    RESTATED = "restated"
    PROMOTED = "promoted"


@dataclass(frozen=True)
class ReworkedRule:
    """Rule that a processor reworked.

    Attributes:
        rule_file (RuleFile): Rule file the rule belonged to.
        rule_id (str): ID of the rule.
        ref (str): Ref of the rule.
        rework (RuleRework): How the processor reworked the rule.
        superseded_by (str | None): ID of the rule replacing it, if any.

    """

    rule_file: RuleFile
    rule_id: str
    ref: str
    rework: RuleRework
    superseded_by: str | None = None

    @classmethod
    def from_rule(
        cls,
        rule_file: RuleFile,
        rule: dict,
        rework: RuleRework,
        superseded_by: str | None = None,
    ) -> ReworkedRule:
        """Describe how a processor reworked a rule.

        Args:
            rule_file (RuleFile): Rule file the rule belonged to.
            rule (dict): The rule.
            rework (RuleRework): How the processor reworked the rule.
            superseded_by (str | None): ID of the rule replacing it, if any.

        Returns:
            ReworkedRule: How ``rule`` was reworked.

        Examples:
            >>> from octoscanner.generator.rules.registry import RuleFile
            >>> rule = {"id": "BRK-PY-HOOK-0001", "metadata": {"_ref": "octoprint.foo"}}
            >>> ReworkedRule.from_rule(RuleFile.python_hooks_breaking, rule, RuleRework.DROPPED).ref
            'octoprint.foo'

        """
        return cls(rule_file, rule["id"], ref_from_rule(rule), rework, superseded_by)


@dataclass(frozen=True)
class NormalizationPassResult:
    """What a normalization pass did.

    Attributes:
        title (str): What the pass reworks, e.g. ``"Python settings removals covered by a parent path"``.
        reworked_rules (list[ReworkedRule]): Rules the pass reworked, in the order
            it handled them.

    """

    title: str
    reworked_rules: list[ReworkedRule]
