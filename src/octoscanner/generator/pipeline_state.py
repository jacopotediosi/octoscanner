"""State of a run of the rule generator, shared by its analyzers and processors."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .rules.collector import RuleCollector

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable
    from pathlib import Path

    from .analyzers.js.models import JSAnalysisResult
    from .analyzers.python.models import PythonAnalysisResult
    from .rules.registry import RuleFile


@dataclass
class PipelineState:
    """Workspace through which each step of a rule generator run passes its results on to the following steps.

    Attributes:
        versions (list[str]): Ordered OctoPrint version strings analyzed.
        source_dirs (dict[str, Path]): Source directory of each OctoPrint version.
        rules (dict[RuleFile, list[dict]]): Rule file -> list of rule dicts.
        python_analysis_results (dict[str, PythonAnalysisResult]): Python analysis
            result of each OctoPrint version.
        js_analysis_results (dict[str, JSAnalysisResult]): JavaScript analysis
            result of each OctoPrint version.
        rules_loaded_from_files (dict[RuleFile, list[dict]]): Rules that each
            rule file had when the run started.

    """

    versions: list[str]
    source_dirs: dict[str, Path]
    rules: dict[RuleFile, list[dict]]
    python_analysis_results: dict[str, PythonAnalysisResult] = field(default_factory=dict)
    js_analysis_results: dict[str, JSAnalysisResult] = field(default_factory=dict)
    rules_loaded_from_files: dict[RuleFile, list[dict]] = field(init=False)

    def __post_init__(self) -> None:
        """Record the rules that each rule file has when the run starts."""
        self.rules_loaded_from_files = {rule_file: list(rules) for rule_file, rules in self.rules.items()}

    def is_loaded_from_file(self, rule_file: RuleFile, rule_id: str) -> bool:
        """Tell whether a rule was loaded from its rule file, rather than generated in this run.

        Args:
            rule_file (RuleFile): Rule file of the rule.
            rule_id (str): ID of the rule.

        Returns:
            bool: Whether ``rule_file`` had a rule with ID ``rule_id`` when the run started.

        """
        return any(rule["id"] == rule_id for rule in self.rules_loaded_from_files.get(rule_file, []))

    @property
    def latest_version(self) -> str:
        """Latest OctoPrint version analyzed."""
        return self.versions[-1]

    @property
    def latest_python_analysis_result(self) -> PythonAnalysisResult:
        """Python analysis result of the latest OctoPrint version analyzed."""
        return self.python_analysis_results[self.latest_version]

    @property
    def latest_js_analysis_result(self) -> JSAnalysisResult:
        """JavaScript analysis result of the latest OctoPrint version analyzed."""
        return self.js_analysis_results[self.latest_version]

    def collector(self, rule_file: RuleFile, *, other_rules: Iterable[dict] = ()) -> RuleCollector:
        """Create a collector of the new rules generated for a rule file.

        Args:
            rule_file (RuleFile): Rule file the new rules are added to.
            other_rules (Iterable[dict]): Other rules, whose code the added rules
                must not match and whose IDs they must not reuse.

        Returns:
            RuleCollector: Collector adding rules to those of ``rule_file``.

        """
        return RuleCollector(rule_file, self.rules[rule_file], other_rules=other_rules)

    def drop_rules(self, rule_file: RuleFile, predicate: Callable[[dict], bool]) -> list[dict]:
        """Drop the rules of a rule file that satisfy a predicate.

        Args:
            rule_file (RuleFile): Rule file to drop rules from.
            predicate (Callable[[dict], bool]): Predicate to test each rule with.

        Returns:
            list[dict]: Dropped rules, in the order they had in ``rule_file``.

        Examples:
            >>> from octoscanner.generator.rules.registry import RuleFile
            >>> rules = {RuleFile.python_hooks_breaking: [{"id": "BRK-PY-HOOK-0001"}, {"id": "BRK-PY-HOOK-0002"}]}
            >>> state = PipelineState(versions=[], source_dirs={}, rules=rules)
            >>> state.drop_rules(RuleFile.python_hooks_breaking, lambda rule: rule["id"] == "BRK-PY-HOOK-0001")
            [{'id': 'BRK-PY-HOOK-0001'}]
            >>> state.rules[RuleFile.python_hooks_breaking]
            [{'id': 'BRK-PY-HOOK-0002'}]

        """
        kept_rules, dropped_rules = [], []

        for rule in self.rules[rule_file]:
            (dropped_rules if predicate(rule) else kept_rules).append(rule)

        self.rules[rule_file] = kept_rules
        return dropped_rules
