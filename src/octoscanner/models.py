from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

    from packaging.version import Version

    from .rule_files import RulesSummary


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


class RuleCategory(Enum):
    """Category of a scan rule."""

    DEPRECATION = "deprecation"
    BREAKING = "breaking"
    SECURITY = "security"
    QUALITY = "quality"


@dataclass(frozen=True)
class Rule:
    """A scan rule."""

    id: str
    type: RuleCategory
    message: str
    severity: str
    suggestion: str | None = None
    since: Version | None = None


# ---------------------------------------------------------------------------
# Scan results
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """A rule match in a plugin's source code."""

    rule: Rule
    file_path: str  # relative to plugin root
    line_number: int
    end_line_number: int | None = None
    code_snippet: str = ""


@dataclass
class ScanResult:
    """Findings of a scan on a single plugin."""

    findings: list[Finding] = field(default_factory=list)

    @property
    def breaking(self) -> list[Finding]:
        """Findings from breaking-change rules."""
        return [f for f in self.findings if f.rule.type == RuleCategory.BREAKING]

    @property
    def deprecation(self) -> list[Finding]:
        """Findings from deprecation rules."""
        return [f for f in self.findings if f.rule.type == RuleCategory.DEPRECATION]

    @property
    def security(self) -> list[Finding]:
        """Findings from security rules."""
        return [f for f in self.findings if f.rule.type == RuleCategory.SECURITY]

    @property
    def quality(self) -> list[Finding]:
        """Findings from quality rules."""
        return [f for f in self.findings if f.rule.type == RuleCategory.QUALITY]

    @property
    def has_issues(self) -> bool:
        """Whether any finding was reported."""
        return len(self.findings) > 0


@dataclass(frozen=True)
class ScanEngineMessage:
    """An error or warning that the scan engine (e.g., Semgrep/Opengrep) reports about a scan."""

    engine: str
    type: str | None
    path: str | None
    message: str

    def __str__(self) -> str:
        """Describe the message on a single line."""
        message = self.message
        if self.path and self.path not in message:
            message = f"{message} ({self.path})"
        return f"{self.engine}: {self.type}: {message}" if self.type else f"{self.engine}: {message}"


@dataclass(frozen=True)
class RuleStatistic:
    """How often a rule matched across the scanned plugins."""

    rule_id: str
    total_matches: int
    plugins_matched: int
    message: str


@dataclass
class ScanReport:
    """Results of a scan on one or more plugins.

    Attributes:
        results (list[tuple[Path, ScanResult]]): Each scanned plugin, with its findings.
        rules (RulesSummary): Summary of the rules used by the scan.
        engine (str): Name of the engine that ran the scan, e.g. ``"Opengrep"``.
        warnings (list[ScanEngineMessage]): Warnings of the engine, e.g. about files it scanned only in part.

    """

    results: list[tuple[Path, ScanResult]]
    rules: RulesSummary
    engine: str
    warnings: list[ScanEngineMessage] = field(default_factory=list)

    @property
    def has_issues(self) -> bool:
        """Whether any finding was reported."""
        return any(scan_result.has_issues for _, scan_result in self.results)

    def rule_statistics(self) -> list[RuleStatistic]:
        """Return how often each rule matched, most matched rules first."""
        matches = Counter()
        plugins_by_rule = {}
        messages = {}
        for plugin_path, scan_result in self.results:
            for finding in scan_result.findings:
                matches[finding.rule.id] += 1
                plugins_by_rule.setdefault(finding.rule.id, set()).add(plugin_path)
                messages[finding.rule.id] = finding.rule.message

        return [
            RuleStatistic(
                rule_id=rule_id,
                total_matches=count,
                plugins_matched=len(plugins_by_rule[rule_id]),
                message=messages[rule_id],
            )
            for rule_id, count in matches.most_common()
        ]
