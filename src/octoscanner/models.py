from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from packaging.version import Version


class RuleType(Enum):
    """Category of a scan rule."""

    DEPRECATION = "deprecation"
    BREAKING = "breaking"
    SECURITY = "security"
    QUALITY = "quality"


@dataclass(frozen=True)
class RuleFileMetadata:
    """Generation metadata of a rule file."""

    octoscanner_version: str | None
    generated_at: str | None
    octoprint_versions: list[str]


@dataclass(frozen=True)
class Rule:
    """A scan rule."""

    id: str
    type: RuleType
    message: str
    severity: str
    suggestion: str | None = None
    since: Version | None = None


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
        return [f for f in self.findings if f.rule.type == RuleType.BREAKING]

    @property
    def deprecation(self) -> list[Finding]:
        """Findings from deprecation rules."""
        return [f for f in self.findings if f.rule.type == RuleType.DEPRECATION]

    @property
    def security(self) -> list[Finding]:
        """Findings from security rules."""
        return [f for f in self.findings if f.rule.type == RuleType.SECURITY]

    @property
    def quality(self) -> list[Finding]:
        """Findings from quality rules."""
        return [f for f in self.findings if f.rule.type == RuleType.QUALITY]

    @property
    def has_issues(self) -> bool:
        """Whether any finding was reported."""
        return len(self.findings) > 0
