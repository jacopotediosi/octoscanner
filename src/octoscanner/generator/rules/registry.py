"""Registry of the rule files written by the generator."""

from __future__ import annotations

from enum import Enum

from octoscanner.models import RuleType

_TYPE_CODES = {
    RuleType.DEPRECATION: "DEP",
    RuleType.BREAKING: "BRK",
    RuleType.SECURITY: "SEC",
    RuleType.QUALITY: "QLT",
}
"""Code of each rules type in rule IDs."""


class RuleFile(Enum):
    """Rule file registry.

    Attributes:
        rules_type (RuleType): Rules type (e.g. ``RuleType.DEPRECATION``).
        subject (str): Subject of the rules in the file (e.g. ``"Python symbols"``).
        subject_code (str): Code of the subject in rule IDs (e.g. ``"PY-SYM"``).
        severity (str): Default Semgrep severity for rules in this file (e.g. ``"MEDIUM"``).

    Examples:
        >>> RuleFile.python_symbols_deprecation.path
        'deprecation/python_symbols.yaml'
        >>> RuleFile.python_symbols_deprecation.title
        'Octoscanner deprecation rules: Python symbols'
        >>> RuleFile.python_symbols_deprecation.id_prefix
        'DEP-PY-SYM'
        >>> RuleFile.python_symbols_deprecation.severity
        'MEDIUM'

    """

    python_symbols_deprecation = (RuleType.DEPRECATION, "Python symbols", "PY-SYM", "MEDIUM")
    python_symbols_breaking = (RuleType.BREAKING, "Python symbols", "PY-SYM", "CRITICAL")

    python_signatures_breaking = (RuleType.BREAKING, "Python signatures", "PY-SIG", "HIGH")

    python_settings_deprecation = (RuleType.DEPRECATION, "Python settings", "PY-STG", "MEDIUM")
    python_settings_breaking = (RuleType.BREAKING, "Python settings", "PY-STG", "CRITICAL")

    python_compatibility_breaking = (RuleType.BREAKING, "Python compatibility", "PY-COM", "CRITICAL")

    python_control_properties_deprecation = (RuleType.DEPRECATION, "Python control properties", "PY-CTRL", "MEDIUM")
    python_control_properties_breaking = (RuleType.BREAKING, "Python control properties", "PY-CTRL", "CRITICAL")
    python_control_properties_quality = (RuleType.QUALITY, "Python control properties", "PY-CTRL", "MEDIUM")

    python_hooks_breaking = (RuleType.BREAKING, "Python hooks", "PY-HOOK", "CRITICAL")

    def __init__(self, rules_type: RuleType, subject: str, subject_code: str, severity: str) -> None:
        """Initialize the rule file."""
        self.rules_type = rules_type
        self.subject = subject
        self.subject_code = subject_code
        self.severity = severity

    @property
    def path(self) -> str:
        """Relative rules path (e.g. ``"deprecation/python_symbols.yaml"``)."""
        return f"{self.rules_type.value}/{self.subject.lower().replace(' ', '_')}.yaml"

    @property
    def title(self) -> str:
        """Human-readable title of the rule file."""
        return f"Octoscanner {self.rules_type.value} rules: {self.subject}"

    @property
    def id_prefix(self) -> str:
        """ID prefix of the rules in the file (e.g. ``"DEP-PY-SYM"``, ``"BRK-PY-STG"``)."""
        return f"{_TYPE_CODES[self.rules_type]}-{self.subject_code}"
