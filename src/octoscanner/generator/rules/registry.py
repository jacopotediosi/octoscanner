"""Registry of the rule files written by the generator."""

from __future__ import annotations

from enum import Enum

from octoscanner.models import RuleCategory

_CATEGORY_CODES = {
    RuleCategory.DEPRECATION: "DEP",
    RuleCategory.BREAKING: "BRK",
    RuleCategory.SECURITY: "SEC",
    RuleCategory.QUALITY: "QLT",
}
"""Code of each rule category in rule IDs."""


class RuleFile(Enum):
    """Rule file registry.

    Attributes:
        category (RuleCategory): Rule category (e.g. ``RuleCategory.DEPRECATION``).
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

    python_symbols_deprecation = (RuleCategory.DEPRECATION, "Python symbols", "PY-SYM", "MEDIUM")
    python_symbols_breaking = (RuleCategory.BREAKING, "Python symbols", "PY-SYM", "CRITICAL")

    python_signatures_breaking = (RuleCategory.BREAKING, "Python signatures", "PY-SIG", "HIGH")

    python_settings_deprecation = (RuleCategory.DEPRECATION, "Python settings", "PY-STG", "MEDIUM")
    python_settings_breaking = (RuleCategory.BREAKING, "Python settings", "PY-STG", "CRITICAL")

    python_compatibility_breaking = (RuleCategory.BREAKING, "Python compatibility", "PY-COM", "CRITICAL")

    python_control_properties_deprecation = (RuleCategory.DEPRECATION, "Python control properties", "PY-CTRL", "MEDIUM")
    python_control_properties_breaking = (RuleCategory.BREAKING, "Python control properties", "PY-CTRL", "CRITICAL")
    python_control_properties_quality = (RuleCategory.QUALITY, "Python control properties", "PY-CTRL", "MEDIUM")

    python_hooks_breaking = (RuleCategory.BREAKING, "Python hooks", "PY-HOOK", "CRITICAL")

    js_symbols_deprecation = (RuleCategory.DEPRECATION, "JS symbols", "JS-SYM", "MEDIUM")
    js_symbols_breaking = (RuleCategory.BREAKING, "JS symbols", "JS-SYM", "CRITICAL")

    js_signatures_breaking = (RuleCategory.BREAKING, "JS signatures", "JS-SIG", "HIGH")

    js_callbacks_breaking = (RuleCategory.BREAKING, "JS callbacks", "JS-CB", "CRITICAL")

    def __init__(self, category: RuleCategory, subject: str, subject_code: str, severity: str) -> None:
        """Initialize the rule file."""
        self.category = category
        self.subject = subject
        self.subject_code = subject_code
        self.severity = severity

    @property
    def path(self) -> str:
        """Relative rules path (e.g. ``"deprecation/python_symbols.yaml"``)."""
        return f"{self.category.value}/{self.subject.lower().replace(' ', '_')}.yaml"

    @property
    def title(self) -> str:
        """Human-readable title of the rule file."""
        return f"Octoscanner {self.category.value} rules: {self.subject}"

    @property
    def id_prefix(self) -> str:
        """ID prefix of the rules in the file (e.g. ``"DEP-PY-SYM"``, ``"BRK-PY-STG"``)."""
        return f"{_CATEGORY_CODES[self.category]}-{self.subject_code}"
