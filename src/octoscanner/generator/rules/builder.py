"""Build Semgrep rules."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .registry import RuleFile

# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------


def _clean_message(message: str) -> str:
    """Clean a message: strip whitespace, ensure trailing punctuation.

    Args:
        message (str): Raw message.

    Returns:
        str: Cleaned message.

    Examples:
        >>> _clean_message("  Deprecated since 1.5.0  ")
        'Deprecated since 1.5.0.'
        >>> _clean_message("Use foo instead!")
        'Use foo instead!'

    """
    cleaned = message.strip()
    if cleaned and not cleaned.endswith((".", "!", "?")):
        cleaned += "."
    return cleaned


# ---------------------------------------------------------------------------
# Semgrep pattern helpers
# ---------------------------------------------------------------------------


def pattern_either(patterns: list[dict]) -> dict:
    """Combine Semgrep patterns into a pattern block matching any of them.

    Args:
        patterns (list[dict]): Semgrep patterns, at least one.

    Returns:
        dict: Semgrep pattern block matching any of ``patterns``.

    Examples:
        >>> pattern_either([{"pattern": "a.x"}])
        {'pattern': 'a.x'}
        >>> pattern_either([{"pattern": "a.x"}, {"pattern": "b.x"}])
        {'pattern-either': [{'pattern': 'a.x'}, {'pattern': 'b.x'}]}

    """
    return patterns[0] if len(patterns) == 1 else {"pattern-either": patterns}


def narrow_pattern_body(pattern_body: dict, clauses: Sequence[dict]) -> dict:
    """Restrict a Semgrep pattern block with further clauses.

    Args:
        pattern_body (dict): Semgrep pattern block.
        clauses (Sequence[dict]): Semgrep clauses, e.g. ``pattern-not`` ones.

    Returns:
        dict: Semgrep pattern block matching what both ``pattern_body`` and
            ``clauses`` allow.

    Examples:
        >>> narrow_pattern_body({"pattern": "a.x"}, [{"pattern-not": "a.x()"}])
        {'patterns': [{'pattern': 'a.x'}, {'pattern-not': 'a.x()'}]}
        >>> narrow_pattern_body({"patterns": [{"pattern": "a.x"}]}, [{"pattern-not": "a.x()"}])
        {'patterns': [{'pattern': 'a.x'}, {'pattern-not': 'a.x()'}]}

    """
    return {"patterns": [*pattern_body.get("patterns", [pattern_body]), *clauses]}


def metavariable_regex(metavariable: str, regex: str) -> dict:
    """Build a Semgrep clause requiring the code bound to a metavariable to match a regex.

    Args:
        metavariable (str): Metavariable to constrain (e.g. ``"$METHOD"``).
        regex (str): Regex the code bound to ``metavariable`` must match.

    Returns:
        dict: Semgrep ``metavariable-regex`` clause.

    Examples:
        >>> metavariable_regex("$METHOD", "^(get|set)$")
        {'metavariable-regex': {'metavariable': '$METHOD', 'regex': '^(get|set)$'}}

    """
    return {"metavariable-regex": {"metavariable": metavariable, "regex": regex}}


# ---------------------------------------------------------------------------
# Rule builders
# ---------------------------------------------------------------------------


def build_rule(
    rule_file: RuleFile,
    rule_id: str,
    ref: str,
    message: str,
    pattern_body: dict,
    metadata: dict,
    languages: list[str],
    *,
    paths: dict | None = None,
) -> dict:
    """Assemble a complete Semgrep rule dict.

    The rule gets the category and the severity of ``rule_file``. The ``ref``
    argument is stored under ``metadata._ref`` and identifies what the rule
    targets (FQN for Python symbols, dotted path for settings paths, etc.).

    Args:
        rule_file (RuleFile): Rule file the rule belongs to.
        rule_id (str): Unique rule identifier (e.g. ``"DEP-PY-SYM-0001"``).
        ref (str): Ref identifying what the rule targets. Stored under
            ``metadata._ref``.
        message (str): Human-readable message for the Semgrep finding.
        pattern_body (dict): Pre-built Semgrep pattern block, e.g.
            ``{"pattern": "..."}``, ``{"pattern-either": [...]}``,
            ``{"patterns": [...]}``.
        metadata (dict): Dict of metadata fields, besides the rule category.
        languages (list[str]): Semgrep languages (e.g. ``["python"]``).
        paths (dict | None): Semgrep ``paths`` filter, e.g.
            ``{"include": ["*.py"]}``, or ``None`` for no filter.

    Returns:
        dict: A complete Semgrep rule dict.

    Examples:
        >>> from octoscanner.generator.rules.registry import RuleFile
        >>> build_rule(
        ...     RuleFile.python_symbols_deprecation,
        ...     rule_id="DEP-PY-SYM-0001",
        ...     ref="octoprint.util.foo",
        ...     message="Deprecated symbol.",
        ...     pattern_body={"pattern": "octoprint.util.foo"},
        ...     metadata={"since": "1.8.0"},
        ...     languages=["python"],
        ... )
        {'id': 'DEP-PY-SYM-0001',
         'message': 'Deprecated symbol.',
         'languages': ['python'],
         'severity': 'MEDIUM',
         'pattern': 'octoprint.util.foo',
         'metadata': {'type': 'deprecation',
                      'since': '1.8.0',
                      '_ref': 'octoprint.util.foo'}}
        >>> build_rule(
        ...     RuleFile.python_symbols_breaking,
        ...     rule_id="BRK-PY-SYM-0007",
        ...     ref="octoprint.access.User.getApiKey",
        ...     message="Removed in 2.0.0.",
        ...     pattern_body={"pattern-either": [
        ...         {"pattern": "User.getApiKey"},
        ...         {"pattern": "$X._user.getApiKey"},
        ...     ]},
        ...     metadata={"since": "2.0.0"},
        ...     languages=["python"],
        ... )
        {'id': 'BRK-PY-SYM-0007',
         'message': 'Removed in 2.0.0.',
         'languages': ['python'],
         'severity': 'CRITICAL',
         'pattern-either': [{'pattern': 'User.getApiKey'},
                            {'pattern': '$X._user.getApiKey'}],
         'metadata': {'type': 'breaking',
                      'since': '2.0.0',
                      '_ref': 'octoprint.access.User.getApiKey'}}

    """
    metadata = {"type": rule_file.category.value, **metadata, "_ref": ref}
    if "suggestion" in metadata:
        metadata["suggestion"] = _clean_message(metadata["suggestion"])

    return {
        "id": rule_id,
        "message": _clean_message(message),
        "languages": languages,
        "severity": rule_file.severity,
        **pattern_body,
        **({"paths": paths} if paths else {}),
        "metadata": metadata,
    }
