"""Accessors to the identity and metadata of Semgrep rules."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable


def ref_from_rule(rule: dict) -> str:
    """Get the ref stored in a rule's metadata.

    Args:
        rule (dict): A Semgrep rule dict with ``metadata._ref``.

    Returns:
        str: The ref (FQN for Python symbols, dotted path for settings, etc.).

    Examples:
        >>> rule = {"metadata": {"_ref": "User.getApiKey"}}
        >>> ref_from_rule(rule)
        'User.getApiKey'

    """
    return rule["metadata"]["_ref"]


def rules_by_ref(rules: Iterable[dict]) -> dict[str, dict]:
    """Index rules by the ref stored in their metadata.

    Args:
        rules (Iterable[dict]): Semgrep rule dicts with ``metadata._ref``.

    Returns:
        dict[str, dict]: Each ref mapped to the last rule with that ref.

    Examples:
        >>> rules_by_ref([{"id": "BRK-PY-SYM-0007", "metadata": {"_ref": "User.getApiKey"}}])
        {'User.getApiKey': {'id': 'BRK-PY-SYM-0007', 'metadata': {'_ref': 'User.getApiKey'}}}

    """
    return {ref_from_rule(rule): rule for rule in rules}


def since_from_rule(rule: dict) -> str:
    """Get the OctoPrint "since" version stored in a rule's metadata.

    Args:
        rule (dict): A Semgrep rule dict with ``metadata.since``.

    Returns:
        str: The OctoPrint version since which the rule applies.

    Examples:
        >>> rule = {"metadata": {"since": "1.8.0"}}
        >>> since_from_rule(rule)
        '1.8.0'

    """
    return rule["metadata"]["since"]


def pattern_sig_from_rule(rule: dict) -> str:
    """Create a hashable signature from a rule's Semgrep pattern structure.

    Two rules with identical pattern structures will have the same signature.

    Args:
        rule (dict): A Semgrep rule dict.

    Returns:
        str: A stable string representation of the rule's pattern structure.

    Examples:
        >>> pattern_sig_from_rule({"pattern": "Foo.bar(...)"})
        '{"pattern": "Foo.bar(...)"}'
        >>> a = pattern_sig_from_rule(
        ...     {"pattern-either": [{"pattern": "A.x"}, {"pattern": "B.x"}]}
        ... )
        >>> b = pattern_sig_from_rule(
        ...     {"pattern-either": [{"pattern": "B.x"}, {"pattern": "A.x"}]}
        ... )
        >>> a == b
        True

    """

    def canonicalize(node: object) -> object:
        if isinstance(node, dict):
            return {k: canonicalize(v) for k, v in node.items()}
        if isinstance(node, list):
            canonical_items = [canonicalize(item) for item in node]
            return sorted(canonical_items, key=lambda x: json.dumps(x, sort_keys=True))
        return node

    block = {k: rule[k] for k in ("pattern", "pattern-either", "patterns") if k in rule}
    return json.dumps(canonicalize(block), sort_keys=True)
