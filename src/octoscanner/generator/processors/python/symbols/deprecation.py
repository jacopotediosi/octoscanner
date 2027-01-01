"""Generate Semgrep rules for deprecated OctoPrint Python symbols.

- Generates new Semgrep rules from the deprecations found.
- Parses deprecation messages to extract replacement suggestions for each rule.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.python.models import build_fqn
from octoscanner.generator.processors.python.receivers import format_plugin_self_hint, get_receivers_map
from octoscanner.generator.processors.python.semgrep_utils import build_python_symbol_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.python.models import PythonDeprecation, PythonSymbol
    from octoscanner.generator.rules.collector import RuleCollector

# ---------------------------------------------------------------------------
# Message helpers
# ---------------------------------------------------------------------------


_SUGGESTION_RE = re.compile(
    r"(?:renamed to|replaced by|in favor of|please use|use)\s+"
    r"(?:the\s+|a\s+|an\s+)?[`'\"\u0060]?(\w[\w.()]*)[`'\"\u0060]?",
    re.IGNORECASE,
)
"""Suggestion regex. Matches phrases like "renamed to X", "use Y instead", "replaced by Z"."""


def _create_suggestion(message: str, symbol: PythonSymbol) -> str:
    """Extract a replacement suggestion from a deprecation message.

    Looks for phrases like "renamed to X", "use Y instead" and reformats
    them as ``"Use X instead."``. Falls back to ``"Remove usage of X"``.

    Args:
        message (str): Deprecation message to extract the suggestion from.
        symbol (PythonSymbol): Deprecated symbol.

    Returns:
        str: A suggestion string like ``"Use `octoprint.access.User.apikey` instead."`` or
            ``"Remove usage of `octoprint.access.UserManager.getApiKey`."``.

    Examples:
        >>> from octoscanner.generator.analyzers.python.models import PythonSymbol, PythonSymbolKind
        >>> _create_suggestion(
        ...     "Renamed to apikey",
        ...     PythonSymbol("getApiKey", PythonSymbolKind.FUNCTION, "User", "octoprint.access"),
        ... )
        'Use `octoprint.access.User.apikey` instead.'
        >>> _create_suggestion(
        ...     "use flask.request.remote_addr",
        ...     PythonSymbol("get_remote_address", PythonSymbolKind.FUNCTION, None, "octoprint.server"),
        ... )
        'Use `flask.request.remote_addr` instead.'
        >>> _create_suggestion(
        ...     "No longer needed",
        ...     PythonSymbol("old_func", PythonSymbolKind.FUNCTION, None, "octoprint.util"),
        ... )
        'Remove usage of `octoprint.util.old_func`.'
        >>> _create_suggestion(
        ...     "Moved elsewhere",
        ...     PythonSymbol("octoprint.util.comm", PythonSymbolKind.MODULE, None, None),
        ... )
        'Remove usage of `octoprint.util.comm`.'

    """
    # Try to extract replacement from message
    suggestion_match = _SUGGESTION_RE.search(message)
    if suggestion_match:
        replacement = suggestion_match.group(1).rstrip(".")
        # Derive the `member_name` used for the plugin-side "self" hint and
        # qualify the replacement, based on the shape of the extracted name.
        if "." not in replacement:
            # Bare name (e.g. "apikey"): the name itself is the member;
            # qualify the replacement with module/class (-> "octoprint.access.User.apikey").
            member_name = replacement
            replacement = build_fqn(replacement, symbol.class_name, symbol.module_path)
        elif symbol.class_name and replacement.startswith(f"{symbol.class_name}."):
            # Dotted name on the current class (e.g. "User.apikey"): member is
            # the last segment ("apikey"); prepend the replacement with the module
            # (-> "octoprint.access.User.apikey").
            member_name = replacement.split(".")[-1].rstrip("()")
            replacement = f"{symbol.module_path}.{replacement}" if symbol.module_path else replacement
        else:
            # Any other dotted name (e.g. "flask.request.remote_addr"):
            # external reference, no member (no "self" hint) and replacement
            # left untouched.
            member_name = None
        self_hint = format_plugin_self_hint(symbol.class_name, member_name)
        return f"Use `{replacement}`{f' {self_hint}' if self_hint else ''} instead."

    # Fallback: suggest removing usage
    self_hint = format_plugin_self_hint(symbol.class_name, symbol.name)
    return f"Remove usage of `{symbol.ref}`{f' {self_hint}' if self_hint else ''}."


# ---------------------------------------------------------------------------
# Rule generation
# ---------------------------------------------------------------------------


def _make_rule(rule_id: str, deprecation: PythonDeprecation, receivers_map: dict[str, list[str]]) -> dict | None:
    r"""Create a Semgrep deprecation rule.

    Args:
        rule_id (str): Unique rule identifier (e.g. ``"DEP-PY-SYM-0001"``).
        deprecation (PythonDeprecation): The deprecation to convert into a rule.
        receivers_map (dict[str, list[str]]): Class name -> expressions
            plugins use to reach the class or its instances.

    Returns:
        dict | None: A Semgrep rule dict, or ``None`` if the deprecation
            cannot produce a valid pattern.

    Examples:
        >>> from pprint import pprint
        >>> from octoscanner.generator.analyzers.python.models import PythonDeprecation, PythonSymbol, PythonSymbolKind
        >>> deprecation = PythonDeprecation(
        ...     symbol=PythonSymbol("getApiKey", PythonSymbolKind.FUNCTION, "User", "octoprint.access"),
        ...     message="Use apikey",
        ...     since="1.8.0",
        ...     line_number=42,
        ... )
        >>> rule = _make_rule("DEP-PY-SYM-0001", deprecation, receivers_map={"User": ["User", "_user", "user"]})
        >>> pprint(rule, sort_dicts=False, width=100)
        {'id': 'DEP-PY-SYM-0001',
         'message': 'Use apikey.',
         'languages': ['python'],
         'severity': 'MEDIUM',
         'pattern-either': [{'pattern': 'User.getApiKey'},
                            {'pattern': '$X._user.getApiKey'},
                            {'pattern': 'user.getApiKey'},
                            {'patterns': [{'pattern': '$ALIAS.getApiKey'}, ...]},
                            {'patterns': [{'pattern': 'self.$ATTRIBUTE.getApiKey'}, ...]}],
         'metadata': {'type': 'deprecation',
                      'since': '1.8.0',
                      'suggestion': 'Use `octoprint.access.User.apikey` instead.',
                      '_ref': 'octoprint.access.User.getApiKey'}}

    """
    symbol = deprecation.symbol

    # Fully qualify symbol names in message (e.g. "use foo instead" -> "use `module.Class.foo` instead")
    message = deprecation.message
    if not message.startswith(f"`{symbol.module_path}."):
        self_hint = format_plugin_self_hint(symbol.class_name, symbol.name)
        qualified = f"`{symbol.ref}`{f' {self_hint}' if self_hint else ''}"

        # Try backtick-quoted name first: `foo` -> `module.Class.foo`
        message = message.replace(f"`{symbol.name}`", qualified, 1)

        # Fallback: bare name -> `module.Class.foo` (if message doesn't start with backtick)
        if not message.startswith("`"):
            message = message.replace(symbol.name, qualified, 1)

    suggestion = _create_suggestion(deprecation.message, symbol)
    return build_python_symbol_rule(
        RuleFile.python_symbols_deprecation,
        rule_id,
        symbol,
        receivers_map,
        message,
        deprecation.since,
        suggestion,
    )


def generate_deprecation_rules(
    deprecations: list[PythonDeprecation],
    collector: RuleCollector,
    class_hierarchy: dict[str, list[str]],
) -> None:
    """Add deprecation rules to a collector, skipping those matching the same code as a rule there.

    Args:
        deprecations (list[PythonDeprecation]): Deprecations to generate rules for.
        collector (RuleCollector): Collector to add the rules to.
        class_hierarchy (dict[str, list[str]]): Class -> base-names
            mapping for receiver inheritance.

    Examples:
        >>> generate_deprecation_rules(deprecations, collector, class_hierarchy)
        >>> collector.new_count
        5

    """
    receivers_map = get_receivers_map(class_hierarchy)

    for deprecation in deprecations:
        rule = _make_rule(collector.next_id, deprecation, receivers_map)
        if rule is not None:
            collector.add(rule)
