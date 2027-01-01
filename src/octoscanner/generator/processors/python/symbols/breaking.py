"""Generate Semgrep rules for removed OctoPrint Python symbols.

Converts the removals found by :func:`~.removal_detection.find_removals` into
Semgrep breaking rules.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.python.models import PythonSymbolKind
from octoscanner.generator.processors.python.class_hierarchy import ancestry_depth, filter_subclass_duplicates
from octoscanner.generator.processors.python.receivers import format_plugin_self_hint, get_receivers_map
from octoscanner.generator.processors.python.semgrep_utils import build_python_symbol_rule, compatible_code_exclusions
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.processors.python.models import PythonRemoval
    from octoscanner.generator.rules.collector import RuleCollector


def _make_rule(
    rule_id: str,
    removal: PythonRemoval,
    receivers_map: dict[str, list[str]],
    deprecated_refs_since_map: dict[str, str | None],
) -> dict | None:
    """Create a Semgrep breaking rule for a removed symbol.

    Args:
        rule_id (str): Unique rule identifier (e.g. ``"BRK-PY-SYM-0001"``).
        removal (PythonRemoval): The removal to convert into a rule.
        receivers_map (dict[str, list[str]]): Class name -> expressions
            plugins use to reach the class or its instances.
        deprecated_refs_since_map (dict[str, str | None]): Refs of the deprecated
            symbols, each mapped to the OctoPrint version since which the symbol is
            deprecated, or to ``None`` when that version is unknown.

    Returns:
        dict | None: A Semgrep rule dict, or ``None`` if the removal
            cannot produce a valid pattern.

    Examples:
        >>> from octoscanner.generator.analyzers.python.models import PythonSymbol
        >>> from octoscanner.generator.processors.python.models import PythonRemoval
        >>> removal = PythonRemoval(
        ...     symbol=PythonSymbol("getApiKey", PythonSymbolKind.FUNCTION, "User", "octoprint.access"),
        ...     since="1.8.0",
        ... )
        >>> rule = _make_rule(
        ...     "BRK-PY-SYM-0001",
        ...     removal,
        ...     receivers_map={"User": ["User", "_user", "user"]},
        ...     deprecated_refs_since_map={},
        ... )
        >>> from pprint import pprint
        >>> pprint(rule, sort_dicts=False, width=100)
        {'id': 'BRK-PY-SYM-0001',
         'message': '`octoprint.access.User.getApiKey` has been removed.',
         'languages': ['python'],
         'severity': 'CRITICAL',
         'patterns': [{'pattern-either': [{'pattern': 'User.getApiKey'},
                                          {'pattern': '$X._user.getApiKey'},
                                          {'pattern': 'user.getApiKey'},
                                          ...]},
                      ...],
         'metadata': {'type': 'breaking',
                      'since': '1.8.0',
                      'suggestion': 'Remove usage of `octoprint.access.User.getApiKey`. If there is no '
                                    'other way to support older OctoPrint versions, use it only inside an '
                                    '`if hasattr(...)`, or try its replacement first and use it only in '
                                    'the `except AttributeError`.',
                      '_ref': 'octoprint.access.User.getApiKey'}}

    """
    symbol = removal.symbol
    ref = symbol.ref

    # Pick the message parts based on the symbol kind.
    if symbol.kind == PythonSymbolKind.MODULE:
        label, suggestion_verb = "Module ", "Remove imports of"
    elif symbol.kind == PythonSymbolKind.CLASS:
        label, suggestion_verb = "Class ", "Remove usage of"
    else:
        label, suggestion_verb = "", "Remove usage of"

    # Build the plugin-side "self" hint (e.g. "self._printer.fake_ack") when the
    # enclosing class is a well-known OctoPrint class injected into plugins.
    self_hint = format_plugin_self_hint(symbol.class_name, symbol.name)
    self_hint = f" {self_hint}" if self_hint else ""

    # Build the subject (shared message prefix) and the suggestion string.
    subject = f"{label}`{ref}`{self_hint}"
    suggestion = f"{suggestion_verb} `{ref}`{self_hint}."

    # Suggest how to stay compatible with older versions too
    if symbol.class_name is None:
        suggestion += (
            " If there is no other way to support older OctoPrint versions, try to import its replacement first and "
            "import it only in the `except ImportError`."
        )
    else:
        suggestion += (
            " If there is no other way to support older OctoPrint versions, use it only inside an "
            "`if hasattr(...)`, or try its replacement first and use it only in the `except AttributeError`."
        )

    # Build the message, enriching it with the "was deprecated" context when applicable.
    if ref in deprecated_refs_since_map:
        deprecated_since = deprecated_refs_since_map[ref]
        message = (
            f"{subject} was deprecated since {deprecated_since} and has been removed."
            if deprecated_since
            else f"{subject} was previously deprecated and has been removed."
        )
    else:
        message = f"{subject} has been removed."

    return build_python_symbol_rule(
        RuleFile.python_symbols_breaking,
        rule_id,
        symbol,
        receivers_map,
        message,
        removal.since,
        suggestion,
        compatible_code_exclusions(symbol),
    )


def generate_removal_rules(
    removals: list[PythonRemoval],
    collector: RuleCollector,
    class_hierarchy: dict[str, list[str]],
    deprecated_refs_since_map: dict[str, str | None],
) -> None:
    """Add breaking rules for removed symbols to a collector, skipping those matching the same code as a rule there.

    Args:
        removals (list[PythonRemoval]): Removals to generate rules for.
        collector (RuleCollector): Collector to add the rules to.
        class_hierarchy (dict[str, list[str]]): Class -> base-names
            mapping for receiver inheritance.
        deprecated_refs_since_map (dict[str, str | None]): Refs of the deprecated
            symbols, each mapped to the OctoPrint version since which the symbol is
            deprecated, or to ``None`` when that version is unknown. Used to
            enrich rule messages with "deprecated since X" context.

    Examples:
        >>> from octoscanner.generator.analyzers.python.models import PythonSymbol
        >>> from octoscanner.generator.processors.python.models import PythonRemoval
        >>> from octoscanner.generator.rules.collector import RuleCollector
        >>> removals = [
        ...     PythonRemoval(
        ...         symbol=PythonSymbol("getApiKey", PythonSymbolKind.FUNCTION, "User", "octoprint.access"),
        ...         since="1.11.0",
        ...     ),
        ... ]
        >>> collector = RuleCollector(RuleFile.python_symbols_breaking, [])
        >>> hierarchy = {"ApiUser": ["User"]}
        >>> deprecated_refs = {"octoprint.access.User.getApiKey": "1.9.0"}
        >>> generate_removal_rules(removals, collector, hierarchy, deprecated_refs_since_map=deprecated_refs)
        >>> collector.take_counts()
        RuleCounts(new=1, existing=0, repeated=0)

    """
    receivers_map = get_receivers_map(class_hierarchy)

    removed_classes = {removal.symbol.name for removal in removals if removal.symbol.kind == PythonSymbolKind.CLASS}

    # Filter out duplicate removals where the same member is removed from both
    # a base class and its subclass (e.g. User.is_anonymous and ApiUser.is_anonymous),
    # keeping only the base class removal.
    filtered_removals = filter_subclass_duplicates(
        removals,
        class_hierarchy,
        class_name_of=lambda removal: removal.symbol.class_name,
        key=lambda removal: (replace(removal.symbol, class_name=None), removal.since),
    )

    # Sort removals so base classes come before subclasses. When multiple
    # removals produce the same Semgrep pattern (e.g. User.is_admin and
    # AnonymousUser.is_admin both match current_user.is_admin), the first
    # one wins the dedup. Preferring base classes yields better messages.
    sorted_removals = sorted(
        filtered_removals,
        key=lambda removal: (
            # Lower ancestry depth = base class, preferred in dedup for clearer messages
            ancestry_depth(removal.symbol.class_name, class_hierarchy) if removal.symbol.class_name else 0,
            removal.symbol.module_path or removal.symbol.name,
            removal.symbol.class_name or "",
            removal.symbol.name,
        ),
    )

    for removal in sorted_removals:
        symbol = removal.symbol

        # Skip members of removed classes that have no useful receivers:
        # the class import rule already catches the import, and using just
        # the bare class name pattern would risk false positives.
        if symbol.class_name and symbol.kind not in {PythonSymbolKind.CLASS, PythonSymbolKind.MODULE}:
            receivers = receivers_map.get(symbol.class_name)
            if not receivers and symbol.class_name in removed_classes:
                continue

        rule = _make_rule(collector.next_id, removal, receivers_map, deprecated_refs_since_map)
        if rule is not None:
            collector.add(rule)
