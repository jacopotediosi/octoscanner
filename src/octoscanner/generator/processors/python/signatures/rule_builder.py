"""Build the Semgrep rules of signature breakages."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.python.models import build_fqn
from octoscanner.generator.processors.python.class_hierarchy import ancestry_depth, filter_subclass_duplicates
from octoscanner.generator.processors.python.models import (
    KEYWORD_BREAKAGE_KINDS,
    POSITIONAL_BREAKAGE_KINDS,
    PythonSignatureBreakageKind,
)
from octoscanner.generator.processors.python.receivers import format_plugin_self_hint, get_receivers_map
from octoscanner.generator.processors.python.semgrep_utils import (
    EXCLUDE_CALLS_WITH_UNPACKED_ARGUMENTS,
    EXCLUDE_CODE_FOR_OLDER_VERSIONS,
    member_access_patterns,
    positional_arguments_pattern,
)
from octoscanner.generator.rules.builder import build_rule, metavariable_regex, narrow_pattern_body, pattern_either
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from octoscanner.generator.processors.python.models import PythonSignatureBreakage
    from octoscanner.generator.rules.collector import RuleCollector


def _member_patterns(
    breakage: PythonSignatureBreakage,
    receivers_map: dict[str, list[str]],
    arguments: str | None,
) -> list[dict]:
    """Generate Semgrep patterns for the uses of the member of a signature breakage.

    Args:
        breakage (PythonSignatureBreakage): Breakage about the member to match.
        receivers_map (dict[str, list[str]]): Class name -> expressions
            plugins use to reach the class or its instances.
        arguments (str | None): Semgrep argument list of the calls to match, or
            ``None`` to match any use of the member.

    Returns:
        list[dict]: Semgrep patterns matching the uses of the member of
            ``breakage``, or an empty list when no reliable pattern can be
            produced.

    """
    call = "" if arguments is None else f"({arguments})"

    # Match a constructor through every receiver of its class, each a possible target of an instantiation
    if (constructor_class := breakage.constructor_class) is not None:
        receivers = receivers_map.get(constructor_class, [constructor_class])
        return [{"pattern": f"{receiver}{call}"} for receiver in receivers]

    # Match a class member through every receiver of its class
    if breakage.class_name:
        return member_access_patterns(f"{breakage.name}{call}", receivers_map.get(breakage.class_name, []))

    # Match a module-level member through its module path
    return [{"pattern": f"{breakage.module_path}.{breakage.name}{call}"}]


def _pattern_body(breakage: PythonSignatureBreakage, receivers_map: dict[str, list[str]]) -> dict | None:
    """Build the Semgrep pattern block matching the code a breakage affects.

    Args:
        breakage (PythonSignatureBreakage): Breakage to build the pattern block for.
        receivers_map (dict[str, list[str]]): Class name -> expressions
            plugins use to reach the class or its instances.

    Returns:
        dict | None: Semgrep pattern block matching the code ``breakage``
            affects, or ``None`` when no reliable pattern can be produced.

    """
    arguments: str | None = "..."
    clauses = []

    # Match the calls passing the keyword argument
    if breakage.kind in KEYWORD_BREAKAGE_KINDS:
        arguments = f"..., {breakage.parameter}=$V, ..."
    # Match the calls passing the positional argument
    elif breakage.kind in POSITIONAL_BREAKAGE_KINDS:
        arguments = f"{positional_arguments_pattern((breakage.position or 0) + 1)}, ..."
        clauses = list(EXCLUDE_CALLS_WITH_UNPACKED_ARGUMENTS)
    # Leave out the calls passing the parameter by name, or enough positional arguments to reach it
    elif breakage.kind is PythonSignatureBreakageKind.ARGUMENT_REQUIRED:
        clauses = [{"pattern-not": f"$CALLEE(..., {breakage.parameter}=$V, ...)"}]
        if breakage.position is not None:
            clauses.append({"pattern-not": f"$CALLEE({positional_arguments_pattern(breakage.position + 1)}, ...)"})
        clauses += EXCLUDE_CALLS_WITH_UNPACKED_ARGUMENTS
    # Match the calls passing any keyword argument
    elif breakage.kind is PythonSignatureBreakageKind.UNKNOWN_KEYWORDS_REJECTED:
        arguments = "..., $KEYWORD=$V, ..."
        if breakage.known_keywords:
            clauses = [metavariable_regex("$KEYWORD", f"(?!(?:{'|'.join(breakage.known_keywords)})$)")]
    # Match the reads of the member, leaving out calls to it
    elif breakage.kind is PythonSignatureBreakageKind.VALUE_FORM_REMOVED:
        arguments = None
        clauses = [{"pattern-not-inside": pattern} for pattern in _member_patterns(breakage, receivers_map, "...")]
    # Leave out the awaited calls
    elif breakage.kind is PythonSignatureBreakageKind.BECAME_COROUTINE:
        clauses = [{"pattern-not-inside": "await $AWAITED"}]

    # Match the uses of the member
    patterns = _member_patterns(breakage, receivers_map, arguments)
    if not patterns:
        return None

    # Return the matches, narrowed by the clauses
    return narrow_pattern_body(pattern_either(patterns), [*clauses, EXCLUDE_CODE_FOR_OLDER_VERSIONS])


def _messages(breakage: PythonSignatureBreakage) -> tuple[str, str]:
    """Build the message and the suggestion of a signature change rule.

    Args:
        breakage (PythonSignatureBreakage): Breakage to describe.

    Returns:
        tuple[str, str]: A ``(message, suggestion)`` tuple, where ``message``
            describes ``breakage`` and ``suggestion`` says how to update the code
            ``breakage`` affects.

    """
    # Name the member in the message, and the call to update in the suggestion
    ref = breakage.ref
    if breakage.constructor_class is not None:
        subject, callee = f"`{ref}` constructor", f"`{ref}(...)`"
    else:
        self_hint = format_plugin_self_hint(breakage.class_name, breakage.name)
        subject = callee = f"`{ref}`{f' {self_hint}' if self_hint else ''}"

    # Describe the positional arguments the member still accepts
    position = breakage.position or 0
    if position == 0:
        positional_limit = "no longer accepts positional arguments"
    else:
        positional_limit = f"no longer accepts more than {position} positional argument{'s' if position > 1 else ''}"

    # Describe each kind of breakage
    messages = {
        PythonSignatureBreakageKind.KEYWORD_REJECTED: (
            f"Since OctoPrint {breakage.since}, {subject} no longer accepts the keyword argument "
            f"`{breakage.parameter}`."
        ),
        PythonSignatureBreakageKind.KEYWORD_IGNORED: (
            f"Since OctoPrint {breakage.since}, {subject} silently ignores the keyword argument `{breakage.parameter}`."
        ),
        PythonSignatureBreakageKind.POSITIONAL_REJECTED: (
            f"Since OctoPrint {breakage.since}, {subject} {positional_limit}."
        ),
        PythonSignatureBreakageKind.POSITIONAL_IGNORED: (
            f"Since OctoPrint {breakage.since}, {subject} silently ignores positional argument {position + 1}, "
            f"which set `{breakage.parameter}` in earlier versions."
        ),
        PythonSignatureBreakageKind.POSITIONAL_REBOUND: (
            f"Since OctoPrint {breakage.since}, positional argument {position + 1} of {subject} is "
            f"`{breakage.rebound_parameter}` instead of `{breakage.parameter}`: calls written for earlier versions "
            f"pass their `{breakage.parameter}` value as `{breakage.rebound_parameter}`."
        ),
        PythonSignatureBreakageKind.ARGUMENT_REQUIRED: (
            f"Since OctoPrint {breakage.since}, {subject} requires the argument `{breakage.parameter}`."
        ),
        PythonSignatureBreakageKind.UNKNOWN_KEYWORDS_REJECTED: (
            f"Since OctoPrint {breakage.since}, {subject} no longer accepts arbitrary keyword arguments."
        ),
        PythonSignatureBreakageKind.CALL_FORM_REMOVED: (
            f"Since OctoPrint {breakage.since}, {subject} is no longer callable: it returns a plain value, so "
            f"`{breakage.name}()` raises `TypeError`."
        ),
        PythonSignatureBreakageKind.VALUE_FORM_REMOVED: (
            f"Since OctoPrint {breakage.since}, {subject} is a method: reading `{breakage.name}` returns the "
            "method itself instead of a value."
        ),
        PythonSignatureBreakageKind.BECAME_COROUTINE: (
            f"Since OctoPrint {breakage.since}, {subject} is a coroutine function: calling it returns a coroutine "
            "that does nothing until awaited."
        ),
    }

    # Suggest how to fix each kind of breakage
    suggestions = {
        PythonSignatureBreakageKind.CALL_FORM_REMOVED: (
            f"Read `{breakage.name}` as an attribute instead of calling `{breakage.name}()`."
        ),
        PythonSignatureBreakageKind.VALUE_FORM_REMOVED: (
            f"Call `{breakage.name}()` instead of reading `{breakage.name}`."
        ),
        PythonSignatureBreakageKind.BECAME_COROUTINE: f"Await the call to `{breakage.name}(...)`.",
    }
    default_suggestion = f"Update the call to {callee} to match its new signature."

    # Suggest how to stay compatible with older versions too
    suggestion = suggestions.get(breakage.kind, default_suggestion)
    suggestion += (
        " If there is no other way to support older OctoPrint versions, keep the old form only inside "
        f'`if octoprint.util.version.is_octoprint_compatible("<{breakage.since}"):`.'
    )

    # Return the message and the suggestion for the kind of the breakage
    return messages[breakage.kind], suggestion


def make_rule(
    rule_id: str,
    breakage: PythonSignatureBreakage,
    receivers_map: dict[str, list[str]],
) -> dict | None:
    """Create a Semgrep signature change rule.

    Args:
        rule_id (str): Unique rule identifier (e.g. ``"BRK-PY-SIG-0001"``).
        breakage (PythonSignatureBreakage): The breakage to convert into a rule.
        receivers_map (dict[str, list[str]]): Class name -> expressions
            plugins use to reach the class or its instances.

    Returns:
        dict | None: A Semgrep rule dict, or ``None`` if no valid patterns
            can be built.

    Examples:
        >>> from octoscanner.generator.processors.python.models import PythonSignatureBreakage
        >>> breakage = PythonSignatureBreakage(
        ...     name="add_file",
        ...     kind=PythonSignatureBreakageKind.KEYWORD_REJECTED,
        ...     since="1.11.0",
        ...     class_name="FileManager",
        ...     module_path="octoprint.filemanager",
        ...     parameter="links",
        ... )
        >>> rule = make_rule(
        ...     "BRK-PY-SIG-0001",
        ...     breakage,
        ...     receivers_map={"FileManager": ["FileManager", "_file_manager"]},
        ... )
        >>> from pprint import pprint
        >>> pprint(rule, sort_dicts=False, width=100)
        {'id': 'BRK-PY-SIG-0001',
         'message': 'Since OctoPrint 1.11.0, `octoprint.filemanager.FileManager.add_file` (commonly '
                    'accessed by plugins as `self._file_manager.add_file`) no longer accepts the keyword '
                    'argument `links`.',
         'languages': ['python'],
         'severity': 'HIGH',
         'patterns': [{'pattern-either': [{'pattern': 'FileManager.add_file(..., links=$V, ...)'},
                                          {'pattern': '$X._file_manager.add_file(..., links=$V, ...)'},
                                          ...]},
                      ...],
         'metadata': {'type': 'breaking',
                      'since': '1.11.0',
                      'suggestion': 'Update the call to `octoprint.filemanager.FileManager.add_file` '
                                    '(commonly accessed by plugins as `self._file_manager.add_file`) to '
                                    'match its new signature. If there is no other way to support older '
                                    'OctoPrint versions, keep the old form only inside `if '
                                    'octoprint.util.version.is_octoprint_compatible("<1.11.0"):`.',
                      '_kind': 'keyword_rejected',
                      '_parameter': 'links',
                      '_ref': 'octoprint.filemanager.FileManager.add_file'}}

    """
    # Match the code the breakage affects
    pattern_body = _pattern_body(breakage, receivers_map)
    if pattern_body is None:
        return None

    # Describe the breakage
    message, suggestion = _messages(breakage)

    # Build rule metadata
    metadata = {
        "since": breakage.since,
        "suggestion": suggestion,
        "_kind": breakage.kind.value,
    }
    if breakage.parameter is not None:
        metadata["_parameter"] = breakage.parameter
    if breakage.position is not None:
        metadata["_position"] = breakage.position

    # Build the rule
    return build_rule(
        RuleFile.python_signatures_breaking,
        rule_id=rule_id,
        ref=breakage.ref,
        message=message,
        pattern_body=pattern_body,
        metadata=metadata,
        languages=["python"],
    )


def generate_rules(
    breakages: list[PythonSignatureBreakage],
    collector: RuleCollector,
    class_hierarchy: dict[str, list[str]],
) -> None:
    """Add signature change rules to a collector, skipping those matching the same code as a rule there.

    Args:
        breakages (list[PythonSignatureBreakage]): Breakages to generate rules for.
        collector (RuleCollector): Collector to add the rules to.
        class_hierarchy (dict[str, list[str]]): Class -> base-names mapping
            for receiver inheritance.

    Examples:
        >>> from octoscanner.generator.processors.python.models import PythonSignatureBreakage
        >>> from octoscanner.generator.rules.collector import RuleCollector
        >>> breakages = [
        ...     PythonSignatureBreakage(
        ...         name="add_file",
        ...         kind=PythonSignatureBreakageKind.KEYWORD_REJECTED,
        ...         since="1.11.0",
        ...         class_name="FileManager",
        ...         module_path="octoprint.filemanager",
        ...         parameter="links",
        ...     ),
        ... ]
        >>> collector = RuleCollector(RuleFile.python_signatures_breaking, [])
        >>> generate_rules(breakages=breakages, collector=collector, class_hierarchy={})
        >>> collector.take_counts()
        RuleCounts(new=1, existing=0, repeated=0)

    """
    receivers_map = get_receivers_map(class_hierarchy)

    # Filter out duplicate breakages affecting the same member on both
    # a base class and its subclass, keeping only the base class breakage.
    filtered_breakages = filter_subclass_duplicates(
        breakages,
        class_hierarchy,
        class_name_of=lambda breakage: breakage.class_name,
        key=lambda breakage: replace(breakage, class_name=None),
    )

    # Sort breakages so base classes come before subclasses. When multiple
    # breakages produce the same Semgrep pattern, the first one wins the dedup.
    # Preferring base classes yields better messages.
    sorted_breakages = sorted(
        filtered_breakages,
        key=lambda breakage: (
            # Lower ancestry depth = base class, preferred in dedup for clearer messages
            ancestry_depth(breakage.class_name, class_hierarchy) if breakage.class_name else 0,
            build_fqn(breakage.name, breakage.class_name, breakage.module_path),
            breakage.kind.value,
            breakage.parameter or "",
            breakage.position if breakage.position is not None else -1,
        ),
    )

    for breakage in sorted_breakages:
        rule = make_rule(collector.next_id, breakage, receivers_map)
        if rule is not None:
            collector.add(rule)
