"""Semgrep patterns, regexes and rules matching the Python code of plugins."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.python.models import PythonSymbol, PythonSymbolKind
from octoscanner.generator.rules.builder import build_rule, pattern_either
from octoscanner.generator.rules.regex import verbose_regex

from .receivers import member_access_expressions

if TYPE_CHECKING:
    from octoscanner.generator.rules.registry import RuleFile

# ---------------------------------------------------------------------------
# Regex helpers
# ---------------------------------------------------------------------------

FIRST_PLUGIN_CONTROL_PROPERTY_REGEX = verbose_regex(
    [
        ("(?msx)", "m: `^` at each line, s: `.` also matches newlines, x: ignore spaces and `#` comments"),
        (r"\A .*? ^", "skip to the first line that starts with"),
        (r"\K", "(the finding starts here)"),
        ("(?:", None),
        (r"    def \s+ __plugin_\w+__ \s* \(", "`def __plugin_<name>__(`"),
        (r"  | __plugin_\w+__ \s* =", "or `__plugin_<name>__ =`"),
        (")", None),
    ],
)
"""Regex matching the first top-level plugin control property (e.g. ``__plugin_hooks__ =``) of a Python module."""


def module_with_top_level_string_assignment_regex(name: str) -> str:
    r"""Return a regex matching a whole Python module that assigns a non-empty string to a name at the top level.

    Args:
        name (str): Name of the assigned variable.

    Returns:
        str: PCRE extended-mode regex matching a whole Python module when one of
            its lines starts with an assignment of a non-empty string to ``name``.

    Examples:
        >>> regex = module_with_top_level_string_assignment_regex("__plugin_pythoncompat__")
        >>> bool(re.search(regex, 'import os\n__plugin_pythoncompat__ = ">=3,<4"\n'))
        True
        >>> bool(re.search(regex, 'def f():\n    __plugin_pythoncompat__ = ">=3,<4"\n'))
        False

    """
    return verbose_regex(
        [
            ("(?msx)", "m: `^` at each line, s: `.` also matches newlines, x: ignore spaces and `#` comments"),
            (r"\A", "match from the start of the module"),
            ("(?=", "if, somewhere after it,"),
            (rf"""    .* ^ {re.escape(name)} \s* = \s* ["'] [^"']""", f'a line starts with `{name} = "<x>`'),
            (")", None),
            (".*", "up to the end of the module"),
        ],
    )


def module_with_quoted_string_regex(text: str) -> str:
    r"""Return a regex matching a whole Python module that contains a text between quotes.

    Args:
        text (str): Text between quotes.

    Returns:
        str: PCRE extended-mode regex matching a whole Python module when it
            contains ``text`` between quotes.

    Examples:
        >>> regex = module_with_quoted_string_regex("octoprint.comm.protocol.action")
        >>> bool(re.search(regex, 'import x\n__plugin_hooks__ = {"octoprint.comm.protocol.action": x.h}\n'))
        True
        >>> bool(re.search(regex, "def h(comm, line, action):\n    pass\n"))
        False

    """
    return verbose_regex(
        [
            ("(?sx)", "s: `.` also matches newlines, x: ignore spaces and `#` comments"),
            (r"\A", "match from the start of the module"),
            (rf"""(?= .*? ["'] {re.escape(text)} ["'] )""", f"if, somewhere after it, `{text}` is quoted"),
            (".*", "up to the end of the module"),
        ],
    )


# ---------------------------------------------------------------------------
# Pattern helpers
# ---------------------------------------------------------------------------


def python_symbol_patterns(symbol: PythonSymbol, receivers: list[str] | None = None) -> list[dict]:
    """Generate Semgrep patterns for a Python symbol based on its kind.

    Handles all symbol types:
    - MODULE: import statements (``import X``, ``from parent import X``, ``from X import $Y``)
    - CLASS: class imports (``from module import Class``, ``module.Class``)
    - Class members: receiver access (``receiver.member``, ``$X._attr.prop``)
    - Module-level symbols: access + import (``module.attr``, ``from module import attr``)

    Args:
        symbol (PythonSymbol): Symbol to match (e.g. the ``getApiKey`` method of
            the ``User`` class, or the ``octoprint.server`` module).
        receivers (list[str] | None): Expressions plugins use to reach the class
            of ``symbol`` or its instances, for class members.
            Falls back to the name of the class of ``symbol`` if not provided.

    Returns:
        list[dict]: List of Semgrep pattern dicts, or empty list if invalid.

    Examples:
        >>> python_symbol_patterns(PythonSymbol("octoprint.server.api", PythonSymbolKind.MODULE, None, None))
        [{'pattern': 'import octoprint.server.api'},
         {'pattern': 'from octoprint.server import api'},
         {'pattern': 'from octoprint.server.api import $X'}]
        >>> python_symbol_patterns(PythonSymbol("User", PythonSymbolKind.CLASS, None, "octoprint.access"))
        [{'pattern': 'from octoprint.access import User'}, {'pattern': 'octoprint.access.User'}]
        >>> python_symbol_patterns(
        ...     PythonSymbol("start", PythonSymbolKind.FUNCTION, "Printer", None),
        ...     receivers=["_printer", "printer"],
        ... )
        [{'pattern': '$X._printer.start'}, {'pattern': 'printer.start'}]
        >>> python_symbol_patterns(PythonSymbol("apikey", PythonSymbolKind.ATTRIBUTE, "User", None), receivers=["user"])
        [{'pattern': 'user.apikey'}]
        >>> symbol = PythonSymbol("user_permission", PythonSymbolKind.ATTRIBUTE, None, "octoprint.server")
        >>> python_symbol_patterns(symbol)
        [{'pattern': 'octoprint.server.user_permission'}, {'pattern': 'from octoprint.server import user_permission'}]
        >>> python_symbol_patterns(PythonSymbol("some_func", PythonSymbolKind.FUNCTION, None, "octoprint.util"))
        [{'pattern': 'octoprint.util.some_func'}, {'pattern': 'from octoprint.util import some_func'}]

    """
    # MODULE: import statements (import X, from parent import X, from X import $Y)
    if symbol.kind == PythonSymbolKind.MODULE:
        patterns = [{"pattern": f"import {symbol.name}"}]
        if "." in symbol.name:
            parent, leaf = symbol.name.rsplit(".", 1)
            patterns.append({"pattern": f"from {parent} import {leaf}"})
        patterns.append({"pattern": f"from {symbol.name} import $X"})
        return patterns

    # CLASS: class imports (from module import Class, module.Class)
    if symbol.kind == PythonSymbolKind.CLASS:
        if not symbol.module_path:
            return []
        return [
            {"pattern": f"from {symbol.module_path} import {symbol.name}"},
            {"pattern": f"{symbol.module_path}.{symbol.name}"},
        ]

    # Class member: receiver patterns (receiver.member, $X._attr.member)
    if symbol.class_name:
        return [
            {"pattern": expression}
            for expression in member_access_expressions(symbol.name, receivers or [symbol.class_name])
        ]

    # Module-level symbol: access + import (module.attr, from module import attr)
    if symbol.module_path:
        return [
            {"pattern": f"{symbol.module_path}.{symbol.name}"},
            {"pattern": f"from {symbol.module_path} import {symbol.name}"},
        ]

    return []


def positional_arguments_pattern(count: int) -> str:
    """Return a Semgrep argument list matching ``count`` positional arguments.

    Args:
        count (int): Number of positional arguments.

    Returns:
        str: Semgrep argument list matching ``count`` positional arguments.

    Examples:
        >>> positional_arguments_pattern(2)
        '$ARG0, $ARG1'

    """
    return ", ".join(f"$ARG{index}" for index in range(count))


EXCLUDE_CALLS_WITH_UNPACKED_ARGUMENTS = (
    {"pattern-not": "$CALLEE(..., *$ARGS, ...)"},
    {"pattern-not": "$CALLEE(..., **$KWARGS, ...)"},
)
"""Semgrep ``pattern-not`` clauses excluding calls that unpack arguments, e.g. ``f(*args)`` or ``f(**kwargs)``."""


def definition_pattern_body(name: str, unless_defined: str | None) -> dict:
    r"""Return a Semgrep pattern block matching the definitions of a name in modules that don't define another one.

    Args:
        name (str): Defined name.
        unless_defined (str | None): Name whose definition anywhere in a module
            excludes the module, if any.

    Returns:
        dict: Semgrep ``generic`` pattern block matching the definitions of
            ``name`` in modules that don't define ``unless_defined``.

    Examples:
        >>> body = definition_pattern_body("__plugin_init__", unless_defined="__plugin_load__")
        >>> print(body["patterns"][0]["pattern-regex"])
        (?mx)                                                # m: `^` at each line, x: ignore spaces and `#` comments
        ^ [ \t]*                                             # a line that starts, after its indentation, with
        \K                                                   # (the finding starts here)
        (?:
            (?: async \s+ )? def \s+ __plugin_init__ \s* \(  # `def __plugin_init__(`
          | __plugin_init__ \s* (?: : [^=\n]* )? = (?!=)     # or `__plugin_init__ =`, also annotated
        )
        >>> print(body["patterns"][1]["pattern-not-regex"])
        (?msx)                                                   # m: `^` at each line, ...
        \A                                                       # match from the start of the module
        (?=                                                      # if, somewhere after it,
            .* ^ [ \t]*                                          # a line starts, after its indentation, with
            (?:
                (?: async \s+ )? def \s+ __plugin_load__ \s* \(  # `def __plugin_load__(`
              | __plugin_load__ \s* (?: : [^=\n]* )? = (?!=)     # or `__plugin_load__ =`, also annotated
            )
        )
        .*                                                       # up to the end of the module

    """
    # Take the lines of a regex matching `def <name>(` or `<name> =`, for each name
    definition_lines = {
        defined_name: [
            ("(?:", None),
            (rf"    (?: async \s+ )? def \s+ {re.escape(defined_name)} \s* \(", f"`def {defined_name}(`"),
            (rf"  | {re.escape(defined_name)} \s* (?: : [^=\n]* )? = (?!=)", f"or `{defined_name} =`, also annotated"),
            (")", None),
        ]
        for defined_name in filter(None, (name, unless_defined))
    }

    patterns = [
        {
            "pattern-regex": verbose_regex(
                [
                    ("(?mx)", "m: `^` at each line, x: ignore spaces and `#` comments"),
                    (r"^ [ \t]*", "a line that starts, after its indentation, with"),
                    (r"\K", "(the finding starts here)"),
                    *definition_lines[name],
                ],
            ),
        },
    ]

    if unless_defined:
        patterns.append(
            {
                "pattern-not-regex": verbose_regex(
                    [
                        (
                            "(?msx)",
                            "m: `^` at each line, s: `.` also matches newlines, x: ignore spaces and `#` comments",
                        ),
                        (r"\A", "match from the start of the module"),
                        ("(?=", "if, somewhere after it,"),
                        (r"    .* ^ [ \t]*", "a line starts, after its indentation, with"),
                        *[(f"    {code}", comment) for code, comment in definition_lines[unless_defined]],
                        (")", None),
                        (".*", "up to the end of the module"),
                    ],
                ),
            },
        )

    return {"patterns": patterns} if len(patterns) > 1 else patterns[0]


# ---------------------------------------------------------------------------
# Rule builders
# ---------------------------------------------------------------------------


def build_python_symbol_rule(
    rule_file: RuleFile,
    rule_id: str,
    symbol: PythonSymbol,
    receivers_map: dict[str, list[str]],
    message: str,
    since: str | None,
    suggestion: str,
) -> dict | None:
    """Build a Semgrep rule for a Python symbol.

    Returns ``None`` if the symbol cannot produce a valid pattern.

    Args:
        rule_file (RuleFile): Rule file the rule belongs to.
        rule_id (str): Unique rule identifier (e.g. ``"DEP-PY-SYM-0001"``).
        symbol (PythonSymbol): Symbol the rule matches.
        receivers_map (dict[str, list[str]]): Class name -> expressions
            plugins use to reach the class or its instances.
        message (str): Human-readable message for the Semgrep finding.
        since (str | None): OctoPrint version where the change the rule reports
            occurred (e.g. ``"1.8.0"``), or ``None`` when unknown.
        suggestion (str): Suggestion on how to fix the code the rule matches.

    Returns:
        dict | None: A Semgrep rule dict, or ``None`` if no valid pattern
            can be built.

    Examples:
        >>> from octoscanner.generator.processors.python.receivers import get_receivers_map
        >>> from octoscanner.generator.rules.registry import RuleFile
        >>> receivers = get_receivers_map({"UserManager": []})
        >>> rule = build_python_symbol_rule(
        ...     RuleFile.python_symbols_breaking,
        ...     rule_id="BRK-PY-SYM-0001",
        ...     symbol=PythonSymbol("getApiKey", PythonSymbolKind.FUNCTION, "UserManager", "octoprint.access.users"),
        ...     receivers_map=receivers,
        ...     message="Removed.",
        ...     since="1.8.0",
        ...     suggestion="Use apikey instead.",
        ... )
        >>> rule
        {'id': 'BRK-PY-SYM-0001',
         'message': 'Removed.',
         'languages': ['python'],
         'severity': 'CRITICAL',
         'pattern-either': [{'pattern': 'UserManager.getApiKey'},
                            {'pattern': '$X._user_manager.getApiKey'},
                            {'pattern': 'userManager.getApiKey'}],
         'metadata': {'type': 'breaking',
                      'since': '1.8.0',
                      'suggestion': 'Use apikey instead.',
                      '_ref': 'octoprint.access.users.UserManager.getApiKey'}}

    """
    patterns = python_symbol_patterns(symbol, receivers_map.get(symbol.class_name))
    if not patterns:
        return None

    return build_rule(
        rule_file,
        rule_id=rule_id,
        ref=symbol.ref,
        message=message,
        pattern_body=pattern_either(patterns),
        metadata={"since": since, "suggestion": suggestion},
        languages=["python"],
    )
