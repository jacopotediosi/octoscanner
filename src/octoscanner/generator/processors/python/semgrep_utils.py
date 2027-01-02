"""Semgrep patterns, regexes and rules matching the Python code of plugins."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.python.models import PythonSymbol, PythonSymbolKind
from octoscanner.generator.rules.builder import build_rule, metavariable_regex, narrow_pattern_body, pattern_either
from octoscanner.generator.rules.regex import verbose_regex
from octoscanner.rule_files import SharedClause

from .receivers import member_access_expressions

if TYPE_CHECKING:
    from collections.abc import Sequence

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


def _class_setting_attribute_pattern(method: str, attribute: str, value: str) -> str:
    r"""Return a Semgrep pattern matching the classes where a method sets an attribute.

    Args:
        method (str): Metavariable for the name of the method, e.g. ``"$FUNCTION"``.
        attribute (str): Semgrep expression of the attribute, e.g. ``"self.$ATTRIBUTE"``.
        value (str): Semgrep expression of the value the attribute is set to.

    Returns:
        str: Semgrep pattern matching the classes where a method sets
            ``attribute`` to ``value``.

    Examples:
        >>> print(_class_setting_attribute_pattern("$FUNCTION", "self.$ATTRIBUTE", "$VALUE"))
        class $CLASS:
            ...
            def $FUNCTION(...):
                ...
                self.$ATTRIBUTE = $VALUE
                ...
            ...

    """
    return (
        "class $CLASS:\n"
        "    ...\n"
        f"    def {method}(...):\n"
        "        ...\n"
        f"        {attribute} = {value}\n"
        "        ...\n"
        "    ...\n"
    )


def _alias_clauses(receiver: str) -> tuple[SharedClause, SharedClause]:
    r"""Build the Semgrep clauses matching where a variable or an attribute is set to a receiver.

    Args:
        receiver (str): Attribute of any object that plugins use as a receiver,
            e.g. ``"_printer"`` for ``self._printer``.

    Returns:
        tuple[SharedClause, SharedClause]: Semgrep clause for the variables set
            to ``receiver``, and the one for the attributes.

    Examples:
        >>> variable_clause, attribute_clause = _alias_clauses("_printer")
        >>> variable_clause.name, attribute_clause.name
        ('variable_set_to_printer', 'attribute_set_to_printer')
        >>> variable_clause
        {'patterns': [{'pattern-inside': {'pattern-either': [{'pattern': '$ALIAS = $X._printer\n...\n'}, ...]}},
                      {'pattern-not-inside': ...}]}
        >>> regex = attribute_clause["patterns"][1]["pattern-not-inside"]["patterns"][1]["metavariable-regex"]["regex"]
        >>> [bool(re.match(regex, value)) for value in ("None", "plugin._printer", "Wrapper(plugin._printer)")]
        [False, False, True]

    """
    name = re.sub(r"[\W_]+", "_", receiver).strip("_")
    values = [f"$X.{receiver}", f"typing.cast($TYPE, $X.{receiver})"]

    # Match the values that are another object
    receiver_regex = re.escape(receiver).replace(r"\(\.\.\.\)", r"\(.*\)").replace(r"\[\.\.\.\]", r"\[.*\]")
    other_object = metavariable_regex(
        "$OTHER",
        verbose_regex(
            [
                ("(?sx)", "s: `.` also matches newlines, x: ignore spaces and `#` comments"),
                ("^ (?! None $ )", "not `None`"),
                (rf"(?! [\w.()]+ \. {receiver_regex} $ )", f"nor `{receiver}` of an object"),
                (rf"(?! [\w.]* \b cast \( [^,]+ , .* \. {receiver_regex} \) $ )", "nor the same in a `cast()`"),
            ],
        ),
    )

    # Match the code after the variable is set
    assignments = [f"$ALIAS = {value}\n...\n" for value in values]
    reassignments = [f"{assignment}$ALIAS = $OTHER\n...\n" for assignment in assignments]
    variable_clause = {
        "patterns": [
            {"pattern-inside": pattern_either([{"pattern": assignment} for assignment in assignments])},
            {
                "pattern-not-inside": {
                    "patterns": [
                        pattern_either([{"pattern": reassignment} for reassignment in reassignments]),
                        other_object,
                    ],
                },
            },
        ],
    }

    # Match the class whose methods set the attribute
    attribute_clause = {
        "patterns": [
            {
                "pattern-inside": pattern_either(
                    [
                        {"pattern": _class_setting_attribute_pattern("$FUNCTION", "self.$ATTRIBUTE", value)}
                        for value in values
                    ],
                ),
            },
            {
                "pattern-not-inside": {
                    "patterns": [
                        {"pattern": _class_setting_attribute_pattern("$OTHER_FUNCTION", "self.$ATTRIBUTE", "$OTHER")},
                        other_object,
                    ],
                },
            },
        ],
    }

    return (
        SharedClause(f"variable_set_to_{name}", variable_clause),
        SharedClause(f"attribute_set_to_{name}", attribute_clause),
    )


def member_access_patterns(use: str, receivers: list[str]) -> list[dict]:
    r"""Generate Semgrep patterns for the uses of a class member.

    Args:
        use (str): Semgrep expression of the use, without its receiver, e.g.
            ``"start"`` or ``"start(...)"``.
        receivers (list[str]): Expressions plugins use to reach the class of the
            member or an instance of it, e.g. ``"Printer"`` or ``"printer"``,
            where a leading underscore marks an attribute of any object, e.g.
            ``"_printer"`` for ``self._printer``.

    Returns:
        list[dict]: Semgrep patterns matching ``use`` on ``receivers``, and on the
            variables and attributes set to those that are attributes.

    Examples:
        >>> member_access_patterns("start", ["_printer", "printer"])
        [{'pattern': '$X._printer.start'},
         {'pattern': 'printer.start'},
         {'patterns': [{'pattern': '$ALIAS.start'}, ...]},
         {'patterns': [{'pattern': 'self.$ATTRIBUTE.start'}, ...]}]

    """
    patterns: list[dict] = [{"pattern": expression} for expression in member_access_expressions(use, receivers)]

    # Match the variables and attributes set to an attribute too, e.g. `p = self._printer`
    for receiver in receivers:
        if receiver.startswith("_"):
            variable_clause, attribute_clause = _alias_clauses(receiver)
            patterns += [
                {"patterns": [{"pattern": f"$ALIAS.{use}"}, variable_clause]},
                {"patterns": [{"pattern": f"self.$ATTRIBUTE.{use}"}, attribute_clause]},
            ]

    return patterns


def python_symbol_patterns(symbol: PythonSymbol, receivers: list[str] | None = None) -> list[dict]:
    r"""Generate Semgrep patterns for a Python symbol based on its kind.

    Handles all symbol types:
    - MODULE: import statements (``import X``, ``from parent import X``, ``from X import $Y``)
    - CLASS: class imports (``from module import Class``, ``module.Class``)
    - Class members: receiver access (``receiver.member``, ``$X._attr.prop``), also through a variable or an attribute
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
        [{'pattern': '$X._printer.start'},
         {'pattern': 'printer.start'},
         ...]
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
        return member_access_patterns(symbol.name, receivers or [symbol.class_name])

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


_SAFE_VERSION_CONDITION_LINES = [
    ("(?isx)", "i: ignore case, s: `.` also matches newlines, x: ignore spaces and `#` comments"),
    (r"^ (?! .* \b (?: and | or ) \b )", "a single condition"),
    (r"(?! .* (?: \[ 1 \] | \. minor \b ) )", "not on the minor version alone"),
    (r"(?! .* [<>] =? \s* [\"'] 1 \. [2-9] \b )", "not as text, as `1.10` comes before `1.9`"),
]
"""First lines of the regexes matching the conditions on OctoPrint's version, leaving out the unreliable ones."""

_OLDER_VERSIONS_REGEX = verbose_regex(
    [
        *_SAFE_VERSION_CONDITION_LINES,
        ("(?:", None),
        (r"    (?! .* \b not \b ) .* octoprint [^<>]* (?: version | compatible ) [^<>]* <", "older than a version"),
        (r"  | .* \b not \s+ [\w.]* octoprint [^<>]* (?: version | compatible ) [^<>]* >", "or not newer than it"),
        (")", None),
    ],
)
"""Regex matching the conditions that only hold on older OctoPrint versions."""

_NEWER_VERSIONS_REGEX = verbose_regex(
    [
        *_SAFE_VERSION_CONDITION_LINES,
        (r"(?! .* (?: \b not \b | < ) )", "not negated"),
        (r".* (?: octoprint [^<>]* (?: version | compatible ) [^<>]* >", "newer than a version"),
        (r"     | \b is_octoprint_[2-9] )", "or e.g. `is_octoprint_2()`"),
    ],
)
"""Regex matching the conditions that always hold on newer OctoPrint versions."""

EXCLUDE_CODE_FOR_OLDER_VERSIONS = SharedClause(
    "exclude_code_for_older_versions",
    {
        "pattern-not-inside": {
            "pattern-either": [
                {
                    "patterns": [
                        {"pattern": "if $CONDITION:\n    $...BODY\n"},
                        metavariable_regex("$CONDITION", _OLDER_VERSIONS_REGEX),
                        {"focus-metavariable": "$...BODY"},
                    ],
                },
                {
                    "patterns": [
                        {
                            "pattern-either": [
                                {"pattern": "if $CONDITION:\n    ...\nelse:\n    $...BODY\n"},
                                {"pattern": "if $CONDITION:\n    $...NEWER\n    return ...\n$...BODY\n"},
                            ],
                        },
                        metavariable_regex("$CONDITION", _NEWER_VERSIONS_REGEX),
                        {"focus-metavariable": "$...BODY"},
                    ],
                },
            ],
        },
    },
)
"""Semgrep clause leaving out the code that only runs on older OctoPrint versions."""


def _member_check_patterns(checked: str, tried_and_fallback: list[tuple[str, str]]) -> list[dict]:
    """Generate Semgrep patterns for the code that runs depending on the members of an object.

    Args:
        checked (str): Metavariable for the object whose members are checked.
        tried_and_fallback (list[tuple[str, str]]): Pairs of metavariables for
            the object used first and the one used if that fails.

    Returns:
        list[dict]: Semgrep patterns matching the code that already handles the
            members an object may not have.

    """
    return [
        # Where the object has the member
        {"pattern-inside": f'if <... hasattr({checked}, "$NAME") ...>:\n    ...\n'},
        {"pattern-inside": f'if <... getattr({checked}, "$NAME", $DEFAULT) ...>:\n    ...\n'},
        # Where the object doesn't have something else, e.g. a newer member
        {
            "pattern-inside": {
                "patterns": [
                    pattern_either(
                        [
                            {"pattern": f"if {check}:\n    ...\nelse:\n    $...BODY\n"}
                            for check in (
                                f"hasattr({checked}, ...)",
                                f"getattr({checked}, $OTHER_NAME, $DEFAULT)",
                                f"getattr({checked}, $OTHER_NAME, $DEFAULT) is not None",
                            )
                        ],
                    ),
                    {"focus-metavariable": "$...BODY"},
                ],
            },
        },
        # Where another member of the object is used if one is missing
        {
            "patterns": [
                {
                    "pattern-inside": pattern_either(
                        [
                            {
                                "pattern": (
                                    f"try:\n    ...\n    {tried}\n    ...\n"
                                    f"except AttributeError:\n    ...\n    {fallback}\n    ...\n"
                                ),
                            }
                            for tried_object, fallback_object in tried_and_fallback
                            for tried in (f"<... {tried_object}.$TRIED ...>", f"return <... {tried_object}.$TRIED ...>")
                            for fallback in (
                                f"<... {fallback_object}.$FALLBACK ...>",
                                f"return <... {fallback_object}.$FALLBACK ...>",
                            )
                        ],
                    ),
                },
                # Any plugin uses members of its own while handling an error
                metavariable_regex("$OBJECT", "(?!self$)"),
            ],
        },
    ]


_EXCLUDE_CHECKED_MEMBERS = SharedClause(
    "exclude_checked_members",
    {
        "pattern-not-inside": {
            "patterns": [
                {"pattern": "$OBJECT.$NAME"},
                {
                    "pattern-either": [
                        *_member_check_patterns("$OBJECT", [("$OBJECT", "$OBJECT")]),
                        # Where the check is on the same object under another name, e.g. after `p = self._printer`
                        {
                            "patterns": [
                                {
                                    "pattern-inside": {
                                        "pattern-either": [
                                            {"pattern": "$OBJECT = $SAME_OBJECT\n...\n"},
                                            {"pattern": "$SAME_OBJECT = $OBJECT\n...\n"},
                                        ],
                                    },
                                },
                                pattern_either(
                                    _member_check_patterns(
                                        "$SAME_OBJECT",
                                        [("$OBJECT", "$SAME_OBJECT"), ("$SAME_OBJECT", "$OBJECT")],
                                    ),
                                ),
                            ],
                        },
                    ],
                },
            ],
        },
    },
)
"""Semgrep clause leaving out the code that works without a member too."""

_EXCLUDE_OPTIONAL_IMPORTS = SharedClause(
    "exclude_optional_imports",
    {
        "pattern-not-inside": {
            "patterns": [
                {
                    "pattern-either": [
                        {"pattern": "try:\n    from $MODULE import $NAME\nexcept ...:\n    ...\n"},
                        {"pattern": "try:\n    import $MODULE\nexcept ...:\n    ...\n"},
                        # Where a newer import sets the same name, e.g. `admin_permission = Permissions.ADMIN`
                        {
                            "pattern": (
                                "try:\n    from $MODULE import $NAME\n    ...\n    $OLD_NAME = $VALUE\n"
                                "except ...:\n    from $OLD_MODULE import $OLD_NAME\n"
                            ),
                        },
                    ],
                },
                metavariable_regex("$MODULE", r"octoprint\b"),
            ],
        },
    },
)
"""Semgrep clause leaving out the OctoPrint imports that are allowed to fail."""

_EXCLUDE_IMPORT_FALLBACKS = SharedClause(
    "exclude_import_fallbacks",
    {
        "pattern-not-inside": {
            "patterns": [
                {"pattern": "$OLD_NAME"},
                {
                    "pattern-either": [
                        # Where the older name is only used if the newer one fails
                        {
                            "patterns": [
                                {
                                    "pattern-inside": (
                                        "try:\n    from $NEW_MODULE import $NEW_NAME\n"
                                        "except ...:\n    from $OLD_MODULE import $OLD_NAME\n"
                                        "...\n"
                                    ),
                                },
                                {
                                    "pattern-inside": {
                                        "patterns": [
                                            {"pattern": "try:\n    ...\nexcept ...:\n    $...BODY\n"},
                                            {"focus-metavariable": "$...BODY"},
                                        ],
                                    },
                                },
                            ],
                        },
                        # Where the newer import has the same name, e.g. with `as`
                        {
                            "patterns": [
                                {
                                    "pattern-inside": pattern_either(
                                        [
                                            {
                                                "pattern": (
                                                    f"try:\n    from $NEW_MODULE import {newer}\n"
                                                    f"except ...:\n    from $OLD_MODULE import {older}\n"
                                                    "...\n"
                                                ),
                                            }
                                            for newer in ("$NEW_NAME", "$NEW_SYMBOL as $NEW_NAME")
                                            for older in ("$OLD_NAME", "$OLD_SYMBOL as $OLD_NAME")
                                        ],
                                    ),
                                },
                                metavariable_regex("$NEW_MODULE", r"octoprint\b"),
                                {"metavariable-comparison": {"comparison": "str($NEW_NAME) == str($OLD_NAME)"}},
                            ],
                        },
                    ],
                },
            ],
        },
    },
)
"""Semgrep clause leaving out the code that falls back on older imports."""


def compatible_code_exclusions(symbol: PythonSymbol) -> list[dict]:
    """Build the Semgrep clauses leaving out the code that works without a symbol too.

    Args:
        symbol (PythonSymbol): The symbol.

    Returns:
        list[dict]: Semgrep clauses leaving out the code that works without
            ``symbol`` too, e.g.
            ``if hasattr(printer, "fake_ack"): printer.fake_ack()``.

    """
    clauses = [EXCLUDE_CODE_FOR_OLDER_VERSIONS, _EXCLUDE_CHECKED_MEMBERS]

    # Leave out the imports that may fail and their fallbacks, for the symbols that plugins import
    if symbol.class_name is None:
        clauses += [_EXCLUDE_OPTIONAL_IMPORTS, _EXCLUDE_IMPORT_FALLBACKS]

    return clauses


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
    exclusions: Sequence[dict] = (),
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
        exclusions (Sequence[dict]): Semgrep clauses leaving out the uses of
            ``symbol`` that the rule must not match.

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
                            {'pattern': 'userManager.getApiKey'},
                            ...],
         'metadata': {'type': 'breaking',
                      'since': '1.8.0',
                      'suggestion': 'Use apikey instead.',
                      '_ref': 'octoprint.access.users.UserManager.getApiKey'}}

    """
    patterns = python_symbol_patterns(symbol, receivers_map.get(symbol.class_name))
    if not patterns:
        return None

    pattern_body = pattern_either(patterns)
    if exclusions:
        pattern_body = narrow_pattern_body(pattern_body, exclusions)

    return build_rule(
        rule_file,
        rule_id=rule_id,
        ref=symbol.ref,
        message=message,
        pattern_body=pattern_body,
        metadata={"since": since, "suggestion": suggestion},
        languages=["python"],
    )
