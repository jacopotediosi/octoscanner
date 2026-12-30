"""Build the Semgrep patterns matching the uses of OctoPrint's JavaScript symbols in plugin code."""

from __future__ import annotations

import re
from itertools import product
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.js.models import JSArgumentType, JSRootKind
from octoscanner.generator.processors.js.receivers import viewmodel_receiver_regex
from octoscanner.generator.rules.builder import metavariable_regex, pattern_either
from octoscanner.generator.rules.regex import verbose_regex
from octoscanner.rule_files import SharedClause

if TYPE_CHECKING:
    from collections.abc import Iterable

    from octoscanner.generator.analyzers.js.models import JSCallForm, JSSymbol
    from octoscanner.generator.processors.js.receivers import ViewmodelReceivers

_RECEIVER = "$RECEIVER"
"""Semgrep metavariable for what precedes a viewmodel member, e.g. ``self.settings`` in ``self.settings.users``."""

_LITERAL_PATTERNS = {
    JSArgumentType.ARRAY: ["[...]"],
    JSArgumentType.BOOLEAN: ["true", "false"],
    JSArgumentType.FUNCTION: ["function (...) {...}", "(...) => $BODY"],
    JSArgumentType.OBJECT: ["{...}"],
    JSArgumentType.STRING: ['"..."'],
}
"""Semgrep patterns matching a literal value, by JavaScript type, e.g. ``true`` and ``false`` for a boolean."""


def call_form_uses(name: str, form: JSCallForm) -> list[str]:
    """Build the Semgrep patterns matching the calls of a function that have a given call form.

    Args:
        name (str): Name of the function.
        form (JSCallForm): The call form.

    Returns:
        list[str]: Semgrep patterns of the calls, starting from ``name``. Empty
            when no pattern can match the types that ``form`` requires of an
            argument.

    Examples:
        >>> from octoscanner.generator.analyzers.js.models import JSCallForm, JSTypedArgument
        >>> call_form_uses("update", JSCallForm((JSTypedArgument(1, "admin", (JSArgumentType.BOOLEAN,)),)))
        ['update($ARG0, true, ...)', 'update($ARG0, false, ...)']
        >>> call_form_uses("requestData", JSCallForm(min_arguments=1, max_arguments=2))
        ['requestData($ARG0)', 'requestData($ARG0, $ARG1)']

    """
    # Get the literals that each typed argument may be, in the order of the positions
    literals = {
        argument.position: [literal for type_name in argument.types for literal in _LITERAL_PATTERNS.get(type_name, [])]
        for argument in form.typed_arguments
    }
    if not all(literals.values()):
        return []

    # Get the numbers of arguments to match exactly, or the least one if there is no greatest
    min_arguments = max(form.min_arguments, *(position + 1 for position in literals), 0)
    counts = [min_arguments] if form.max_arguments is None else range(min_arguments, form.max_arguments + 1)
    more_arguments = "" if form.max_arguments is not None else ", ..." if min_arguments else "..."

    # Match each combination of literals, with any expression as the other arguments
    uses = []
    for count in counts:
        choices = [literals.get(position, [f"$ARG{position}"]) for position in range(count)]
        uses += [f"{name}({', '.join(arguments)}{more_arguments})" for arguments in product(*choices)]
    return uses


def viewmodel_pattern_body(name: str) -> dict:
    """Build the Semgrep pattern block matching the code that names a viewmodel.

    Args:
        name (str): Name of the viewmodel, e.g. ``"usersViewModel"``.

    Returns:
        dict: Semgrep pattern block matching ``name`` as a string, e.g. in the
            dependencies of a viewmodel, or as a property.

    """
    return {
        "patterns": [
            pattern_either([{"pattern": f'"{name}"'}, {"pattern": f"$OBJECT.{name}"}]),
            {"pattern-not-inside": f'{{..., optional: [..., "{name}", ...], ...}}'},
            {"pattern-regex": rf"\b{re.escape(name)}\b"},
        ],
    }


_SAFE_VERSION_CONDITION_LINES = [
    ("(?sx)", "s: `.` also matches newlines, x: ignore spaces and `#` comments"),
    (r"^ (?! .* ! \s* \( )", "not negated"),
    (r"(?: (?= .* \[ 0 \] ) | (?! .* \[ 1 \] ) )", "not on the minor version alone"),
    (r"(?! .* [<>] =? \s* [\"']? 1 \. [2-9] \b )", "not as text, as `1.10` comes before `1.9`"),
]
"""First lines of the regexes matching the conditions on OctoPrint's version, leaving out the unreliable ones."""

_OLDER_VERSIONS_REGEX = verbose_regex(
    [
        *_SAFE_VERSION_CONDITION_LINES,
        (r"(?! .* \|\| )", "not an alternative to other conditions"),
        (r".* \b VERSION \b [^<>&]* <", "OctoPrint's version is lower than another one"),
    ],
)
"""Regex matching the conditions that only hold on older OctoPrint versions."""

_NEWER_VERSIONS_REGEX = verbose_regex(
    [
        *_SAFE_VERSION_CONDITION_LINES,
        (r"(?! .* && )", "not together with other conditions"),
        (r".* \b VERSION \b [^<>|]* (?<! = ) >", "OctoPrint's version is higher than another one, `=>` aside"),
    ],
)
"""Regex matching the conditions that always hold on newer OctoPrint versions."""

EXCLUDE_CODE_FOR_OLDER_VERSIONS = SharedClause(
    "exclude_code_for_older_versions",
    {
        "pattern-not-inside": {
            "pattern-either": [
                # Where the version is older
                {
                    "patterns": [
                        {
                            "pattern-either": [
                                {"pattern": "if ($CONDITION) $BODY"},
                                {"pattern": "$CONDITION ? $BODY : $OTHER"},
                            ],
                        },
                        metavariable_regex("$CONDITION", _OLDER_VERSIONS_REGEX),
                        {"focus-metavariable": "$BODY"},
                    ],
                },
                # Where the version is not newer
                {
                    "patterns": [
                        {
                            "pattern-either": [
                                {"pattern": "if ($CONDITION) $OTHER; else $BODY"},
                                {"pattern": "$CONDITION ? $OTHER : $BODY"},
                            ],
                        },
                        metavariable_regex("$CONDITION", _NEWER_VERSIONS_REGEX),
                        {"focus-metavariable": "$BODY"},
                    ],
                },
                # After the code for the newer versions, if it returns
                {
                    "patterns": [
                        {
                            "pattern-either": [
                                {"pattern": "if ($CONDITION) return ...;\n$...BODY"},
                                {"pattern": "if ($CONDITION) { ... return ...; }\n$...BODY"},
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

EXCLUDE_HANDLED_ERRORS = SharedClause(
    "exclude_handled_errors",
    {
        "pattern-not-inside": {
            "patterns": [
                {"pattern": "$OBJECT.$NAME"},
                {
                    "pattern-inside": pattern_either(
                        [
                            {"pattern": f"try {{ ... {tried}; ... }} catch ($ERROR) {{ ... {fallback}; ... }}"}
                            for tried in ("<... $OBJECT.$TRIED ...>", "return <... $OBJECT.$TRIED ...>")
                            for fallback in ("<... $OBJECT.$FALLBACK ...>", "return <... $OBJECT.$FALLBACK ...>")
                        ],
                    ),
                },
            ],
        },
    },
)
"""Semgrep clause leaving out the code that has an alternative in case of error."""


def _conditional_code_pattern(condition: str) -> dict:
    """Build the Semgrep pattern block matching the code that depends on a condition.

    Args:
        condition (str): Semgrep pattern of the condition.

    Returns:
        dict: Semgrep pattern block matching the code that runs depending on
            ``condition``, or that comes after it if it returns.

    """
    return pattern_either(
        [
            {"pattern": f"if ({condition}) $BODY"},
            {"pattern": f"if ({condition}) return ...;\n..."},
            {"pattern": f"if ({condition}) {{ ... return ...; }}\n..."},
            {"pattern": f"{condition} && $VALUE"},
            {"pattern": f"{condition} ? $BODY : $OTHER"},
        ],
    )


def _existence_check_regex(
    owner_regex: str,
    name_regex: str,
    definition_lines: Iterable[tuple[str, str | None]] = (),
) -> str:
    """Return a regex matching the conditions that check whether a symbol exists.

    Args:
        owner_regex (str): Regex matching what precedes the name of the symbol.
        name_regex (str): Regex matching the name of the symbol, with the dot
            before it.
        definition_lines (Iterable[tuple[str, str | None]]): Lines defining the
            groups that the other regexes refer to, each with its comment.

    Returns:
        str: PCRE extended-mode regex matching the conditions.

    """
    return verbose_regex(
        [
            ("(?sx)", "s: `.` also matches newlines, x: ignore spaces and `#` comments"),
            *definition_lines,
            (rf"^ (?! .*? (?<! [\w$.] ) (?<owner> {owner_regex} ) {name_regex} \b .*", "not mixed with"),
            (rf"    (?<! [\w$.] ) (?! \k<owner> {name_regex} \b ) {owner_regex} {name_regex} \b )", "namesakes"),
            ("(?:", None),
            (rf"    .* \b typeof [\s(]+ \S* {name_regex} \b (?! \s* [.(\[] )", "the type of the symbol"),
            (r"  | (?: .* (?: && | \|\| | ! | (?: (?<! [\w$] ) | \b is\w+ ) \( ) )? \s*", "or, alone in its part,"),
            (rf"    [^\s=<>(]* {name_regex} \s*", "the symbol,"),
            (r"    (?: $ | && | \|\| | [)?] | [!=]=+ \s* (?: undefined | null ) )", "not compared to other values"),
            (")", None),
        ],
    )


def compatible_code_exclusions(expression: str) -> list[dict]:
    """Build the Semgrep clauses leaving out the code that works without a symbol too.

    Args:
        expression (str): Semgrep expression reaching the symbol, e.g.
            ``"OctoPrint.printer.initSd"``.

    Returns:
        list[dict]: Semgrep clauses leaving out the code that works without the
            symbol too, e.g.
            ``if (OctoPrint.printer.initSd) { OctoPrint.printer.initSd(); }``.

    """
    owner, _, name = expression.rpartition(".")
    name_regex = re.escape(name)

    return [
        EXCLUDE_CODE_FOR_OLDER_VERSIONS,
        {
            "pattern-not-inside": {
                "patterns": [
                    _conditional_code_pattern(f"<... {expression} ...>"),
                    _conditional_code_pattern("$CONDITION"),
                    metavariable_regex("$CONDITION", _existence_check_regex(r"[\w$.?]+", rf"\. {name_regex}")),
                ],
            },
        },
        # Leave out the fallbacks of another member, e.g. `printer.init || printer.initSd`
        {"pattern-not-inside": f"{owner}.$OTHER || {expression}"},
        # Leave out the optional uses, e.g. `printer.initSd?.()`
        {"pattern-not-regex": rf"(?<![\w$.?])[\w$.?]*\.{name_regex}\?\."},
    ]


def compatible_viewmodel_code_exclusions(use: str, stored_name_regex: str) -> list[dict]:
    """Build the Semgrep clauses leaving out the code that works without a viewmodel too.

    Args:
        use (str): Semgrep expression reaching a member of the viewmodel, e.g.
            ``"$RECEIVER.addUser"``.
        stored_name_regex (str): PCRE extended-mode regex matching, ignoring
            case, the names under which plugins may store the viewmodel.

    Returns:
        list[dict]: Semgrep clauses leaving out the code that works without the
            viewmodel too, e.g. ``if (self.users) { self.users.addUser(user); }``.

    """
    # Match the conditions that check whether the viewmodel exists, stored in an object or in a variable
    condition_regex = _existence_check_regex(
        r"[\w$.?]*",
        "(?&name)",
        [
            (r"(?(DEFINE) (?<name> (?: \. | (?<! [\w$.?] ) )", "define `name` as, after a dot or alone,"),
            (rf"    (?i: {stored_name_regex} ) ) )", "a name of the viewmodel"),
        ],
    )

    # Match the viewmodel followed by the optional chaining operator
    optional_use_regex = verbose_regex(
        [
            ("(?ix)", "i: ignore case, x: ignore spaces and `#` comments"),
            (r"(?<! [\w$.?] ) (?: [\w$.?]* \. )?", "the object holding the viewmodel, if any, e.g. `self.`"),
            (stored_name_regex, "a name of the viewmodel"),
            (r"\? \.", "the optional chaining operator"),
        ],
    )

    return [
        EXCLUDE_CODE_FOR_OLDER_VERSIONS,
        {
            "pattern-not-inside": {
                "patterns": [
                    # Start from the uses, as looking for any receiver in every condition is slow
                    {"pattern": use},
                    {"pattern-inside": _conditional_code_pattern("$CONDITION")},
                    metavariable_regex("$CONDITION", condition_regex),
                    {"metavariable-pattern": {"metavariable": "$CONDITION", "pattern": f"<... {_RECEIVER} ...>"}},
                ],
            },
        },
        # Leave out the optional uses, e.g. `self.users?.addUser()`
        {"pattern-not-regex": optional_use_regex},
    ]


def definition_pattern_body(name: str) -> dict:
    """Build the Semgrep pattern block matching the code that defines a member of an object or class.

    Args:
        name (str): Name of the member, e.g. ``"onWizardTabChange"``.

    Returns:
        dict: Semgrep pattern block matching the definitions of a member named
            ``name``.

    """
    # Match the definitions of a member of any name: assigned to an object, or as a property or method
    definitions = [
        {"pattern": "$OBJECT.$NAME = $VALUE"},
        {"pattern": "$OBJECT[$NAME] = $VALUE"},
        {"pattern": "{..., $NAME: $VALUE, ...}"},
        {"pattern": "{..., $NAME(...) {...}, ...}"},
        {"pattern": "class $CLASS { ... $NAME(...) {...} ... }"},
    ]
    name_regex = verbose_regex(
        [
            ("(?x)", "x: ignore spaces and `#` comments"),
            ("""^ ["']?""", f'an optional quote, e.g. in `$OBJECT["{name}"]`'),
            (re.escape(name), "the name of the member"),
            ("""["']? $""", None),
        ],
    )

    return {
        "patterns": [
            pattern_either(definitions),
            metavariable_regex("$NAME", name_regex),
            # Report the name of the member, not the whole object or class that defines it
            {"focus-metavariable": "$NAME"},
            # Match the name as text too, to let the engine skip the files that never spell it out
            {"pattern-regex": rf"\b{re.escape(name)}\b"},
        ],
    }


def symbol_expression(symbol: JSSymbol, outer_object: JSSymbol | None = None) -> str:
    """Return the Semgrep expression reaching a symbol in plugin code.

    Args:
        symbol (JSSymbol): The symbol.
        outer_object (JSSymbol | None): Object holding ``symbol`` that the
            expression must name, if any.

    Returns:
        str: Semgrep expression reaching ``symbol``. For a member of a
            viewmodel, a metavariable stands for what precedes ``outer_object``,
            or ``symbol`` without one. If ``outer_object`` is the viewmodel, the
            metavariable stands for it.

    Examples:
        >>> from octoscanner.generator.analyzers.js.models import JSSymbol
        >>> symbol_expression(JSSymbol(JSRootKind.CLIENT, "OctoPrint", ("printer", "initSd")))
        'OctoPrint.printer.initSd'
        >>> api_key = JSSymbol(JSRootKind.VIEWMODEL, "settingsViewModel", ("api", "key"))
        >>> symbol_expression(api_key)
        '$RECEIVER.key'
        >>> symbol_expression(api_key, api_key.parent)
        '$RECEIVER.api.key'
        >>> symbol_expression(api_key, JSSymbol(JSRootKind.VIEWMODEL, "settingsViewModel"))
        '$RECEIVER.api.key'

    """
    if symbol.root_kind is JSRootKind.VIEWMODEL:
        outer_path = (outer_object or symbol).path
        return ".".join((_RECEIVER, *symbol.path[max(len(outer_path) - 1, 0) :]))
    return ".".join((symbol.root, *symbol.path))


def symbol_pattern_body(
    symbol: JSSymbol,
    uses: list[str],
    receivers: ViewmodelReceivers,
    excluded_members: Iterable[str] = (),
    outer_object: JSSymbol | None = None,
) -> dict:
    """Build the Semgrep pattern block matching some uses of a symbol in plugin code.

    Args:
        symbol (JSSymbol): The symbol.
        uses (list[str]): Semgrep patterns of the uses, starting from the name of
            the symbol, e.g. ``"initSd"`` or ``"update($ARG0, true, ...)"``.
        receivers (ViewmodelReceivers): How to recognize the expressions that
            reach the viewmodel of ``symbol``, if it belongs to one.
        excluded_members (Iterable[str]): Names of the members of ``symbol``
            whose uses must not match.
        outer_object (JSSymbol | None): Object holding ``symbol`` that the uses
            must name, if any.

    Returns:
        dict: Semgrep pattern block matching ``uses`` of ``symbol``. A member of
            a viewmodel matches only through the expressions that ``receivers``
            recognizes.

    Examples:
        >>> from octoscanner.generator.analyzers.js.models import JSSymbol
        >>> from octoscanner.generator.processors.js.receivers import ViewmodelReceivers
        >>> symbol = JSSymbol(JSRootKind.CLIENT, "OctoPrint", ("printer", "initSd"))
        >>> symbol_pattern_body(symbol, ["initSd"], ViewmodelReceivers())
        {'pattern': 'OctoPrint.printer.initSd'}

    """
    expression = symbol_expression(symbol, outer_object)
    receiver = expression.rpartition(".")[0]
    clauses = [pattern_either([{"pattern": f"{receiver}.{use}"} for use in uses])]

    # Leave out the calls that unpack an array into their arguments, and the uses of the excluded members
    if any(use.endswith(")") for use in uses):
        clauses.append({"pattern-not": f"{expression}(..., ...$UNPACKED, ...)"})
    clauses += [{"pattern-not-inside": f"{expression}.{member}"} for member in excluded_members]
    if symbol.root_kind is JSRootKind.VIEWMODEL:
        # Leave out the receivers assigned a value made from something else written alike, e.g. `x = access.users`
        members = {namesake.path[-1] for namesake in receivers.namesakes if namesake.path}
        members -= {symbol.root, *receivers.additional_names}
        clauses += [
            {"pattern-not-inside": f"{_RECEIVER} = <... $OWNER.{member} ...>;\n..."} for member in sorted(members)
        ]
        clauses.append(metavariable_regex(_RECEIVER, viewmodel_receiver_regex(outer_object or symbol, receivers)))
    return clauses[0] if len(clauses) == 1 else {"patterns": clauses}
