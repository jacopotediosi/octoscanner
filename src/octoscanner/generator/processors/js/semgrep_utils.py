"""Build the Semgrep patterns matching the uses of OctoPrint's JavaScript symbols in plugin code."""

from __future__ import annotations

import re
from itertools import product
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.js.models import JSArgumentType, JSRootKind
from octoscanner.generator.processors.js.receivers import viewmodel_receiver_regex
from octoscanner.generator.rules.builder import metavariable_regex, pattern_either
from octoscanner.generator.rules.regex import verbose_regex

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
            {"pattern-regex": rf"\b{re.escape(name)}\b"},
        ],
    }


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


def symbol_pattern_body(
    symbol: JSSymbol,
    uses: list[str],
    receivers: ViewmodelReceivers,
    excluded_members: Iterable[str] = (),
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
    # Reach a member of a viewmodel through any expression that names the viewmodel, and the others by their path
    is_viewmodel = symbol.root_kind is JSRootKind.VIEWMODEL
    receiver = _RECEIVER if is_viewmodel else ".".join((symbol.root, *symbol.path[:-1]))
    clauses = [pattern_either([{"pattern": f"{receiver}.{use}"} for use in uses])]

    # Leave out the calls that unpack an array into their arguments, and the uses of the excluded members
    name = symbol.path[-1]
    if any(use.endswith(")") for use in uses):
        clauses.append({"pattern-not": f"{receiver}.{name}(..., ...$UNPACKED, ...)"})
    clauses += [{"pattern-not-inside": f"{receiver}.{name}.{member}"} for member in excluded_members]
    if is_viewmodel:
        # Leave out the receivers assigned a value made from something else written alike, e.g. `x = access.users`
        members = {namesake.path[-1] for namesake in receivers.namesakes if namesake.path}
        members -= {symbol.root, *receivers.additional_names}
        clauses += [
            {"pattern-not-inside": f"{_RECEIVER} = <... $OWNER.{member} ...>;\n..."} for member in sorted(members)
        ]
        clauses.append(metavariable_regex(_RECEIVER, viewmodel_receiver_regex(symbol, receivers)))
    return clauses[0] if len(clauses) == 1 else {"patterns": clauses}
