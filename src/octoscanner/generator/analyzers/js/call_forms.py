"""Helpers for the call forms of JavaScript functions."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from .models import JSArgumentType, JSCallForm, JSTypedArgument
from .tree_sitter_utils import (
    argument_position,
    call_arguments,
    callee_path,
    is_arguments_length,
    node_text,
    required_child,
    string_value,
    strip_parentheses,
    swapped_comparison_operator,
    typeof_operand,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from tree_sitter import Node

# ---------------------------------------------------------------------------
# Call form combination
# ---------------------------------------------------------------------------


def conjoin_call_forms(first: JSCallForm, second: JSCallForm) -> JSCallForm | None:
    """Return the call form of the calls that have two call forms at once.

    Args:
        first (JSCallForm): A call form.
        second (JSCallForm): Another call form.

    Returns:
        JSCallForm | None: Call form of the calls that have both ``first`` and
            ``second``, or ``None`` when no call can have both.

    Examples:
        >>> first = JSCallForm((JSTypedArgument(0, "a", (JSArgumentType.BOOLEAN, JSArgumentType.STRING)),))
        >>> second = JSCallForm((JSTypedArgument(0, "a", (JSArgumentType.STRING,)),), max_arguments=2)
        >>> conjoin_call_forms(first, second).label
        'a: string, up to 2 arguments'
        >>> conjoin_call_forms(JSCallForm(min_arguments=2), JSCallForm(max_arguments=1)) is None
        True

    """
    # Keep, for each typed argument, only the types that both call forms allow
    typed: dict[int, JSTypedArgument] = {}
    for argument in (*first.typed_arguments, *second.typed_arguments):
        known = typed.get(argument.position)
        types = set(argument.types) if known is None else set(known.types) & set(argument.types)
        if not types:
            return None
        name = argument.name if known is None or known.name is None else known.name
        typed[argument.position] = JSTypedArgument(argument.position, name, tuple(sorted(types)))

    # Keep the narrowest range of the number of arguments, which must include every typed argument
    min_arguments = max(first.min_arguments, second.min_arguments)
    limits = [form.max_arguments for form in (first, second) if form.max_arguments is not None]
    max_arguments = min(limits, default=None)
    if max_arguments is not None and (min_arguments > max_arguments or any(p >= max_arguments for p in typed)):
        return None

    return JSCallForm(tuple(typed[position] for position in sorted(typed)), min_arguments, max_arguments)


def negate_call_forms(forms: list[JSCallForm]) -> list[JSCallForm]:
    """Return the call forms of the calls that have none of some call forms.

    Args:
        forms (list[JSCallForm]): The call forms.

    Returns:
        list[JSCallForm]: Call forms that together cover the calls having none
            of ``forms``.

    Examples:
        >>> [form.label for form in negate_call_forms([JSCallForm(min_arguments=2, max_arguments=2)])]
        ['up to 1 argument', '3+ arguments']

    """
    negated = [JSCallForm()]

    for form in forms:
        # List the ways a call can lack the form, i.e. by breaking one of its requirements
        lacking = []
        if form.min_arguments > 0:
            lacking.append(JSCallForm(max_arguments=form.min_arguments - 1))
        if form.max_arguments is not None:
            lacking.append(JSCallForm(min_arguments=form.max_arguments + 1))
        for argument in form.typed_arguments:
            other_types = set(JSArgumentType) - set(argument.types)
            if other_types:
                lacking.append(JSCallForm((replace(argument, types=tuple(sorted(other_types))),)))

        # Keep the calls that also lack the forms negated so far
        candidates = (conjoin_call_forms(known, lack) for known in negated for lack in lacking)
        negated = [candidate for candidate in candidates if candidate is not None]

    return negated


# ---------------------------------------------------------------------------
# Call form extraction
# ---------------------------------------------------------------------------

_TYPE_CHECK_FUNCTIONS = {
    "isArray": {JSArgumentType.ARRAY},
    "isBoolean": {JSArgumentType.BOOLEAN},
    "isFunction": {JSArgumentType.FUNCTION},
    "isNumber": {JSArgumentType.NUMBER},
    "isObject": {JSArgumentType.ARRAY, JSArgumentType.FUNCTION, JSArgumentType.OBJECT},
    "isPlainObject": {JSArgumentType.OBJECT},
    "isString": {JSArgumentType.STRING},
}
"""Types of the values that each type check of Lodash, jQuery and ``Array`` accepts, by name of the check."""

_TYPEOF_TYPES = {
    "boolean": {JSArgumentType.BOOLEAN},
    "function": {JSArgumentType.FUNCTION},
    "number": {JSArgumentType.NUMBER},
    "object": {JSArgumentType.ARRAY, JSArgumentType.OBJECT},
    "string": {JSArgumentType.STRING},
}
"""Types of the values for which ``typeof`` gives each result."""

_ARGUMENT_COUNT_RANGES: dict[str, Callable[[int], tuple[int, int | None]]] = {
    "==": lambda count: (count, count),
    "===": lambda count: (count, count),
    ">": lambda count: (count + 1, None),
    ">=": lambda count: (count, None),
    "<": lambda count: (0, count - 1),
    "<=": lambda count: (0, count),
}
"""Least and greatest number of arguments for which each comparison of that number with a count holds."""


def _typed_argument_call_form(
    node: Node,
    types: set[JSArgumentType],
    parameters: list[str | None],
) -> JSCallForm | None:
    """Return the call form of the calls that pass an argument of the given types.

    Args:
        node (Node): Syntax node of the expression whose type is checked.
        types (set[JSArgumentType]): Types that the check accepts.
        parameters (list[str | None]): Names of the parameters of the function
            whose body contains ``node``.

    Returns:
        JSCallForm | None: The call form, or ``None`` when ``node`` is not an
            argument of the function.

    """
    position = argument_position(node, parameters)
    if position is None:
        return None
    name = parameters[position] if position < len(parameters) else None
    return JSCallForm((JSTypedArgument(position, name, tuple(sorted(types))),))


def _comparison_call_forms(
    left: Node,
    operator: str,
    right: Node,
    parameters: list[str | None],
) -> list[JSCallForm] | None:
    """Return the call forms of the calls for which a comparison holds.

    Args:
        left (Node): Syntax node of the left operand.
        operator (str): Operator of the comparison, e.g. ``"==="``.
        right (Node): Syntax node of the right operand.
        parameters (list[str | None]): Names of the parameters of the function
            whose body contains the comparison.

    Returns:
        list[JSCallForm] | None: Call forms that together cover the calls for
            which the comparison holds, or ``None`` when the comparison is not
            about the number or the types of the arguments.

    """
    # Put the thing compared on the left and what it is compared with on the right
    left, right = strip_parentheses(left), strip_parentheses(right)
    if typeof_operand(right) is not None or is_arguments_length(right):
        left, right = right, left
        operator = swapped_comparison_operator(operator)

    # Take an inequality as the negation of the equality, e.g. `!==` as not `===`
    is_negated = operator in {"!=", "!=="}
    if is_negated:
        operator = "==="

    forms = None
    checked = typeof_operand(left)
    if checked is not None:
        # Compare the type of an argument with a type name, e.g. `typeof a === "boolean"`
        types = _TYPEOF_TYPES.get(string_value(right) or "")
        if types and operator in {"==", "==="}:
            form = _typed_argument_call_form(checked, types, parameters)
            forms = None if form is None else [form]
    elif is_arguments_length(left) and node_text(right).isdecimal() and operator in _ARGUMENT_COUNT_RANGES:
        # Compare the number of arguments with a number, e.g. `arguments.length >= 2`
        least, greatest = _ARGUMENT_COUNT_RANGES[operator](int(node_text(right)))
        is_empty = greatest is not None and greatest < 0
        forms = [] if is_empty else [JSCallForm(min_arguments=least, max_arguments=greatest)]

    return negate_call_forms(forms) if is_negated and forms is not None else forms


def condition_call_forms(condition: Node, parameters: list[str | None]) -> list[JSCallForm] | None:
    """Return the call forms of the calls for which a condition of a function holds.

    Args:
        condition (Node): Syntax node of the condition.
        parameters (list[str | None]): Names of the parameters of the function
            whose body contains ``condition``.

    Returns:
        list[JSCallForm] | None: Call forms that together cover the calls for
            which ``condition`` holds, or ``None`` when ``condition`` is not only
            about the number and the types of the arguments.

    Examples:
        >>> from octoscanner.generator.analyzers.js.tree_sitter_utils import parse_js
        >>> condition = parse_js("arguments.length === 2 || _.isFunction(local)").named_children[0].named_children[0]
        >>> [form.label for form in condition_call_forms(condition, ["local"])]
        ['2 arguments', 'local: function']

    """
    # Ignore the parentheses around the condition
    condition = strip_parentheses(condition)

    # Take the number of arguments alone as a check that there is at least one, e.g. `if (arguments.length)`
    if is_arguments_length(condition):
        return [JSCallForm(min_arguments=1)]

    # Negate the call forms of a negated condition, e.g. `!_.isString(a)`
    if condition.type == "unary_expression" and node_text(required_child(condition, "operator")) == "!":
        forms = condition_call_forms(required_child(condition, "argument"), parameters)
        return None if forms is None else negate_call_forms(forms)

    # Take a call of a type check on an argument, e.g. `_.isString(a)`
    if condition.type == "call_expression":
        types = _TYPE_CHECK_FUNCTIONS.get((callee_path(condition) or [""])[-1])
        arguments = call_arguments(condition)
        form = _typed_argument_call_form(arguments[0], types, parameters) if types and len(arguments) == 1 else None
        return None if form is None else [form]

    # Skip if the condition is not a binary operation, e.g. a variable
    if condition.type != "binary_expression":
        return None

    # Get the operator and the operands of the binary operation
    operator = node_text(required_child(condition, "operator"))
    left, right = required_child(condition, "left"), required_child(condition, "right")

    # Take any operation other than `&&` and `||` as a comparison, e.g. `arguments.length > 1`
    if operator not in {"&&", "||"}:
        return _comparison_call_forms(left, operator, right, parameters)

    # Get the call forms of both operands of `&&` or `||`, skipping if either is not about the arguments
    left_forms = condition_call_forms(left, parameters)
    right_forms = condition_call_forms(right, parameters)
    if left_forms is None or right_forms is None:
        return None

    # Take the call forms of either operand of `||`
    if operator == "||":
        return [*left_forms, *right_forms]

    # Pair the call forms of the two operands of `&&`, dropping the pairs that no call can have
    candidates = (conjoin_call_forms(first, second) for first in left_forms for second in right_forms)
    return [candidate for candidate in candidates if candidate is not None]
