"""Extract how the functions of OctoPrint's JavaScript code take their arguments."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .models import JSSignature
from .tree_sitter_utils import (
    ARGUMENTS_OBJECT,
    argument_position,
    call_arguments,
    callee_path,
    is_arguments_length,
    node_text,
    own_nodes,
    parameter_names,
    required_child,
    strip_parentheses,
    typeof_operand,
    uses_variable,
    walk,
)

if TYPE_CHECKING:
    from tree_sitter import Node

_TYPE_CHECK_RE = re.compile(r"^is[A-Z]")
"""Regex matching the names of the functions that check the type of a value, e.g. ``isString``."""


def function_signature(function: Node) -> JSSignature:
    """Return how a function takes its arguments.

    Args:
        function (Node): Syntax node of the function.

    Returns:
        JSSignature: How ``function`` takes its arguments.

    Examples:
        >>> from octoscanner.generator.analyzers.js.tree_sitter_utils import named_functions, parse_js
        >>> source = "f = function (a, b, c) { if (typeof b === 'object') { c = b; } return a + arguments[3]; }"
        >>> function_signature(named_functions(parse_js(source))["f"])
        JSSignature(parameters=('a', 'b', 'c'), max_read_arguments=4, checks_arguments=True, remaps_arguments=True)

    """
    parameters = parameter_names(function)
    names = {name for name in parameters if name is not None}
    body = required_child(function, "body")

    # Count the arguments read through the parameters that the body uses
    used_positions = [position for position, name in enumerate(parameters) if name and uses_variable(body, name)]
    max_read_arguments: int | None = max(used_positions, default=-1) + 1

    # Take a rest parameter as reading any number of arguments, e.g. `...args`
    declared = function.child_by_field_name("parameters")
    if declared is not None and any(child.type == "rest_pattern" for child in declared.named_children):
        max_read_arguments = None

    # Look at how the body uses `arguments`
    checks_arguments = False
    for node in own_nodes(function):
        if node.type != "identifier" or node_text(node) != ARGUMENTS_OBJECT or node.parent is None:
            continue
        position = argument_position(node.parent, parameters)
        if is_arguments_length(node.parent):
            # Take `arguments.length` as a check of the number of arguments
            checks_arguments = True
        elif position is not None and max_read_arguments is not None:
            # Count an argument read by position, e.g. `arguments[1]`
            max_read_arguments = max(max_read_arguments, position + 1)
        else:
            # Take any other use as reading any number of arguments, e.g. `fn.apply(this, arguments)`
            max_read_arguments = None

    # Look for the checks of the type of an argument, and for the parameters given the value of another argument
    remaps_arguments = False
    for node in walk(body):
        operand = typeof_operand(node)
        if operand is not None:
            # Check a `typeof` test, e.g. `typeof a === "string"`
            checked = [operand]
        elif node.type == "binary_expression" and node_text(required_child(node, "operator")) == "instanceof":
            # Check an `instanceof` test, e.g. `a instanceof Array`
            checked = [required_child(node, "left")]
        elif node.type == "call_expression" and _TYPE_CHECK_RE.match((callee_path(node) or [""])[-1]):
            # Check a call of a type check, e.g. `_.isString(a)`
            checked = call_arguments(node)
        else:
            checked = []
        if any(argument_position(argument, parameters) is not None for argument in checked):
            checks_arguments = True

        # Check an assignment to a parameter that uses another argument, e.g. `opts = cleanup`
        if node.type == "assignment_expression":
            left = strip_parentheses(required_child(node, "left"))
            others = (names | {ARGUMENTS_OBJECT}) - {node_text(left)}
            if left.type == "identifier" and node_text(left) in names:
                remaps_arguments = remaps_arguments or any(uses_variable(node, other) for other in others)

    return JSSignature(tuple(parameters), max_read_arguments, checks_arguments, remaps_arguments)
