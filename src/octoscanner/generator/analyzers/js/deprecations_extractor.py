"""Extract the deprecations of OctoPrint's JavaScript code.

OctoPrint marks the members of its JavaScript client and of its viewmodels as
deprecated in several ways, which changed over its versions:

- by wrapping them with ``OctoPrintClient.deprecated``, directly or through a
  helper, either shared by all files, e.g. ``OctoPrintClient.deprecatedMethod``,
  or local to one file, e.g. ``deprecatedUserClient`` in ``users.js``;
- by logging a deprecation warning when they are called, directly or through a
  helper, possibly only the first time;
- by logging a deprecation warning when they are read, for the properties whose
  reading runs a function, e.g. an ``Object.defineProperty`` getter or a Knockout
  computed observable;
- by logging a deprecation warning when they are passed an argument of a given
  type, e.g. a boolean;
- by a comment above them, saying they are kept for backwards compatibility until
  they are removed, or carrying a JSDoc ``@deprecated`` tag.

The code is not executed: :class:`~.interpreter.Interpreter` interprets it
abstractly, i.e. it follows the values that can be known without running the
code, and records the code that defines each member of the client and of the
viewmodels. The deprecations are then read from the function that runs when a
member is called or read. When that function calls a helper, the helper is
inspected too, with the arguments of the call, so that the whole deprecation
message is known. This way no helper is hardcoded: the helpers, and the changes
of their signatures, are read from the analyzed OctoPrint version itself.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .abstract_values import UNKNOWN, Closure
from .interpreter import MAX_CALL_DEPTH, Interpreter
from .models import OCTOPRINT_CLIENT, OCTOPRINT_CLIENT_CLASS, JSArgument, JSDeprecation, JSSymbol
from .tree_sitter_utils import (
    body_statements,
    call_arguments,
    callee_path,
    control_expressions,
    expression_body,
    forwards_arguments,
    has_identifier,
    nested_statements,
    node_text,
    non_comment_children,
    parameter_names,
    required_child,
    returned_expression,
    string_literals,
    string_value,
    strip_parentheses,
)

if TYPE_CHECKING:
    from tree_sitter import Node

    from .abstract_values import Scope
    from .interpreter import SymbolDefinition
    from .registrations_extractor import Registrations


# ---------------------------------------------------------------------------
# Message helpers
# ---------------------------------------------------------------------------

_VERSION_PATTERN = r"(?:OctoPrint\s+|version\s+)?v?(\d+(?:\.\d+)+)\b(?!\.\w)"
"""Regex matching an OctoPrint version in a message, e.g. ``OctoPrint 1.3.7``, capturing the version."""

_SINCE_RE = re.compile(
    rf"\b(?:as\s+of|since|deprecated\s+in|starting\s+(?:with|from|in))\s+{_VERSION_PATTERN}",
    re.IGNORECASE,
)
"""Regex matching the version that a message gives as the start of a deprecation, e.g. ``as of version 2.0.0``."""

_REMOVAL_RE = re.compile(
    rf"\b(?:remov(?:e|ed|al)|dropped)\s+(?:planned\s+for|in|with)\s+{_VERSION_PATTERN}",
    re.IGNORECASE,
)
"""Regex matching the version that a message gives for a planned removal, e.g. ``removed in OctoPrint 3.0.0``."""

_DOTTED_NAME_PATTERN = r"`?([\w$]+(?:\.[\w$]+)*)(?:\([^()]*\))?`?"
"""Regex matching a dotted name in a message, e.g. ``OctoPrint.printer.initSd`` or ``foo()``, capturing the name."""

_REPLACEMENT_RES = [
    re.compile(rf"\bin\s+favou?r\s+of\s+(?:the\s+)?{_DOTTED_NAME_PATTERN}", re.IGNORECASE),
    re.compile(
        rf"\b(?:renamed\s+to|moved\s+to|replaced\s+(?:by|with)|superseded\s+by)\s+{_DOTTED_NAME_PATTERN}",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\bplease\s+use\s+(?:the\s+new\s+)?{_DOTTED_NAME_PATTERN}(?:\s+function)?\s+instead\b",
        re.IGNORECASE,
    ),
    re.compile(rf"\buse\s+{_DOTTED_NAME_PATTERN}\s+instead\b", re.IGNORECASE),
]
"""Regexes matching the replacement that a message names, e.g. ``use foo instead``, in order of precedence."""

_NOT_REPLACEMENTS = {"a", "an", "it", "new", "that", "the", "these", "this", "those", "using"}
"""Words that the regexes of the replacements may match, but that name no replacement."""


def _first_group(regex: re.Pattern[str], message: str) -> str | None:
    """Return the first group of the first match of a regex in a message, or ``None`` if the regex doesn't match."""
    match = regex.search(message)
    return match.group(1) if match else None


def _message_replacement(message: str, symbol: JSSymbol, viewmodel_names: dict[str, str]) -> str | None:
    """Return the dotted name of the replacement that a deprecation message names for a symbol.

    Args:
        message (str): The deprecation message.
        symbol (JSSymbol): The deprecated symbol.
        viewmodel_names (dict[str, str]): Name each viewmodel is registered with,
            by constructor name, e.g. ``"slicingViewModel"`` for ``"SlicingViewModel"``.

    Returns:
        str | None: Dotted name of the replacement, as plugins reach it, e.g.
            ``"accessViewModel.users.isUserMyself"``, or ``None`` if ``message``
            names no replacement.

    """
    for regex in _REPLACEMENT_RES:
        for match in regex.finditer(message):
            name = match.group(1)
            if name.lower() in _NOT_REPLACEMENTS:
                continue

            # A name alone is a sibling of the symbol, e.g. `isUserMyself`
            names = name.split(".")
            if len(names) == 1:
                return symbol.parent.member(name).ref

            # A path may start with a class, rather than with the object plugins reach,
            # e.g. `SlicingViewModel.destinationFilename` for `slicingViewModel.destinationFilename`
            if names[0] == OCTOPRINT_CLIENT_CLASS:
                names[0] = OCTOPRINT_CLIENT.root
            else:
                names[0] = viewmodel_names.get(names[0], names[0])
            return ".".join(names)
    return None


# ---------------------------------------------------------------------------
# Warning detection
# ---------------------------------------------------------------------------

_LOGGING_FUNCTIONS = {
    (logger, level) for logger in ("console", "log") for level in ("trace", "debug", "log", "info", "warn", "error")
}
"""Functions that log a message to the browser console, as pairs of object and method, e.g. ``console.warn``."""

_DEPRECATION_MESSAGE_RE = re.compile(
    r"\bdeprecat|\brenamed\b|\blegacy\b|\bobsolete\b|\bsuperseded\b|\bdiscouraged\b"
    r"|\b(?:will|to)\s+be\s+removed\b|\b(?:scheduled|planned)\s+for\s+removal\b"
    r"|\bno\s+longer\s+supported\b|\bnot\s+supported\s+anymore\b",
    re.IGNORECASE,
)
"""Regex matching the messages that say something is deprecated, e.g. ``"foo will be removed"``."""

_Warning = tuple[str, JSArgument | None]
"""Message of a deprecation warning, and the argument it concerns, or ``None`` if it concerns the function itself."""


def _typeof_argument(condition: Node, parameters: list[str | None]) -> JSArgument | None:
    """Return the argument whose type a condition checks, e.g. ``admin`` in ``typeof admin === "boolean"``.

    Args:
        condition (Node): Syntax node of a condition.
        parameters (list[str | None]): Names of the parameters of the function
            that contains the condition.

    Returns:
        JSArgument | None: Argument that ``condition`` requires to have a type, or
            ``None`` when ``condition`` is not a ``typeof`` test of a parameter.

    """
    # Check that the condition is an equality comparison
    condition = strip_parentheses(condition)
    operator = condition.child_by_field_name("operator") if condition.type == "binary_expression" else None
    if operator is None or node_text(operator) not in {"==", "==="}:
        return None

    # Find the `typeof`, which may be on either side of the comparison
    left, right = required_child(condition, "left"), required_child(condition, "right")
    for operand, other in ((left, right), (right, left)):
        test = strip_parentheses(operand)
        if test.type != "unary_expression" or node_text(required_child(test, "operator")) != "typeof":
            continue

        # Return the parameter it tests, if the other side is the name of a type
        argument = strip_parentheses(required_child(test, "argument"))
        type_name = string_value(other)
        name = node_text(argument)
        if argument.type == "identifier" and type_name and name in parameters:
            return JSArgument(parameters.index(name), name, type_name)
    return None


class _WarningFinder:
    """Finder of the deprecation warnings logged by functions."""

    def __init__(self, interpreter: Interpreter) -> None:
        """Initialize the finder.

        Args:
            interpreter (Interpreter): Interpreter that ran the JavaScript files.

        """
        self._interpreter = interpreter

    def function_warnings(
        self,
        function: Closure,
        this: object,
        depth: int,
        arguments: list[object] | None = None,
    ) -> tuple[list[_Warning], JSSymbol | None]:
        """Find the deprecation warnings a function logs, and the member it delegates to.

        Args:
            function (Closure): The function.
            this (object): Value of ``this`` in ``function``.
            depth (int): Number of calls followed to reach ``function``, which is 0
                for the function of a symbol.
            arguments (list[object] | None): Values of the arguments ``function``
                is called with, or ``None`` if unknown.

        Returns:
            tuple[list[_Warning], JSSymbol | None]: Deprecation warnings about
                ``function`` or about its arguments, and the member ``function``
                delegates to, if any.

        """
        # Inspect the body if it is a single expression, e.g. `() => foo()`
        scope = function.call_scope(this, arguments)
        expression = expression_body(function.node)
        if expression is not None:
            warnings, called = self._call_warnings(expression, scope, depth)
        else:
            # Inspect the statements of the body
            parameters = parameter_names(function.node)
            warnings, called = self._block_warnings(body_statements(function.node), parameters, scope, depth)

        # Take the member called as the one delegated to, if the function passes on its own arguments to it
        return warnings, called if forwards_arguments(function.node) else None

    def _block_warnings(
        self,
        statements: list[Node],
        parameters: list[str | None],
        scope: Scope,
        depth: int,
    ) -> tuple[list[_Warning], JSSymbol | None]:
        """Find the deprecation warnings logged by some statements of a function, and the member whose call they return.

        Args:
            statements (list[Node]): Syntax nodes of the statements, e.g. the body
                of the function.
            parameters (list[str | None]): Names of the parameters of the function.
            scope (Scope): Scope of the statements.
            depth (int): Number of calls followed to reach the function, which is 0
                for the function of a symbol.

        Returns:
            tuple[list[_Warning], JSSymbol | None]: Deprecation warnings about
                the function or about its arguments, and the member whose call
                the statements return, if any.

        """
        warnings = []
        for statement in statements:
            expressions = non_comment_children(statement) if statement.type == "expression_statement" else []
            if expressions and strip_parentheses(expressions[0]).type == "call_expression":
                # Add the warnings a call logs, e.g. `console.warn("foo is deprecated")`
                warnings.extend(self._call_warnings(expressions[0], scope, depth)[0])
            elif statement.type == "return_statement":
                # Stop here, reporting the member called in the `return`
                value = returned_expression(statement)
                returned_warnings, called = ([], None) if value is None else self._call_warnings(value, scope, depth)
                return [*warnings, *returned_warnings], called
            elif nested_statements(statement):
                # Add the warnings the nested statements log, e.g. the branches of an `if`
                warnings.extend(self._nested_warnings(statement, parameters, scope, depth))
            else:
                # Run any other statement, e.g. the declaration of a variable that may be part of a message
                self._interpreter.run_statements([statement], scope)
        return warnings, None

    def _nested_warnings(
        self,
        statement: Node,
        parameters: list[str | None],
        scope: Scope,
        depth: int,
    ) -> list[_Warning]:
        """Find the deprecation warnings logged by the statements nested in a compound statement of a function.

        Args:
            statement (Node): Syntax node of the compound statement, e.g. an ``if``.
            parameters (list[str | None]): Names of the parameters of the function.
            scope (Scope): Scope of the statement.
            depth (int): Number of calls followed to reach the function, which is 0
                for the function of a symbol.

        Returns:
            list[_Warning]: Deprecation warnings about the function or about its
                arguments.

        """
        # Report the warnings of the nested statements that certainly run, e.g. the branch that an `if` certainly takes
        blocks, certain = self._interpreter.reachable_blocks(statement, scope)
        if certain:
            return [warning for block in blocks for warning in self._block_warnings(block, parameters, scope, depth)[0]]

        # Report the warnings about an argument, logged only when it has a given type
        condition = statement.child_by_field_name("condition") if statement.type == "if_statement" else None
        argument = _typeof_argument(condition, parameters) if condition is not None else None
        if argument is not None:
            with self._interpreter.uncertain_code():
                warnings, _ = self._block_warnings(blocks[0], parameters, scope, depth)
            return [(message, argument) for message, _ in warnings]

        # Rule out the warnings logged only for some arguments, as they don't mean that the function is deprecated
        unknown_arguments = {name for name in parameters if name is not None and scope.lookup(name) is UNKNOWN}
        if scope.lookup("arguments") in (None, UNKNOWN):
            unknown_arguments.add("arguments")
        if any(has_identifier(expression, unknown_arguments) for expression in control_expressions(statement)):
            return []

        # Report the warnings about the function, even if logged only the first time
        with self._interpreter.uncertain_code():
            return [warning for block in blocks for warning in self._block_warnings(block, parameters, scope, depth)[0]]

    def _call_warnings(self, expression: Node, scope: Scope, depth: int) -> tuple[list[_Warning], JSSymbol | None]:
        """Find the deprecation warnings a call logs, and the member it calls.

        Args:
            expression (Node): Syntax node of an expression, e.g. a call.
            scope (Scope): Scope of the expression.
            depth (int): Number of calls followed to reach the code of ``expression``,
                which is 0 for the function of a symbol.

        Returns:
            tuple[list[_Warning], JSSymbol | None]: Deprecation warnings the call
                logs, and the member it calls, if any.

        """
        # Skip if the expression is not a call
        expression = strip_parentheses(expression)
        if expression.type != "call_expression":
            return [], None

        # Report the warning the call itself logs, e.g. `console.warn("foo is deprecated")`
        message = self._warning_message(expression, scope)
        if message is not None:
            return [(message, None)], None

        # Report the symbol called, e.g. `this.base.access.users.list(opts)`
        callee = strip_parentheses(required_child(expression, "function"))
        called, this, arguments = self._interpreter.resolve_call(expression, scope)
        if isinstance(called, JSSymbol):
            return [], called

        # Skip if the function called is unknown, or the call is nested too deeply
        if not isinstance(called, Closure) or depth >= MAX_CALL_DEPTH:
            return [], None

        # Report the warnings of a function returned by another call, e.g. `OctoPrintClient.deprecated(...)()`
        if callee.type == "call_expression":
            return self.function_warnings(called, UNKNOWN, depth + 1)

        # Report the warnings of a helper, e.g. `logDeprecation("foo is deprecated")`, except those about its arguments
        helper_warnings, _ = self.function_warnings(called, this, depth + 1, arguments)
        return [(message, None) for message, argument in helper_warnings if argument is None], None

    def _warning_message(self, expression: Node, scope: Scope) -> str | None:
        """Return the message of a deprecation warning that an expression logs.

        Args:
            expression (Node): Syntax node of an expression.
            scope (Scope): Scope of the expression.

        Returns:
            str | None: Message ``expression`` logs, or ``None`` when ``expression``
                is not a call logging a deprecation warning.

        """
        # Check that the expression is a call of a logging function, e.g. `console.warn(...)`
        expression = strip_parentheses(expression)
        path = callee_path(expression)
        arguments = call_arguments(expression)
        if path is None or tuple(path[-2:]) not in _LOGGING_FUNCTIONS or not arguments:
            return None

        # Evaluate the message, or join its string literals with `...` if some part of it is unknown
        message = self._interpreter.evaluate(arguments[0], scope)
        if not isinstance(message, str):
            message = "...".join(string_literals(arguments[0]))

        # Return the message if it says that something is deprecated
        return message.strip() if _DEPRECATION_MESSAGE_RE.search(message) else None


# ---------------------------------------------------------------------------
# Deprecation extraction
# ---------------------------------------------------------------------------

_DEPRECATION_COMMENT_RE = re.compile(r"(?is)@deprecated\b|^(?=.*\bremov)(?=.*\bcompat)")
"""Regex matching the comments that say some code is deprecated, e.g. ``remove in 3.0.0, kept for compatibility``."""


def _definition_deprecations(
    definition: SymbolDefinition,
    interpreter: Interpreter,
    viewmodel_names: dict[str, str],
) -> list[JSDeprecation]:
    """Return the deprecations declared by the definition of a symbol.

    Args:
        definition (SymbolDefinition): Definition of the symbol.
        interpreter (Interpreter): Interpreter that ran the JavaScript files.
        viewmodel_names (dict[str, str]): Name each viewmodel is registered with,
            by constructor name, e.g. ``"slicingViewModel"`` for ``"SlicingViewModel"``.

    Returns:
        list[JSDeprecation]: Deprecation of the symbol, if any, and of the
            arguments passed to it, if any.

    """
    # Find the warnings logged by the function of the symbol, inspected as code that is not always executed
    function, comment = definition.function, definition.comment
    warnings: list[_Warning] = []
    delegate = None
    if function is not None:
        with interpreter.uncertain_code():
            finder = _WarningFinder(interpreter)
            warnings, delegate = finder.function_warnings(function, definition.symbol.parent, 0)

    # If no warning is about the symbol itself, take a deprecation comment above the definition as one
    is_deprecated = any(argument is None for _, argument in warnings)
    if not is_deprecated and comment is not None and _DEPRECATION_COMMENT_RE.search(comment):
        warnings.append((comment, None))
        delegate = definition.value if isinstance(definition.value, JSSymbol) else delegate

    # Create a deprecation for each warning
    deprecations = []
    for message, argument in warnings:
        # Take the delegate as the replacement of the symbol, if it is another symbol that OctoPrint defines
        replacement = None
        if (
            argument is None
            and delegate is not None
            and delegate != definition.symbol
            and interpreter.is_defined(delegate)
        ):
            replacement = delegate.ref

        # Read the versions from the message, and the replacement too if still unknown
        deprecations.append(
            JSDeprecation(
                symbol=definition.symbol,
                argument=argument,
                message=message,
                since=_first_group(_SINCE_RE, message),
                replacement=replacement or _message_replacement(message, definition.symbol, viewmodel_names),
                removal=_first_group(_REMOVAL_RE, message),
                file_path=definition.file_path,
                line_number=definition.line_number,
            ),
        )
    return deprecations


def extract_deprecations(trees: dict[str, Node], registrations: Registrations) -> list[JSDeprecation]:
    """Extract the deprecated symbols and arguments from OctoPrint's JavaScript files.

    Args:
        trees (dict[str, Node]): Syntax tree of each JavaScript file of an
            OctoPrint version, by path.
        registrations (Registrations): Client components and viewmodels that the
            files register.

    Returns:
        list[JSDeprecation]: Deprecations, one for each deprecated symbol or
            argument, with ``since`` set only when the code states the version.

    """
    interpreter = Interpreter(trees, registrations)
    definitions = interpreter.run()
    viewmodel_names = {constructor: viewmodel.name for (_, constructor), viewmodel in registrations.viewmodels.items()}

    deprecations = {}
    for definition in definitions:
        for deprecation in _definition_deprecations(definition, interpreter, viewmodel_names):
            deprecations.setdefault(deprecation.ref, deprecation)

    return list(deprecations.values())
