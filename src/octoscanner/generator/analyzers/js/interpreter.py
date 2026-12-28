"""Interpret OctoPrint's JavaScript code without a JavaScript engine, to find the definitions of its symbols."""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .abstract_values import (
    UNDEFINED,
    UNKNOWN,
    Arguments,
    ClientClass,
    Closure,
    ObjectLiteral,
    Scope,
    ViewmodelDependencies,
    alternatives,
    one_of,
    truthiness,
)
from .models import OCTOPRINT_CLIENT, OCTOPRINT_CLIENT_CLASS, OCTOPRINT_CLIENT_CLASS_SYMBOL, JSRootKind, JSSymbol
from .tree_sitter_utils import (
    body_statements,
    branch_statements,
    call_arguments,
    callee_path,
    declared_value,
    expression_body,
    invoked_function,
    is_assignment,
    is_function,
    is_member_access,
    is_string,
    is_variable_declaration,
    leading_comment,
    line_number,
    member_path,
    nested_statements,
    node_text,
    non_comment_children,
    object_properties,
    parameter_names,
    required_child,
    returned_expression,
    returned_variable,
    string_part_value,
    strip_parentheses,
    walk,
)

if TYPE_CHECKING:
    from collections.abc import Generator

    from tree_sitter import Node

    from .registrations_extractor import Registrations

MAX_CALL_DEPTH = 5
"""Maximum depth of the nested function calls that are followed."""

_ITERATION_FUNCTIONS = {
    "_": {"each", "eachRight", "forEach", "forEachRight", "forIn", "forInRight", "forOwn", "forOwnRight"},
    "$": {"each"},
    "jQuery": {"each"},
}
"""Functions that call a function on each property of an object, by library global, e.g. ``_`` for Lodash."""

_OBSERVABLE_FUNCTIONS = {"ko": {"observable", "observableArray"}}
"""Functions creating a Knockout observable, i.e. a value read and written by calling it, by library."""

_COMPUTED_OBSERVABLE_FUNCTIONS = {"ko": {"computed", "dependentObservable", "pureComputed"}}
"""Functions creating a Knockout computed observable, i.e. a value that a function computes when read, by library."""

_EXTENSION_FUNCTIONS = {
    "Object": {"assign"},
    "_": {"assign", "assignIn", "defaults", "defaultsDeep", "extend", "merge"},
    "$": {"extend"},
    "jQuery": {"extend"},
}
"""Functions that copy the properties of other objects to their first argument, by library global."""

_FUNCTION_CALL_METHODS = {"apply", "call"}
"""Methods of a function that call it, e.g. ``fn.call(thisValue, a)`` and ``fn.apply(thisValue, [a])`` for ``fn(a)``."""


@dataclass(frozen=True)
class SymbolDefinition:
    """Code defining a symbol, i.e. giving it a value.

    Attributes:
        symbol (JSSymbol): The symbol.
        value (object): Value given to the symbol.
        function (Closure | None): Function that runs when the symbol is called
            or read, if any.
        is_writable (bool | None): Whether the value is a Knockout observable
            that can be written by calling it, or ``None`` when the value is
            not known to be an observable.
        comment (str | None): Comment above the code, if any.
        file_path (str): Path of the file containing the code, or the call that ran it.
        line_number (int): Line of the code, or of the call that ran it.

    """

    symbol: JSSymbol
    value: object
    function: Closure | None
    is_writable: bool | None
    comment: str | None
    file_path: str
    line_number: int


def _strip_extend_calls(expression: Node) -> Node:
    """Return an expression without the chained calls that extend a Knockout observable.

    Args:
        expression (Node): Syntax node of the expression.

    Returns:
        Node: ``expression`` without the chained calls that extend an observable,
            e.g. ``ko.computed(...)`` for ``ko.computed(...).extend(...)``.

    """
    # Skip the chained calls that extend the value, e.g. `.extend(...)` in `ko.computed(...).extend(...)`
    call = strip_parentheses(expression)
    while call.type == "call_expression":
        callee = strip_parentheses(required_child(call, "function"))
        if callee.type != "member_expression" or node_text(required_child(callee, "property")) != "extend":
            break
        call = strip_parentheses(required_child(callee, "object"))
    return call


class Interpreter:
    """Abstract interpreter of the JavaScript files of an OctoPrint version, recording the definitions of symbols."""

    def __init__(self, trees: dict[str, Node], registrations: Registrations) -> None:
        """Initialize the interpreter.

        Args:
            trees (dict[str, Node]): Syntax tree of each JavaScript file, by path.
            registrations (Registrations): Client components and viewmodels that
                the files register.

        """
        self._trees = trees
        self._registrations = registrations

        self._additional_viewmodel_names = registrations.additional_viewmodel_names
        """Name of each viewmodel by its other names, e.g. ``filesViewModel`` for ``gcodeFilesViewModel``."""

        self._static_functions = self._find_static_functions()
        """Functions assigned to a member of a class, e.g. ``OctoPrintClient.deprecated``, by dotted name."""

        self._member_values: dict[str, object] = {}
        """Last value given to each symbol, by dotted name."""

        self._definitions: list[SymbolDefinition] = []
        """Definitions of the symbols, in the order they were recorded."""

        self._exploration_queue: deque[tuple[Closure, object]] = deque()
        """Functions to explore, i.e. to run once with unknown arguments, and their ``this``."""

        self._explored: set[tuple[str, int, int]] = set()
        """Keys of the functions explored."""

        self._running: list[tuple[str, int, int]] = []
        """Keys of the functions being run, outermost first."""

        self._call_sites: list[tuple[str, int]] = []
        """File and line of the calls being run, outermost first."""

        self._uncertain_since: list[int] = []
        """Number of scopes that existed when each piece of uncertain code being run began, outermost first."""

        self._exploring: tuple[str, int, int] | None = None
        """Key of the function being explored, if any."""

        self._called: set[tuple[str, int, int]] = set()
        """Keys of the functions called by the code."""

        self._constructed: dict[tuple[str, int, int], JSSymbol] = {}
        """Symbol that each constructor run so far constructs, by key of the constructor."""

        self._unknown_members: list[tuple[JSSymbol, tuple[str, int, int] | None]] = []
        """Symbols given a member of unknown name, each with the key of the function being explored then, if any."""

    def _find_static_functions(self) -> dict[str, Closure]:
        """Find the functions assigned to a member of a class, e.g. ``OctoPrintClient.deprecated = function ...``."""
        functions = {}
        for file_path, tree in self._trees.items():
            scope = Scope(None, UNKNOWN, file_path)
            for node in walk(tree):
                # Skip if the node is not an assignment
                if node.type != "assignment_expression":
                    continue

                # Add a function assigned to `Name.member`, taking a name starting with an uppercase letter as a class
                value = strip_parentheses(required_child(node, "right"))
                match member_path(required_child(node, "left")):
                    case [class_name, member] if class_name[:1].isupper() and is_function(value):
                        functions[f"{class_name}.{member}"] = Closure(value, scope)
        return functions

    # -- Statements ---------------------------------------------------------

    def run(self) -> list[SymbolDefinition]:
        """Run the code of the files.

        Returns:
            list[SymbolDefinition]: Definitions of the symbols, in the order they ran.

        """
        for file_path, tree in self._trees.items():
            # Run the statements of the file
            self.run_statements(non_comment_children(tree), Scope(None, UNKNOWN, file_path))

            # Explore the functions queued meanwhile, each only once, as code that is not always executed
            while self._exploration_queue:
                function, this = self._exploration_queue.popleft()
                if function.key not in self._explored:
                    self._explored.add(function.key)
                    self._exploring = function.key
                    with self.uncertain_code():
                        self._run_function(function, None, this, None)
                    self._exploring = None

        # Return a copy, as code run later may record other definitions
        return list(self._definitions)

    @contextmanager
    def uncertain_code(self) -> Generator[None]:
        """Consider the code run in a ``with`` block as code that is not always executed, e.g. a branch of an ``if``.

        A variable or property that such code assigns may then hold either its
        previous value or the new one.
        """
        # Remember how many scopes exist, to recognize the variables created before this code
        self._uncertain_since.append(Scope.created)
        try:
            yield
        finally:
            self._uncertain_since.pop()

    def run_statements(self, statements: list[Node], scope: Scope, returned: list[object] | None = None) -> bool:
        """Run statements.

        Args:
            statements (list[Node]): Syntax nodes of the statements.
            scope (Scope): Scope of the statements.
            returned (list[object] | None): List to which each value that
                ``statements`` may return is added, or ``None`` to ignore them.

        Returns:
            bool: Whether ``statements`` certainly return, in which case the code
                after them doesn't run.

        """
        returned = [] if returned is None else returned

        # Declare the functions first, as they are visible to the whole block
        for statement in statements:
            if statement.type == "function_declaration":
                scope.declare(node_text(required_child(statement, "name")), Closure(statement, scope))

        # Run the statements in order
        for statement in statements:
            kind = statement.type
            if kind == "expression_statement":
                # Run the expression, e.g. an assignment or a call
                for expression in non_comment_children(statement):
                    self._run_expression(expression, scope, statement)
            elif is_variable_declaration(statement):
                # Declare each variable, then construct or explore the function it holds, if any
                for declarator in non_comment_children(statement):
                    name = declarator.child_by_field_name("name")
                    if declarator.type == "variable_declarator" and name is not None and name.type == "identifier":
                        value = self.evaluate(declarator.child_by_field_name("value"), scope)
                        scope.declare(node_text(name), value)
                        self._construct_or_explore(node_text(name), value, scope)
            elif kind == "function_declaration":
                # Construct or explore the function, already declared above
                name = node_text(required_child(statement, "name"))
                self._construct_or_explore(name, scope.lookup(name), scope)
            elif kind == "return_statement":
                # Add the value returned, and stop
                returned.append(self.evaluate(returned_expression(statement), scope))
                return True
            elif self._run_nested_statements(statement, scope, returned):
                # Stop if the nested statements certainly return, e.g. the branch that an `if` certainly takes
                return True
        return False

    def _run_nested_statements(self, statement: Node, scope: Scope, returned: list[object]) -> bool:
        """Run the statements nested in a compound statement, e.g. the branches of an ``if``.

        Args:
            statement (Node): Syntax node of the compound statement.
            scope (Scope): Scope of the statement.
            returned (list[object]): List to which each value that the nested
                statements may return is added.

        Returns:
            bool: Whether the nested statements certainly return.

        """
        # Run the nested statements that certainly run, e.g. the branch that an `if` certainly takes
        blocks, certain = self.reachable_blocks(statement, scope)
        if certain:
            return any(
                self.run_statements(block, Scope(scope, scope.this, scope.file_path), returned) for block in blocks
            )

        # Otherwise, run the blocks as code that is not always executed, so they don't certainly return
        with self.uncertain_code():
            for block in blocks:
                self.run_statements(block, Scope(scope, scope.this, scope.file_path), returned)
        return False

    def reachable_blocks(self, statement: Node, scope: Scope) -> tuple[list[list[Node]], bool]:
        """Return the nested blocks of a compound statement that may run, e.g. the branches that an ``if`` may take.

        Args:
            statement (Node): Syntax node of the compound statement.
            scope (Scope): Scope of the statement.

        Returns:
            tuple[list[list[Node]], bool]: Statements of each block of ``statement``
                that may run, and whether those blocks certainly run, e.g. the
                branch of an ``if`` whose condition is known.

        """
        # Return all the blocks of any statement other than an `if`, none of which certainly runs
        if statement.type != "if_statement":
            return nested_statements(statement), False

        # Take the branches that the condition doesn't exclude
        truth = truthiness(self.evaluate(statement.child_by_field_name("condition"), scope))
        consequence = statement.child_by_field_name("consequence")
        alternative = statement.child_by_field_name("alternative")
        blocks = [
            branch_statements(branch)
            for branch, taken in ((consequence, truth is not False), (alternative, truth is not True))
            if branch is not None and taken
        ]
        return blocks, truth is not None

    def _run_expression(self, expression: Node, scope: Scope, statement: Node | None) -> None:
        """Run an expression, e.g. an assignment or a call."""
        expression = strip_parentheses(expression)
        if is_assignment(expression):
            # Run the assignment, e.g. `a = 1`
            self._assign(expression, scope, statement)
        elif expression.type == "sequence_expression":
            # Run each expression of the sequence, e.g. `a = 1, b = 2`
            for child in non_comment_children(expression):
                self._run_expression(child, scope, None)
        else:
            # Evaluate any other expression
            self.evaluate(expression, scope)

    # -- Expressions --------------------------------------------------------

    def evaluate(self, node: Node | None, scope: Scope) -> object:
        """Evaluate an expression.

        Args:
            node (Node | None): Syntax node of the expression, or ``None`` for a
                missing one, e.g. the value of a declaration without one.
            scope (Scope): Scope of the expression.

        Returns:
            object: Value of the expression.

        """
        # Evaluate a missing expression
        if node is None:
            return UNDEFINED

        # Evaluate literals
        node = strip_parentheses(node)
        kind = node.type
        if is_string(node):
            return self._evaluate_string(node, scope)
        if kind == "number":
            return int(node_text(node)) if node_text(node).isdecimal() else UNKNOWN
        if kind in {"true", "false"}:
            return kind == "true"
        if kind in {"null", "undefined"}:
            return UNDEFINED
        if is_function(node):
            return Closure(node, scope)
        if kind == "object":
            return ObjectLiteral(node, scope)

        # Evaluate names and members
        if kind == "this":
            return scope.this
        if kind in {"identifier", "shorthand_property_identifier"}:
            return self._evaluate_name(node_text(node), scope)
        if is_member_access(node):
            owner = self.evaluate(node.child_by_field_name("object"), scope)
            return self._member(owner, self._member_name(node, scope))

        # Evaluate operations
        if kind == "unary_expression" and node_text(required_child(node, "operator")) == "!":
            truth = truthiness(self.evaluate(node.child_by_field_name("argument"), scope))
            return UNKNOWN if truth is None else not truth
        if kind == "binary_expression":
            operator = node_text(required_child(node, "operator"))
            return self._evaluate_binary(operator, required_child(node, "left"), required_child(node, "right"), scope)
        if kind == "ternary_expression":
            truth = truthiness(self.evaluate(node.child_by_field_name("condition"), scope))
            if truth is None:
                return UNKNOWN
            return self.evaluate(node.child_by_field_name("consequence" if truth else "alternative"), scope)

        # Evaluate calls and assignments
        if kind == "call_expression":
            return self._evaluate_call(node, scope)
        if is_assignment(node):
            return self._assign(node, scope, None)

        # Leave any other expression unknown
        return UNKNOWN

    def _evaluate_string(self, node: Node, scope: Scope) -> object:
        """Evaluate a string or template literal."""
        parts = []
        for child in node.named_children:
            # Get the value of the part, either a `${...}` substitution or literal text
            if child.type == "template_substitution":
                values = non_comment_children(child)
                value = self.evaluate(values[0], scope) if values else UNKNOWN
            else:
                value = string_part_value(child)

            # Give up if the part is not a known string
            if not isinstance(value, str):
                return UNKNOWN
            parts.append(value)
        return "".join(parts)

    def _evaluate_name(self, name: str, scope: Scope) -> object:
        """Evaluate a name."""
        # Look for the JavaScript client or its classes first, as a scope can't tell them from other names
        component = self._registrations.components.get((scope.file_path, name))
        if component is not None:
            return ClientClass(name, component)
        if name == OCTOPRINT_CLIENT_CLASS:
            return ClientClass(name, OCTOPRINT_CLIENT)
        if name == OCTOPRINT_CLIENT.root:
            return OCTOPRINT_CLIENT

        # Look for a name declared in the scope
        value = scope.lookup(name)
        if value is not None:
            return value

        # Leave any other name unknown, e.g. a global of the browser
        return UNKNOWN

    def _evaluate_binary(self, operator: str, left_node: Node, right_node: Node, scope: Scope) -> object:
        """Evaluate a binary operation, e.g. a string concatenation, a comparison or a logical operation."""
        # Evaluate a logical operation
        left = self.evaluate(left_node, scope)
        if operator in {"||", "&&", "??"}:
            # Check whether the operation keeps its left operand: `||` if truthy, `&&` if falsy, `??` if defined
            if operator == "??":
                is_known = left is not UNKNOWN and len(alternatives(left)) == 1
                keeps_left = left is not UNDEFINED if is_known else None
            else:
                truth = truthiness(left)
                keeps_left = None if truth is None else truth is (operator == "||")

            # Return the value of that operand, if it is known which one
            if keeps_left is None:
                return UNKNOWN
            return left if keeps_left else self.evaluate(right_node, scope)

        # Concatenate strings
        right = self.evaluate(right_node, scope)
        if operator == "+" and isinstance(left, str) and isinstance(right, str):
            return left + right

        # Compare known values
        comparable = all(isinstance(value, (str, bool, int)) or value is UNDEFINED for value in (left, right))
        if operator in {"==", "==="} and comparable:
            return left == right
        if operator in {"!=", "!=="} and comparable:
            return left != right

        # Leave any other operation unknown
        return UNKNOWN

    # -- Function calls -----------------------------------------------------

    def _evaluate_call(self, node: Node, scope: Scope) -> object:
        """Evaluate a call.

        Args:
            node (Node): Syntax node of the call.
            scope (Scope): Scope of the call.

        Returns:
            object: Value the call returns.

        """
        # Run the calls to `Object.defineProperty` and to iteration functions, e.g. `_.each`
        match callee_path(node), call_arguments(node):
            case ["Object", "defineProperty"], [target, name, descriptor]:
                self._define_property(target, name, descriptor, scope, node)
                return UNKNOWN
            case [library, method], [collection, callback] if method in _ITERATION_FUNCTIONS.get(library, ()):
                self._run_iteration(library, collection, callback, scope)
                return UNKNOWN
            case [library, method], [target, *sources] if method in _EXTENSION_FUNCTIONS.get(library, ()):
                return self._run_extension(target, sources, scope)

        # Run the function if it has no parameters, or if some argument is known
        called, this, values = self.resolve_call(node, scope)
        function = self._held_value(called)
        if (
            isinstance(function, Closure)
            and values is not None
            and (not parameter_names(function.node) or any(value is not UNKNOWN for value in values))
        ):
            return self._run_function(function, values, this, (scope.file_path, line_number(node)))

        # Otherwise, only explore the function and those passed to it
        for value in [function, *(values or [])]:
            if isinstance(value, Closure):
                self._queue_exploration(value, UNKNOWN)
        return UNKNOWN

    def resolve_call(self, call: Node, scope: Scope) -> tuple[object, object, list[object] | None]:
        """Evaluate the function that a call calls, its ``this`` and its arguments.

        Args:
            call (Node): Syntax node of the call.
            scope (Scope): Scope of the call.

        Returns:
            tuple[object, object, list[object] | None]: Value called, value of
                ``this`` in the call, and values of the arguments, or ``None`` if
                not even their number is known, e.g. for ``fn.apply(this, getArgs())``.

        """
        # Evaluate a function called directly, not as a method of an object, e.g. `foo(a)`
        callee = strip_parentheses(required_child(call, "function"))
        nodes = call_arguments(call)
        if not is_member_access(callee):
            return self.evaluate(callee, scope), UNKNOWN, [self.evaluate(node, scope) for node in nodes]

        # Evaluate a method called on an object, e.g. `foo.bar(a)`
        owner = self.evaluate(callee.child_by_field_name("object"), scope)
        name = self._member_name(callee, scope)
        values = [self.evaluate(node, scope) for node in nodes]
        if not isinstance(owner, (Closure, JSSymbol)) or name not in _FUNCTION_CALL_METHODS:
            return self._member(owner, name), owner, values

        # Take the `this` and the arguments passed through `call` or `apply`, e.g. `fn.apply(this, [a])`
        this = values[0] if values else UNDEFINED
        array = strip_parentheses(nodes[1]) if len(nodes) > 1 else None
        arguments: list[object] | None = None
        if name == "call":
            # Take the arguments listed after `this`, e.g. `fn.call(this, a, b)`
            arguments = values[1:]
        elif array is None:
            # Take no arguments if `apply` is given no array
            arguments = []
        elif isinstance(values[1], Arguments):
            # Take the arguments of the calling function, e.g. `fn.apply(this, arguments)`
            arguments = list(values[1].values)
        elif array.type == "array":
            # Take the items of an array literal, e.g. `fn.apply(this, [a, b])`
            arguments = [self.evaluate(item, scope) for item in non_comment_children(array)]
        return owner, this, arguments

    def _run_iteration(self, library: str, collection: Node, callback: Node, scope: Scope) -> None:
        """Run an iteration call such as ``_.each(object, callback)``, which calls ``callback`` on each property."""
        # Skip if the callback is unknown
        properties = self._held_value(self.evaluate(collection, scope))
        function = self._held_value(self.evaluate(callback, scope))
        if not isinstance(function, Closure):
            return

        # If the properties are unknown, only explore the callback
        if not isinstance(properties, ObjectLiteral) or properties.has_unknown_properties:
            self._queue_exploration(function, UNKNOWN)
            return

        # Run the callback on each property: Lodash (`_`) passes the value first, jQuery the key
        for key in dict.fromkeys([*object_properties(properties.node), *properties.assigned]):
            value = self._property(properties, key)
            self._run_function(function, [value, key] if library == "_" else [key, value], UNKNOWN, None)

    def _run_function(
        self,
        function: Closure,
        arguments: list[object] | None,
        this: object,
        call_site: tuple[str, int] | None,
    ) -> object:
        """Run a function.

        Args:
            function (Closure): The function.
            arguments (list[object] | None): Values of its arguments, or ``None``
                if not even their number is known.
            this (object): Value of ``this`` in the call, ignored if ``function`` is an arrow function.
            call_site (tuple[str, int] | None): File and line of the call, if any.

        Returns:
            object: Value the function returns.

        """
        # Skip if the call is recursive or nested too deeply
        if len(self._running) >= MAX_CALL_DEPTH or function.key in self._running:
            return UNKNOWN

        # Keep track of the call while it runs
        scope = function.call_scope(this, arguments)
        self._running.append(function.key)
        if arguments is not None:
            self._called.add(function.key)
        if call_site is not None:
            self._call_sites.append(call_site)

        try:
            # Evaluate the body if it is a single expression, e.g. `() => foo()`
            expression = expression_body(function.node)
            if expression is not None:
                return self.evaluate(expression, scope)

            # Run the statements of the body, adding `undefined` to the returned values unless a `return` is certain
            returned: list[object] = []
            if not self.run_statements(body_statements(function.node), scope, returned):
                returned.append(UNDEFINED)
            return one_of(returned)
        finally:
            # Forget the call once it is over
            self._running.pop()
            if call_site is not None:
                self._call_sites.pop()

    def _construct_or_explore(self, name: str, value: object, scope: Scope) -> None:
        """Run a declared function if it is the constructor of a viewmodel or client component, or else explore it."""
        # Skip if the value is not a function
        if not isinstance(value, Closure):
            return

        # Get the symbol the function constructs, and the arguments OctoPrint passes to it
        viewmodel = self._registrations.viewmodels.get((scope.file_path, name))
        component = self._registrations.components.get((scope.file_path, name))
        arguments: list[object]
        if viewmodel is not None:
            instance = JSSymbol(JSRootKind.VIEWMODEL, viewmodel.name)
            arguments = [ViewmodelDependencies(viewmodel.dependencies)]
        elif component is not None:
            # Pass the creating component to a component that another one creates, and the client to the others
            is_created = component.parent in self._registrations.components.values()
            instance = component
            arguments = [component.parent if is_created else OCTOPRINT_CLIENT]
        else:
            # Only explore a function that is not a registered constructor
            self._queue_exploration(value, UNKNOWN)
            return

        # Record the definition of a client component, which no assignment in the code makes
        if instance.path:
            self._record_definition(instance, UNKNOWN, None, None, value.node, scope)

        # Run the constructor, with the symbol as `this`
        self._constructed[value.key] = instance
        self._run_function(value, arguments, instance, None)

    def _queue_exploration(self, function: Closure, this: object) -> None:
        """Queue a function to explore, to find the symbols it defines."""
        self._exploration_queue.append((function, this))

    # -- Members ------------------------------------------------------------

    def _member_name(self, node: Node, scope: Scope) -> str | None:
        """Return the member name in a member access, e.g. ``bar`` in ``foo.bar``, or ``None`` if unknown."""
        # Get the name in a member access, e.g. `foo.bar`
        if node.type == "member_expression":
            name = node.child_by_field_name("property")
            return node_text(name) if name is not None and name.type == "property_identifier" else None

        # Evaluate the name in a subscript, e.g. `foo["bar"]` or `foo[0]`
        index = self.evaluate(node.child_by_field_name("index"), scope)
        return str(index) if isinstance(index, (str, int)) and not isinstance(index, bool) else None

    def _member(self, value: object, name: str | None) -> object:
        """Return a member of a value.

        Args:
            value (object): The value.
            name (str | None): Name of the member, or ``None`` if unknown.

        Returns:
            object: Member ``name`` of ``value``.

        """
        # Skip if the name is unknown
        if name is None:
            return UNKNOWN

        # Get a member of a symbol, or the symbol itself for its `apply` and `call`, which only call it
        if isinstance(value, JSSymbol):
            return value if name in _FUNCTION_CALL_METHODS else self._resolve_alias(value.member(name))

        # Get the prototype or a static function of a class of the JavaScript client
        if isinstance(value, ClientClass):
            if name == "prototype":
                return value.instance
            return self._static_functions.get(f"{value.name}.{name}", UNKNOWN)

        # Get a dependency of a viewmodel, by position or by name
        if isinstance(value, ViewmodelDependencies):
            index = int(name) if name.isdigit() else None
            dependency = name if index is None else value.names[index] if index < len(value.names) else None

            # Take another name of a viewmodel as the viewmodel itself, e.g. `gcodeFilesViewModel`
            dependency = self._additional_viewmodel_names.get(dependency or "", dependency)
            return JSSymbol(JSRootKind.VIEWMODEL, dependency) if dependency else UNKNOWN

        # Get an argument of a function call, or the number of arguments
        if isinstance(value, Arguments):
            if name == "length":
                return len(value.values)
            return value.values[int(name)] if name.isdigit() and int(name) < len(value.values) else UNKNOWN

        # Get a property of an object literal
        if isinstance(value, ObjectLiteral):
            return self._property(value, name)

        # Return the function itself for its `apply` or `call`, which only call it
        if isinstance(value, Closure) and name in _FUNCTION_CALL_METHODS:
            return value

        # Get the prototype of a constructor, i.e. the symbol it constructs
        if isinstance(value, Closure) and name == "prototype":
            return self._constructed.get(value.key, UNKNOWN)

        # Leave any other member unknown
        return UNKNOWN

    def _property(self, literal: ObjectLiteral, name: str) -> object:
        """Return a property of an object literal."""
        # Get the value given to the property after the creation of the object, if any
        if name in literal.assigned:
            return literal.assigned[name]

        # Leave the property unknown if an assignment to an unknown name may have changed it
        if literal.has_unknown_properties:
            return UNKNOWN

        # Evaluate the property as written in the literal, or return `undefined` if the literal doesn't have it
        node = object_properties(literal.node).get(name)
        return self.evaluate(node, literal.scope) if node is not None else UNDEFINED

    # -- Assignments --------------------------------------------------------

    def _assign(self, node: Node, scope: Scope, statement: Node | None) -> object:
        """Run an assignment, recording it when it defines a symbol.

        Args:
            node (Node): Syntax node of the assignment, e.g. ``a = 1``, ``a += 1``
                or ``a++``.
            scope (Scope): Scope of the assignment.
            statement (Node | None): Statement that consists only of the assignment, if any.

        Returns:
            object: Value assigned.

        """
        # Assign the value to a symbol, e.g. `self.foo = ...`
        is_update = node.type == "update_expression"
        left = strip_parentheses(required_child(node, "argument" if is_update else "left"))
        right, operator = node.child_by_field_name("right"), node.child_by_field_name("operator")
        target: object = UNKNOWN
        name: str | None = None
        if is_member_access(left):
            target = self.evaluate(left.child_by_field_name("object"), scope)
            name = self._member_name(left, scope)

            # Take a static member of the class of the JavaScript client as a member of that global
            if isinstance(target, ClientClass) and target.instance == OCTOPRINT_CLIENT and name != "prototype":
                target = OCTOPRINT_CLIENT_CLASS_SYMBOL
            if isinstance(target, JSSymbol) and name is None:
                self._record_unknown_member(target)
            if isinstance(target, JSSymbol) and name is not None and right is not None and operator is None:
                return self._assign_member(target.member(name), right, scope, statement)

        # Evaluate the value, unknown for `foo++` and depending on the current one for `foo += ...`
        if right is None:
            value = UNKNOWN
        elif operator is None:
            value = self.evaluate(right, scope)
        else:
            value = self._evaluate_binary(node_text(operator).removesuffix("="), left, right, scope)

        # Assign the value to a property of an object literal, or to a variable, e.g. `foo = ...`
        if isinstance(target, ObjectLiteral):
            self._assign_property(target, name, value)
        elif left.type == "identifier":
            self._assign_variable(node_text(left), value, scope)
        return value

    def _assign_variable(self, name: str, value: object, scope: Scope) -> None:
        """Assign a value to a variable visible from a scope."""
        owner = scope.declaring_scope(name)
        owner.declare(name, self._assigned_value(owner.names.get(name, value), value, owner))

    def _assign_property(self, literal: ObjectLiteral, name: str | None, value: object) -> None:
        """Assign a value to a property of an object literal."""
        # If the name is unknown, forget the values of all properties, as the assignment may have changed any of them
        if name is None:
            literal.assigned.clear()
            literal.has_unknown_properties = True
            return

        literal.assigned[name] = self._assigned_value(self._property(literal, name), value, literal.scope)

    def _assigned_value(self, current: object, value: object, creator: Scope) -> object:
        """Return the value that a variable or a property holds once it is assigned a value.

        Args:
            current (object): Value the variable or property holds.
            value (object): Value assigned to the variable or property.
            creator (Scope): Scope that created the variable, or the object
                having the property.

        Returns:
            object: Value that the variable or property may hold after the
                assignment.

        """
        # Check whether the variable, or the object of the property, predates the uncertain code being run
        may_not_run = bool(self._uncertain_since) and creator.serial < self._uncertain_since[-1]

        # Keep both values if so, as the assignment is not always executed
        return one_of([current, value]) if may_not_run else value

    # -- Symbols ------------------------------------------------------------

    def _assign_member(self, symbol: JSSymbol, right: Node, scope: Scope, statement: Node | None) -> object:
        """Run the assignment of a value to a symbol, recording the definitions it makes."""
        # Check whether the value is an object built by an immediately invoked function, e.g.
        # `access.users = (function () { var self = {}; ...; return self; })()`
        function = invoked_function(right)
        name = returned_variable(function) if function is not None else None
        value = declared_value(function, name) if function is not None and name is not None else None
        if function is not None and name is not None and value is not None and value.type == "object":
            # Declare the returned variable, e.g. `self`, as the symbol
            function_scope = Scope(scope, UNKNOWN, scope.file_path)
            function_scope.declare(name, symbol)

            # Give the symbol the object that the variable is declared with, recording its definition
            properties = ObjectLiteral(value, function_scope)
            self._member_values[symbol.ref] = properties
            self._record_definition(symbol, properties, None, leading_comment(statement), right, scope)
            self._assign_members(symbol, properties)

            # Run the function without the declaration of that variable, which would replace the symbol by a new object
            declaration = required_child(function, "body").child_with_descendant(value)
            statements = [statement for statement in body_statements(function) if statement != declaration]
            self.run_statements(statements, function_scope)
            return symbol

        # Give the value to the symbol, and record a definition for each value it may be
        value = self.evaluate(right, scope)
        self._member_values[symbol.ref] = value
        comment = leading_comment(statement)
        reader, is_writable = self._observable_access(right, scope)
        for alternative in alternatives(value):
            function = alternative if isinstance(alternative, Closure) else reader
            self._record_definition(symbol, alternative, function, comment, right, scope, is_writable=is_writable)

            # Explore a function as a method of the symbol's owner, or as a class if its name is capitalized
            if isinstance(alternative, Closure):
                self._queue_exploration(alternative, UNKNOWN if symbol.path[-1][:1].isupper() else symbol.parent)

            # If the value is an object literal, give its properties to the symbol
            if isinstance(alternative, ObjectLiteral):
                is_written_here = strip_parentheses(right) == alternative.node
                self._assign_members(symbol, alternative if is_written_here else None)
        return value

    def _assign_members(self, symbol: JSSymbol, properties: ObjectLiteral | None) -> None:
        """Give a symbol the properties of an object, recording the definitions of its members.

        Args:
            symbol (JSSymbol): The symbol.
            properties (ObjectLiteral | None): Object literal whose properties
                ``symbol`` is given, or ``None`` for an object whose properties
                are unknown.

        """
        # Give the symbol some members of unknown name, unless the names of all the properties are known
        names = object_properties(properties.node) if properties is not None else {}
        is_known = properties is not None and not properties.assigned and not properties.has_unknown_properties
        if properties is None or not is_known or len(names) != len(non_comment_children(properties.node)):
            self._record_unknown_member(symbol)
            return

        # Give the symbol a member for each property
        for name, value in names.items():
            self._assign_member(symbol.member(name), value, properties.scope, None)

    def _define_property(self, target: Node, name: Node, descriptor: Node, scope: Scope, node: Node) -> None:
        """Run a call to ``Object.defineProperty``, recording the member it defines."""
        # Skip unless the object is a symbol, the name is a known string and the descriptor is an object literal
        owner = self.evaluate(target, scope)
        member = self.evaluate(name, scope)
        options = self._held_value(self.evaluate(descriptor, scope))
        if isinstance(owner, JSSymbol) and not isinstance(member, str):
            self._record_unknown_member(owner)
        if not isinstance(owner, JSSymbol) or not isinstance(member, str) or not isinstance(options, ObjectLiteral):
            return

        # Record the definition, with the getter as the function run when the property is read
        getter = self._member(options, "get")
        function = getter if isinstance(getter, Closure) else None
        self._record_definition(owner.member(member), UNKNOWN, function, None, node, scope)

    def _run_extension(self, target: Node, sources: list[Node], scope: Scope) -> object:
        """Run a call that copies the properties of objects to its first argument, e.g. ``Object.assign(self, {})``."""
        # Skip the flag that jQuery takes before the object extended, e.g. `$.extend(true, self, {...})`
        owner = self.evaluate(target, scope)
        if isinstance(owner, bool) and sources:
            owner, sources = self.evaluate(sources[0], scope), sources[1:]

        # Give the object extended the properties of the other objects, if it is a symbol
        for source in sources:
            properties = self._held_value(self.evaluate(source, scope))
            if isinstance(owner, JSSymbol):
                self._assign_members(owner, properties if isinstance(properties, ObjectLiteral) else None)
        return owner

    def _observable_access(self, right: Node, scope: Scope) -> tuple[Closure | None, bool | None]:
        """Return how the Knockout observable that an expression creates is read and written.

        Args:
            right (Node): Syntax node of the expression.
            scope (Scope): Scope of the expression.

        Returns:
            tuple[Closure | None, bool | None]: Function that runs when the
                observable is read, if any, and whether a value can be written to
                the observable by calling it, e.g. not to a computed observable
                that only reads, or ``None`` when ``right`` is not known to
                create an observable.

        """
        call = _strip_extend_calls(right)
        path = callee_path(call)
        arguments = call_arguments(call)
        if path is None:
            return None, None

        # Take a plain observable as writable, e.g. `ko.observable(1)`
        if path[-1] in _OBSERVABLE_FUNCTIONS.get(path[0], ()):
            return None, True

        # Skip unless the call creates a Knockout computed observable, e.g. `ko.pureComputed(...)`
        if path[-1] not in _COMPUTED_OBSERVABLE_FUNCTIONS.get(path[0], ()) or not arguments:
            return None, None

        # Take a function passed as the argument itself as what computes the observable, which can't be written then
        options = self.evaluate(arguments[0], scope)
        if isinstance(options, Closure):
            return options, False
        if not isinstance(options, ObjectLiteral):
            return None, None

        # Get the function that computes the observable from the `read` property, and check for one to write it
        reader = self._member(options, "read")
        return reader if isinstance(reader, Closure) else None, self._member(options, "write") is not UNDEFINED

    def _record_definition(
        self,
        symbol: JSSymbol,
        value: object,
        function: Closure | None,
        comment: str | None,
        node: Node,
        scope: Scope,
        *,
        is_writable: bool | None = None,
    ) -> None:
        """Record the definition of a symbol."""
        # Take the position of the outermost call being run, if any, rather than the position of the code itself
        file_path, line = self._call_sites[0] if self._call_sites else (scope.file_path, line_number(node))
        self._definitions.append(SymbolDefinition(symbol, value, function, is_writable, comment, file_path, line))

    def _record_unknown_member(self, symbol: JSSymbol) -> None:
        """Record that a symbol is given a member of unknown name, e.g. by ``self[key] = ...``."""
        self._unknown_members.append((symbol, self._exploring))

    def _resolve_alias(self, symbol: JSSymbol) -> JSSymbol:
        """Return a symbol, or the symbol it is an alias of."""
        # Follow the aliases, unless they are circular
        seen = {symbol.ref}
        value = self._member_values.get(symbol.ref)
        while isinstance(value, JSSymbol) and value.ref not in seen:
            symbol = value
            seen.add(symbol.ref)
            value = self._member_values.get(symbol.ref)
        return symbol

    def _held_value(self, value: object) -> object:
        """Return the value a symbol holds.

        Args:
            value (object): The symbol, or any other value.

        Returns:
            object: Value that the symbol holds, when it can be used in its place,
                e.g. a function, or else ``value`` itself.

        """
        if isinstance(value, JSSymbol):
            held = self._member_values.get(value.ref)
            if isinstance(held, (Closure, ObjectLiteral)):
                return held
        return value

    def has_unknown_members(self, symbol: JSSymbol) -> bool:
        """Return whether a symbol may have members other than those that the code of the files defines by name.

        Args:
            symbol (JSSymbol): The symbol.

        Returns:
            bool: Whether ``symbol`` may have members that the code doesn't define
                by name, e.g. an object received from the server, or one whose
                constructor could not be run.

        """
        # Check for a member of unknown name, unless given by a function that the code also calls
        for owner, explored in self._unknown_members:
            if owner == symbol and (explored is None or explored not in self._called):
                return True

        # Check whether the constructor of a viewmodel or of a client component was run
        viewmodels = {viewmodel.name for viewmodel in self._registrations.viewmodels.values()}
        is_viewmodel = symbol.root_kind is JSRootKind.VIEWMODEL and not symbol.path and symbol.root in viewmodels
        if is_viewmodel or symbol in self._registrations.components.values():
            return symbol not in self._constructed.values()

        # Take the JavaScript client and its class as having only the members defined by name
        if not symbol.path:
            return False

        # Rule out any other symbol that holds a function, a symbol, a plain value or an object literal
        value = self._member_values.get(symbol.ref, UNKNOWN)
        known = (Closure, JSSymbol, ObjectLiteral, str, bool, int)
        return not all(isinstance(held, known) for held in alternatives(value))

    def is_defined(self, symbol: JSSymbol) -> bool:
        """Return whether the code of the files defines a symbol.

        Args:
            symbol (JSSymbol): The symbol.

        Returns:
            bool: Whether ``symbol`` is a member that OctoPrint defines, e.g. as a
                function.

        """
        # Skip the JavaScript client and the viewmodels themselves
        if not symbol.path:
            return False

        # Check whether the symbol itself is given a value
        if symbol.ref in self._member_values:
            return True

        # Find the closest containing symbol that was given a value: its members are considered defined,
        # unless that value is a function or another symbol
        for size in range(len(symbol.path) - 1, 0, -1):
            held = self._member_values.get(JSSymbol(symbol.root_kind, symbol.root, symbol.path[:size]).ref)
            if held is not None:
                return not isinstance(held, (Closure, JSSymbol))
        return False
