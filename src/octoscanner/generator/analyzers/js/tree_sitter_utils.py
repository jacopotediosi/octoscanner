"""Helpers for JavaScript syntax trees."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import tree_sitter_javascript
from tree_sitter import Language, Node, Parser

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

_PARSER = Parser(Language(tree_sitter_javascript.language()))
"""Parser of JavaScript source code."""

_THIRD_PARTY_DIRECTORIES = {"lib"}
"""Names of the OctoPrint directories holding third-party JavaScript code."""


def parse_js(source: str) -> Node:
    """Parse JavaScript source code.

    Args:
        source (str): JavaScript source code.

    Returns:
        Node: Root node of the syntax tree of ``source``.

    Examples:
        >>> parse_js("var a = 1;").type
        'program'

    """
    return _PARSER.parse(source.encode()).root_node


def parse_js_file(path: Path) -> Node:
    """Parse a JavaScript file.

    Args:
        path (Path): Path to the JavaScript file.

    Returns:
        Node: Root node of the syntax tree of the file.

    Examples:
        >>> from pathlib import Path
        >>> parse_js_file(Path("octoprint_src/2.0.0/src/octoprint/static/js/app/client/base.js")).type
        'program'

    """
    return parse_js(path.read_text(encoding="utf-8"))


def octoprint_js_trees(source_dir: Path) -> dict[str, Node]:
    """Return the syntax trees of OctoPrint's own JavaScript files in an OctoPrint source tree.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        dict[str, Node]: Syntax tree of each JavaScript file of OctoPrint and of
            its bundled plugins, by path relative to the OctoPrint package, sorted
            by path. Third-party libraries and minified files are left out.

    Examples:
        >>> from pathlib import Path
        >>> list(octoprint_js_trees(Path("octoprint_src/2.0.0")))[:2]
        ['plugins/achievements/static/clientjs/achievements.js', 'plugins/achievements/static/js/achievements.js']

    """
    # Get the JavaScript files, skipping the minified ones and those under a third-party directory
    package_dir = source_dir / "src" / "octoprint"
    paths = sorted(
        path
        for path in package_dir.rglob("*.js")
        if not path.name.endswith(".min.js")
        and _THIRD_PARTY_DIRECTORIES.isdisjoint(path.relative_to(package_dir).parts[:-1])
    )
    return {str(path.relative_to(package_dir)): parse_js_file(path) for path in paths}


# ---------------------------------------------------------------------------
# Node helpers
# ---------------------------------------------------------------------------


def walk(node: Node) -> Iterator[Node]:
    """Iterate over a syntax node and all its descendants, in source order.

    Args:
        node (Node): Syntax node.

    Yields:
        Node: ``node``, then each of its descendants.

    Examples:
        >>> [n.type for n in walk(parse_js("a.b;"))][:4]
        ['program', 'expression_statement', 'member_expression', 'identifier']

    """
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def required_child(node: Node, field: str) -> Node:
    """Return the child of a syntax node in a field that the node always has, e.g. the ``left`` of an assignment.

    Args:
        node (Node): Syntax node, e.g. an assignment.
        field (str): Name of the field, e.g. ``"left"``.

    Returns:
        Node: Child of ``node`` in ``field``.

    Raises:
        ValueError: If ``node`` has no child in ``field``, e.g. in code that doesn't parse.

    Examples:
        >>> node_text(required_child(parse_js("a = b").named_children[0].named_children[0], "left"))
        'a'

    """
    child = node.child_by_field_name(field)
    if child is None:
        msg = f"Syntax node `{node_text(node)}` ({node.type}) has no {field!r} field. Manual intervention required."
        raise ValueError(msg)
    return child


def node_text(node: Node) -> str:
    """Return the source code of a syntax node.

    Args:
        node (Node): Syntax node.

    Returns:
        str: Source code of ``node``.

    Examples:
        >>> node_text(parse_js("a.b;").named_children[0])
        'a.b;'

    """
    return (node.text or b"").decode()


def line_number(node: Node) -> int:
    r"""Return the line number of a syntax node.

    Args:
        node (Node): Syntax node.

    Returns:
        int: One-based number of the line where ``node`` starts.

    Examples:
        >>> line_number(parse_js("a;\nb;").named_children[1])
        2

    """
    return node.start_point.row + 1


def non_comment_children(node: Node) -> list[Node]:
    r"""Return the named children of a syntax node, without comments.

    Args:
        node (Node): Syntax node.

    Returns:
        list[Node]: Named children of ``node`` that are not comments, in order.

    Examples:
        >>> [child.type for child in non_comment_children(parse_js("a; // b\nc;"))]
        ['expression_statement', 'expression_statement']

    """
    return [child for child in node.named_children if child.type != "comment"]


# ---------------------------------------------------------------------------
# Expression helpers
# ---------------------------------------------------------------------------

_ASSIGNMENT_NODE_TYPES = {"assignment_expression", "augmented_assignment_expression", "update_expression"}
"""Node types of assignments, e.g. ``a = 1``, ``a += 1`` and ``a++``."""

_MEMBER_ACCESS_NODE_TYPES = {"member_expression", "subscript_expression"}
"""Node types of member accesses, e.g. ``a.b`` and ``a["b"]``."""

_NAME_NODE_TYPES = {"identifier", "property_identifier", "shorthand_property_identifier"}
"""Node types of names, e.g. ``a`` and ``b`` in ``a.b``."""

_VARIABLE_NODE_TYPES = {"identifier", "shorthand_property_identifier"}
"""Node types of the uses of a variable, e.g. ``a`` in ``a.b`` and in ``{a}``."""

IDENTIFIER_PATTERN = r"[A-Za-z_$][\w$]*"
"""Regex pattern matching a JavaScript name, e.g. ``onStartup``."""

_TYPE_CHECK_RE = re.compile(r"^is[A-Z]")
"""Regex matching the names of the functions that check the type of a value, e.g. ``isString``."""

_SWAPPED_COMPARISON_OPERATORS = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}
"""Operator of the same comparison with its operands swapped, e.g. ``>`` for ``<``, as ``2 < a`` is ``a > 2``."""


def is_assignment(node: Node) -> bool:
    """Return whether a syntax node is an assignment, e.g. ``a = 1``, ``a += 1`` or ``a++``.

    Args:
        node (Node): Syntax node.

    Returns:
        bool: Whether ``node`` assigns a value.

    Examples:
        >>> is_assignment(parse_js("a += 1").named_children[0].named_children[0])
        True

    """
    return node.type in _ASSIGNMENT_NODE_TYPES


def is_member_access(node: Node) -> bool:
    """Return whether a syntax node is a member access, e.g. ``a.b`` or ``a["b"]``.

    Args:
        node (Node): Syntax node.

    Returns:
        bool: Whether ``node`` accesses a member of an object.

    Examples:
        >>> is_member_access(parse_js("a['b']").named_children[0].named_children[0])
        True

    """
    return node.type in _MEMBER_ACCESS_NODE_TYPES


def is_name(node: Node) -> bool:
    """Return whether a syntax node is a name, e.g. ``a`` or ``b`` in ``a.b``.

    Args:
        node (Node): Syntax node.

    Returns:
        bool: Whether ``node`` is the name of a variable or of a property.

    Examples:
        >>> expression = parse_js("a.b").named_children[0].named_children[0]
        >>> [is_name(node) for node in (expression, *expression.named_children)]
        [False, True, True]

    """
    return node.type in _NAME_NODE_TYPES


def is_variable(node: Node) -> bool:
    """Return whether a syntax node is a use of a variable, e.g. ``a`` in ``a.b`` or in ``{a}``.

    Args:
        node (Node): Syntax node.

    Returns:
        bool: Whether ``node`` is the name of a variable.

    Examples:
        >>> expression = parse_js("a.b").named_children[0].named_children[0]
        >>> [is_variable(node) for node in expression.named_children]
        [True, False]

    """
    return node.type in _VARIABLE_NODE_TYPES


def expression_operator(node: Node) -> str:
    """Return the operator of a unary or binary expression.

    Args:
        node (Node): Syntax node of the expression.

    Returns:
        str: The operator, e.g. ``"!"`` or ``"==="``.

    Examples:
        >>> sources = ["!a", "a === b", "typeof a"]
        >>> [expression_operator(parse_js(source).named_children[0].named_children[0]) for source in sources]
        ['!', '===', 'typeof']

    """
    return node_text(required_child(node, "operator"))


def strip_parentheses(node: Node) -> Node:
    """Return an expression without the parentheses around it.

    Args:
        node (Node): Syntax node of an expression.

    Returns:
        Node: ``node`` without the parentheses around it, e.g. ``a`` for ``((a))``.

    Examples:
        >>> node_text(strip_parentheses(parse_js("((a));").named_children[0].named_children[0]))
        'a'

    """
    while node.type == "parenthesized_expression" and node.named_child_count == 1:
        node = node.named_children[0]
    return node


def member_path(node: Node) -> list[str] | None:
    """Return the chain of names that an expression is made of, e.g. ``a.b.c``.

    Args:
        node (Node): Syntax node of an expression.

    Returns:
        list[str] | None: Names in ``node`` from left to right, e.g.
            ``["OctoPrint", "printer", "issueSdCommand"]`` for
            ``OctoPrint.printer.issueSdCommand`` or
            ``OctoPrint["printer"].issueSdCommand``, or ``None`` when ``node``
            has any other part, e.g. a call or an index that is a variable.

    Examples:
        >>> member_path(parse_js("this.a['b'].c").named_children[0].named_children[0])
        ['this', 'a', 'b', 'c']
        >>> member_path(parse_js("a[b]").named_children[0].named_children[0]) is None
        True

    """
    node = strip_parentheses(node)
    if node.type in {"identifier", "this"}:
        return [node_text(node)]

    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        name = node_text(prop) if prop is not None and prop.type == "property_identifier" else None
    elif node.type == "subscript_expression":
        index = node.child_by_field_name("index")
        name = string_value(index) if index is not None else None
    else:
        return None

    obj = node.child_by_field_name("object")
    path = member_path(obj) if obj is not None and name is not None else None
    return [*path, name] if path is not None and name is not None else None


def has_identifier(node: Node, names: set[str]) -> bool:
    """Return whether an expression uses a variable among some names.

    Args:
        node (Node): Syntax node of the expression.
        names (set[str]): Names of the variables to look for.

    Returns:
        bool: Whether ``node`` uses a variable named in ``names``. A member with
            such a name does not count, e.g. ``b`` in ``a.b``.

    Examples:
        >>> expression = parse_js("a.b + c").named_children[0].named_children[0]
        >>> has_identifier(expression, {"c"}), has_identifier(expression, {"b"})
        (True, False)

    """
    return any(child.type == "identifier" and node_text(child) in names for child in walk(node))


def typeof_operand(node: Node) -> Node | None:
    """Return the operand of a ``typeof`` expression.

    Args:
        node (Node): Syntax node of an expression.

    Returns:
        Node | None: Syntax node of the expression whose type ``node`` gets, e.g.
            ``a`` in ``typeof a``, or ``None`` when ``node`` is not a ``typeof``
            expression.

    Examples:
        >>> expression = parse_js("typeof a").named_children[0].named_children[0]
        >>> node_text(typeof_operand(expression)), typeof_operand(typeof_operand(expression))
        ('a', None)

    """
    if node.type != "unary_expression" or expression_operator(node) != "typeof":
        return None
    return required_child(node, "argument")


def swapped_comparison_operator(operator: str) -> str:
    """Return the operator of the same comparison with its operands swapped.

    Args:
        operator (str): Operator of a comparison, e.g. ``"<"``.

    Returns:
        str: Operator of the same comparison with its operands swapped, e.g.
            ``">"``.

    Examples:
        >>> swapped_comparison_operator("<="), swapped_comparison_operator("===")
        ('>=', '===')

    """
    return _SWAPPED_COMPARISON_OPERATORS.get(operator, operator)


def call_arguments(call: Node) -> list[Node]:
    """Return the arguments of a call.

    Args:
        call (Node): Syntax node of a call or of a ``new`` expression.

    Returns:
        list[Node]: Arguments of ``call``, in order, without comments.

    Examples:
        >>> call = parse_js("f(a, /* b */ c)").named_children[0].named_children[0]
        >>> [node_text(node) for node in call_arguments(call)]
        ['a', 'c']

    """
    arguments = call.child_by_field_name("arguments")
    return non_comment_children(arguments) if arguments is not None and arguments.type == "arguments" else []


def callee_path(node: Node) -> list[str] | None:
    """Return the chain of names of the function that a call calls.

    Args:
        node (Node): Syntax node of an expression.

    Returns:
        list[str] | None: Names of the function that ``node`` calls, from left to
            right, e.g. ``["console", "warn"]`` for ``console.warn("a")``, or
            ``None`` when ``node`` is not a call, or when the function is not
            written as a chain of names, e.g. ``f()()``.

    Examples:
        >>> callee_path(parse_js("console.warn('a')").named_children[0].named_children[0])
        ['console', 'warn']

    """
    node = strip_parentheses(node)
    return member_path(required_child(node, "function")) if node.type == "call_expression" else None


def callee_name(node: Node) -> str | None:
    """Return the name of the function that a call calls.

    Args:
        node (Node): Syntax node of an expression.

    Returns:
        str | None: Name of the function that ``node`` calls, e.g. ``"warn"`` for
            ``console.warn("a")``, or ``None`` when ``node`` is not a call, or
            when the function is not written as a chain of names.

    Examples:
        >>> callee_name(parse_js("console.warn('a')").named_children[0].named_children[0])
        'warn'

    """
    path = callee_path(node)
    return path[-1] if path else None


def is_type_check(node: Node) -> bool:
    """Return whether an expression calls a function that checks the type of a value, e.g. ``_.isString(a)``.

    Args:
        node (Node): Syntax node of the expression.

    Returns:
        bool: Whether ``node`` is a call of a function named as a type check.

    Examples:
        >>> sources = ["_.isString(a)", "isCustomThing(a)", "update(a)"]
        >>> [is_type_check(parse_js(source).named_children[0].named_children[0]) for source in sources]
        [True, True, False]

    """
    return _TYPE_CHECK_RE.match(callee_name(node) or "") is not None


def object_properties(node: Node) -> dict[str, Node]:
    """Return the properties of an object literal, e.g. ``{a: 1, "b": 2}``, by key.

    Args:
        node (Node): Syntax node of an object literal.

    Returns:
        dict[str, Node]: Value of each property of ``node`` that has a name or a
            string as key, by key, e.g. ``{"construct": <Node>}`` for
            ``{construct: FooViewModel}``, but not ``[c]: 3``.

    Examples:
        >>> list(object_properties(parse_js("({a: 1, 'b': 2, [c]: 3, d})").named_children[0].named_children[0]))
        ['a', 'b', 'd']

    """
    node = strip_parentheses(node)
    properties = {}
    for child in non_comment_children(node) if node.type == "object" else []:
        if child.type == "shorthand_property_identifier":
            # Take a shorthand property as its own value, e.g. `{d}`
            key, value = child, child
        elif child.type == "pair":
            # Get the key and the value of a pair, e.g. `a: 1`
            key, value = required_child(child, "key"), required_child(child, "value")
        elif child.type == "method_definition":
            # Take a method as its own value, e.g. `e() {}`
            key, value = required_child(child, "name"), child
        else:
            continue

        # Add the property if its key is a name or a string literal
        name = node_text(key) if key.type in {"property_identifier", "shorthand_property_identifier"} else None
        name = name if name is not None else string_value(key)
        if name is not None:
            properties[name] = value
    return properties


# ---------------------------------------------------------------------------
# String helpers
# ---------------------------------------------------------------------------

_STRING_NODE_TYPES = {"string", "template_string"}
"""Node types of string literals and of template literals, i.e. strings in backticks."""

_ESCAPE_SEQUENCES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}
"""Character that a single-letter JavaScript escape sequence produces, by escaped letter, e.g. a line feed for ``n``."""

_LINE_BREAKS = "\r\n\u2028\u2029"
"""Characters that end a line of JavaScript source code."""


def is_string(node: Node) -> bool:
    """Return whether a syntax node is a string or template literal.

    Args:
        node (Node): Syntax node.

    Returns:
        bool: Whether ``node`` is a string or template literal.

    Examples:
        >>> is_string(parse_js("'a'").named_children[0].named_children[0])
        True

    """
    return node.type in _STRING_NODE_TYPES


def string_part_value(node: Node) -> str | None:
    r"""Return the text of one piece of a string or template literal: plain text or an escape sequence.

    Args:
        node (Node): Child of a string or template literal.

    Returns:
        str | None: Text that ``node`` produces, or ``None`` when ``node`` is a
            substitution of a template literal, e.g. ``${a}``.

    Examples:
        >>> string = parse_js(r'"a\n"').named_children[0].named_children[0]
        >>> [string_part_value(node) for node in string.named_children]
        ['a', '\n']
        >>> string = parse_js(r'"\x41\u0042\u{43}"').named_children[0].named_children[0]
        >>> [string_part_value(node) for node in string.named_children]
        ['A', 'B', 'C']

    """
    if node.type == "string_fragment":
        return node_text(node)
    if node.type != "escape_sequence":
        return None

    # Decode a character code, e.g. `\x41`, `\u0041`, `\u{41}` or the octal `\101`
    escaped = node_text(node)[1:]
    if escaped[0] in "xu":
        return chr(int(escaped[1:].strip("{}"), 16))
    if escaped[0] in "01234567":
        return chr(int(escaped, 8))

    # Drop an escaped line break, which continues the string on the next line
    if escaped[0] in _LINE_BREAKS:
        return ""

    # Take the character that the escape sequence produces, or else the escaped character itself
    return _ESCAPE_SEQUENCES.get(escaped, escaped)


def string_value(node: Node) -> str | None:
    r"""Return the value of a string literal, or of a template literal without substitutions.

    Args:
        node (Node): Syntax node.

    Returns:
        str | None: Value of ``node``, or ``None`` when ``node`` is not such a literal.

    Examples:
        >>> string_value(parse_js(r'"a\nb"').named_children[0].named_children[0])
        'a\nb'
        >>> string_value(parse_js("`a${b}`").named_children[0].named_children[0]) is None
        True

    """
    node = strip_parentheses(node)
    if not is_string(node):
        return None

    parts = [string_part_value(child) for child in node.named_children]
    return None if None in parts else "".join(part for part in parts if part is not None)


def string_literals(node: Node) -> list[str]:
    """Return the literal parts of a string expression.

    Args:
        node (Node): Syntax node of an expression building a string, e.g. a string
            literal, a template literal or a concatenation.

    Returns:
        list[str]: Literal parts of the string built by ``node``, in order.

    Examples:
        >>> string_literals(parse_js('"a " + b + `c ${d} e`').named_children[0].named_children[0])
        ['a ', 'c ', ' e']

    """
    node = strip_parentheses(node)
    if node.type == "binary_expression" and expression_operator(node) == "+":
        return [*string_literals(required_child(node, "left")), *string_literals(required_child(node, "right"))]
    if node.type == "template_string":
        return [node_text(child) for child in node.named_children if child.type == "string_fragment"]

    value = string_value(node)
    return [value] if value is not None else []


def computed_string_prefix(node: Node) -> str | None:
    """Return the text that a computed string certainly starts with.

    Args:
        node (Node): Syntax node of an expression.

    Returns:
        str | None: Text that the value of ``node`` starts with, e.g.
            ``"onEvent"`` for ``"onEvent" + type``, or ``None`` when ``node`` is
            not a string built from a text followed by something else.

    Examples:
        >>> sources = ['"onEvent" + type', "`onEvent${type}`", '"onEvent"', 'type + "Event"']
        >>> [computed_string_prefix(parse_js(source).named_children[0].named_children[0]) for source in sources]
        ['onEvent', 'onEvent', None, None]

    """
    # Get the text before the first substitution of a template literal, e.g. `onEvent${type}`
    node = strip_parentheses(node)
    if node.type == "template_string" and string_value(node) is None:
        first = node.named_children[0] if node.named_children else None
        return string_part_value(first) if first is not None and first.type == "string_fragment" else None

    # Get the text that a concatenation starts with, e.g. `"onEvent" + type`
    while node.type == "binary_expression" and expression_operator(node) == "+":
        node = strip_parentheses(required_child(node, "left"))
        if is_string(node):
            return string_value(node)
    return None


# ---------------------------------------------------------------------------
# Statement helpers
# ---------------------------------------------------------------------------

_VARIABLE_DECLARATION_NODE_TYPES = {"variable_declaration", "lexical_declaration", "using_declaration"}
"""Node types of variable declarations, e.g. ``var a``, ``let b`` and ``using c``."""

_SWITCH_CASE_NODE_TYPES = {"switch_case", "switch_default"}
"""Node types of the cases of a ``switch``, i.e. ``case`` and ``default``."""

_CLAUSE_NODE_TYPES = {
    "else_clause",
    "catch_clause",
    "finally_clause",
    "switch_body",
    *_SWITCH_CASE_NODE_TYPES,
}
"""Node types of the parts of a compound statement that hold nested statements, e.g. ``else`` or ``catch``."""

_COMMENT_MARKS_RE = re.compile(r"^\s*(?://+|/\*+|\*+/?)\s?|\s*\*+/\s*$", re.MULTILINE)
"""Regex matching the delimiters of JavaScript comments, e.g. ``//``, ``/*`` or a ``*`` starting a line."""


def is_variable_declaration(node: Node) -> bool:
    """Return whether a syntax node is a variable declaration, e.g. ``var a = 1;`` or ``const b = 2;``.

    Args:
        node (Node): Syntax node.

    Returns:
        bool: Whether ``node`` declares variables.

    Examples:
        >>> is_variable_declaration(parse_js("const b = 2;").named_children[0])
        True

    """
    return node.type in _VARIABLE_DECLARATION_NODE_TYPES


def nested_statements(statement: Node) -> list[list[Node]]:
    """Return the lists of statements nested in a compound statement, e.g. the branches of an ``if``.

    Args:
        statement (Node): Syntax node of a statement.

    Returns:
        list[list[Node]]: Statements of each block nested in ``statement``, or
            ``[]`` for a statement that runs no other statements, e.g. an
            expression statement or a function declaration.

    Examples:
        >>> statement = parse_js("if (a) { b; } else c;").named_children[0]
        >>> [[node_text(node) for node in block] for block in nested_statements(statement)]
        [['b;'], ['c;']]

    """
    # Skip a function declaration, whose body only runs when the function is called
    if is_function(statement):
        return []

    # Take the statements of a case of a `switch` as a single block
    if statement.type in _SWITCH_CASE_NODE_TYPES:
        return [statement.children_by_field_name("body")]

    # Take the statements of a block, e.g. `{ a; b; }`
    if statement.type == "statement_block":
        return [non_comment_children(statement)]

    # Collect the blocks held by the children of the statement
    blocks = []
    for child in non_comment_children(statement):
        if child.type in _CLAUSE_NODE_TYPES:
            # Add the blocks of a clause, e.g. `else`, `catch` or the cases of a `switch`
            blocks.extend(nested_statements(child))
        elif child.type == "statement_block":
            # Add the statements of a body in braces, e.g. `{ b; }`
            blocks.append(non_comment_children(child))
        elif child.type.endswith("_statement"):
            # Add a body without braces as a block of one statement, e.g. `c;` in `else c;`
            blocks.append([child])
    return blocks


def control_expressions(statement: Node) -> list[Node]:
    """Return the expressions in the header of a compound statement, e.g. the condition of an ``if``.

    Args:
        statement (Node): Syntax node of a compound statement.

    Returns:
        list[Node]: Expressions in the header of ``statement``, e.g. the condition
            of an ``if``, the value of a ``switch`` or the three parts of the
            header of a ``for``.

    Examples:
        >>> statement = parse_js("for (i = 0; i < n; i++) { a; }").named_children[0]
        >>> [node_text(node) for node in control_expressions(statement)]
        ['i = 0', 'i < n', 'i++']

    """
    return [
        child
        for child in non_comment_children(statement)
        if child.type != "statement_block"
        and child.type not in _CLAUSE_NODE_TYPES
        and not child.type.endswith("_statement")
    ]


def branch_statements(branch: Node) -> list[Node]:
    """Return the statements of a branch of an ``if`` statement.

    Args:
        branch (Node): Syntax node of a branch of an ``if`` statement: the part
            run when its condition is true, or its ``else`` clause.

    Returns:
        list[Node]: Statements that ``branch`` runs, e.g. the nested ``if``
            statement of an ``else if``.

    Examples:
        >>> statement = parse_js("if (a) { b; c; } else if (d) e;").named_children[0]
        >>> [node_text(node) for node in branch_statements(statement.child_by_field_name("consequence"))]
        ['b;', 'c;']
        >>> [node.type for node in branch_statements(statement.child_by_field_name("alternative"))]
        ['if_statement']

    """
    # Check whether the branch holds statements, i.e. is a block or a clause, rather than being a single statement
    holds_statements = branch.type == "statement_block" or branch.type in _CLAUSE_NODE_TYPES

    blocks = nested_statements(branch) if holds_statements else [[branch]]
    return [statement for block in blocks for statement in block]


def leading_comment(statement: Node | None) -> str | None:
    r"""Return the text of the comments right above a statement.

    Args:
        statement (Node | None): Syntax node of a statement, or ``None`` for no statement.

    Returns:
        str | None: Text of the comments on the lines right above ``statement``,
            without the comment delimiters, or ``None`` if there is no comment.

    Examples:
        >>> leading_comment(parse_js("// first\n// second\na = 1;").named_children[2])
        'first\nsecond'

    """
    if statement is None:
        return None

    # Collect the comments on the consecutive lines right above the statement, from the bottom up
    lines = []
    row, node = statement.start_point.row, statement.prev_sibling
    while node is not None and node.type == "comment" and node.end_point.row == row - 1:
        # Stop at a comment that follows code on its line, e.g. `a = 1; // note`, as it is about that code
        previous = node.prev_sibling
        if previous is not None and previous.end_point.row == node.start_point.row:
            break
        lines.append(_COMMENT_MARKS_RE.sub("", node_text(node)).strip())
        row, node = node.start_point.row, previous

    return "\n".join(reversed(lines)) or None


def returned_expression(statement: Node) -> Node | None:
    """Return the expression that a ``return`` statement returns.

    Args:
        statement (Node): Syntax node of a ``return`` statement.

    Returns:
        Node | None: Syntax node of the expression that ``statement`` returns, or
            ``None`` for a ``return`` without a value.

    Examples:
        >>> function = parse_js("function f() { return a; }").named_children[0]
        >>> node_text(returned_expression(body_statements(function)[0]))
        'a'

    """
    values = non_comment_children(statement)
    return values[0] if values else None


# ---------------------------------------------------------------------------
# Function helpers
# ---------------------------------------------------------------------------

_FUNCTION_NODE_TYPES = {
    "arrow_function",
    "function_declaration",
    "function_expression",
    "generator_function",
    "generator_function_declaration",
    "method_definition",
}
"""Node types of functions, e.g. ``function () {}``, ``() => 1`` and the methods of object literals."""

ARGUMENTS_OBJECT = "arguments"
"""Name of the object through which a function reads its arguments by position."""


def is_function(node: Node) -> bool:
    """Return whether a syntax node is a function, e.g. a function expression or an arrow function.

    Args:
        node (Node): Syntax node.

    Returns:
        bool: Whether ``node`` defines a function.

    Examples:
        >>> is_function(parse_js("() => 1").named_children[0].named_children[0])
        True

    """
    return node.type in _FUNCTION_NODE_TYPES


def parameter_names(function: Node) -> list[str | None]:
    """Return the names of the parameters of a function.

    Args:
        function (Node): Syntax node of a function.

    Returns:
        list[str | None]: Name of each parameter of ``function``, in order, or
            ``None`` for a parameter that is not a plain name, e.g. ``{b}`` or
            ``...rest``.

    Examples:
        >>> parameter_names(parse_js("(a, {b}, c = 1) => a").named_children[0].named_children[0])
        ['a', None, 'c']

    """
    # Get the only parameter of an arrow function written without parentheses, e.g. `a => a`
    parameter = function.child_by_field_name("parameter")
    if parameter is not None:
        return [node_text(parameter)]

    # Get the name of each parameter, also when it has a default value, e.g. `c` in `c = 1`
    names = []
    for node in non_comment_children(required_child(function, "parameters")):
        target = node.child_by_field_name("left") if node.type == "assignment_pattern" else node
        names.append(node_text(target) if target is not None and target.type == "identifier" else None)

    return names


def is_arguments_length(node: Node) -> bool:
    """Return whether an expression is the number of arguments of a function, i.e. ``arguments.length``.

    Args:
        node (Node): Syntax node of the expression.

    Returns:
        bool: Whether ``node`` is ``arguments.length``.

    Examples:
        >>> is_arguments_length(parse_js("arguments.length").named_children[0].named_children[0])
        True

    """
    return member_path(node) == [ARGUMENTS_OBJECT, "length"]


def argument_position(node: Node, parameters: list[str | None]) -> int | None:
    """Return the position of the argument that an expression reads.

    Args:
        node (Node): Syntax node of the expression.
        parameters (list[str | None]): Names of the parameters of the function
            whose body contains ``node``.

    Returns:
        int | None: Zero-based position of the argument that ``node`` reads, e.g.
            1 for the second parameter or for ``arguments[1]``, or ``None`` when
            ``node`` is neither.

    Examples:
        >>> parameter, subscript = (node.named_children[0] for node in parse_js("b; arguments[2]").named_children)
        >>> argument_position(parameter, ["a", "b"]), argument_position(subscript, ["a", "b"])
        (1, 2)

    """
    # Get the position of a parameter
    node = strip_parentheses(node)
    if node.type == "identifier":
        name = node_text(node)
        return parameters.index(name) if name in parameters else None

    # Get the position in `arguments[...]`
    if node.type != "subscript_expression" or node_text(required_child(node, "object")) != ARGUMENTS_OBJECT:
        return None
    index = node_text(strip_parentheses(required_child(node, "index")))
    return int(index) if index.isdecimal() else None


def own_nodes(function: Node) -> Iterator[Node]:
    """Yield the nodes of a function that share its ``arguments`` object.

    Args:
        function (Node): Syntax node of the function.

    Yields:
        Node: Each node inside ``function``, except those of the nested
            functions that have an ``arguments`` object of their own, i.e. all but
            the arrow functions.

    Examples:
        >>> function = named_functions(parse_js("f = function () { a(() => b); (function () { c; })(); }"))["f"]
        >>> [node_text(node) for node in own_nodes(function) if node.type == "identifier"]
        ['a', 'b']

    """
    for child in function.children:
        yield child
        if not is_function(child) or child.type == "arrow_function":
            yield from own_nodes(child)


def uses_variable(node: Node, name: str) -> bool:
    """Return whether some code uses a variable.

    Args:
        node (Node): Syntax node of the code.
        name (str): Name of the variable.

    Returns:
        bool: Whether ``node`` uses the variable ``name``.

    Examples:
        >>> code = parse_js("a.b; (function (c) { return c; })(1);")
        >>> uses_variable(code, "a"), uses_variable(code, "b"), uses_variable(code, "c")
        (True, False, False)

    """
    for child in node.children:
        # Skip a nested function with a parameter of that name, which is another variable
        if is_function(child) and name in parameter_names(child):
            continue

        # Check whether the child is the variable itself
        if is_variable(child) and node_text(child) == name:
            return True

        # Check whether the code of the child uses the variable
        if uses_variable(child, name):
            return True

    return False


def body_statements(function: Node) -> list[Node]:
    """Return the statements of the body of a function.

    Args:
        function (Node): Syntax node of a function.

    Returns:
        list[Node]: Statements of the body of ``function``, in order, without
            comments. When the body is an expression rather than a block, e.g.
            ``a`` in ``() => a``, a list with that expression.

    Examples:
        >>> [node_text(n) for n in body_statements(parse_js("function f() { a; b; }").named_children[0])]
        ['a;', 'b;']
        >>> [n.type for n in body_statements(parse_js("() => a").named_children[0].named_children[0])]
        ['identifier']

    """
    body = function.child_by_field_name("body")
    if body is None:
        return []
    return non_comment_children(body) if body.type == "statement_block" else [body]


def expression_body(function: Node) -> Node | None:
    """Return the expression that is the body of a function, e.g. ``a`` in ``() => a``.

    Args:
        function (Node): Syntax node of a function.

    Returns:
        Node | None: Syntax node of the expression that is the body of
            ``function``, or ``None`` when the body is a block of statements.

    Examples:
        >>> node_text(expression_body(parse_js("() => a").named_children[0].named_children[0]))
        'a'

    """
    body = function.child_by_field_name("body")
    return body if body is not None and body.type != "statement_block" else None


def forwards_arguments(function: Node) -> bool:
    """Return whether a function returns a call that passes on its own arguments, unchanged.

    Args:
        function (Node): Syntax node of the function.

    Returns:
        bool: Whether ``function`` returns the result of a call made with all
            the arguments of ``function``, in the same order, and nothing else.

    Examples:
        >>> sources = [
        ...     "f = function (a, b) { return g(a, b); }",
        ...     "f = function () { return g.apply(this, arguments); }",
        ...     "f = (...rest) => g(...rest)",
        ...     "f = function (a, b) { return g(b, a); }",
        ... ]
        >>> [forwards_arguments(named_functions(parse_js(source))["f"]) for source in sources]
        [True, True, True, False]

    """
    # Get the expression the function returns: its body, or the value of its first `return` statement
    returned = expression_body(function)
    if returned is None:
        statement = next((node for node in body_statements(function) if node.type == "return_statement"), None)
        returned = returned_expression(statement) if statement is not None else None

    # Skip if the function doesn't return a call
    call = strip_parentheses(returned) if returned is not None else None
    if call is None or call.type != "call_expression":
        return False

    # Get the arguments passed, and the method the call is made through, if any, e.g. `apply` in `g.apply(this, a)`
    callee = strip_parentheses(required_child(call, "function"))
    method = node_text(required_child(callee, "property")) if callee.type == "member_expression" else None
    passed = [node_text(argument) for argument in call_arguments(call)]

    # Check a call through `apply`, which passes on the arguments as the `arguments` object, after the value of `this`
    if method == "apply":
        return passed[1:] == [ARGUMENTS_OBJECT] and function.type != "arrow_function"

    # Get the parameters, skipping if one is not a plain name or a rest parameter, e.g. `{a}` or `b = 1`
    single = function.child_by_field_name("parameter")
    parameters = [single] if single is not None else non_comment_children(required_child(function, "parameters"))
    if any(parameter.type not in {"identifier", "rest_pattern"} for parameter in parameters):
        return False

    # Check that the call passes exactly the parameters, after the value of `this` if it is made through `call`
    if method == "call":
        passed = passed[1:]
    return passed == [node_text(parameter) for parameter in parameters]


def invoked_function(expression: Node) -> Node | None:
    """Return the function that an expression defines and calls at once, e.g. ``(function () { ... })()``.

    Args:
        expression (Node): Syntax node of an expression.

    Returns:
        Node | None: Syntax node of that function, or ``None`` when ``expression``
            is anything else, e.g. a call that passes arguments.

    Examples:
        >>> node_text(invoked_function(parse_js("(function () { return 1; })()").named_children[0].named_children[0]))
        'function () { return 1; }'

    """
    # Skip if the expression is not a call, or if the call passes arguments
    call = strip_parentheses(expression)
    if call.type != "call_expression" or call_arguments(call):
        return None

    # Return the function called, if the call itself defines it
    function = strip_parentheses(required_child(call, "function"))
    return function if is_function(function) else None


def returned_variable(function: Node) -> str | None:
    """Return the name of the variable in the last ``return`` statement of a function.

    Args:
        function (Node): Syntax node of the function.

    Returns:
        str | None: Name of the variable returned by the last ``return`` statement
            at the top level of the body of ``function``, or ``None`` if there is
            no such statement or it doesn't return a variable.

    Examples:
        >>> function = parse_js("function f() { var self = {}; return self; function g() {} }").named_children[0]
        >>> returned_variable(function)
        'self'

    """
    returns = [statement for statement in body_statements(function) if statement.type == "return_statement"]
    returned = returned_expression(returns[-1]) if returns else None
    return node_text(returned) if returned is not None and returned.type == "identifier" else None


def declared_value(function: Node, name: str) -> Node | None:
    """Return the value that a variable declaration in the body of a function gives to a variable.

    Args:
        function (Node): Syntax node of the function.
        name (str): Name of the variable.

    Returns:
        Node | None: Syntax node of the value that ``name`` is declared with at the
            top level of the body of ``function``, or ``None`` if ``name`` is not
            declared there, or is declared without a value.

    Examples:
        >>> function = parse_js("function f() { var self = {}; return self; }").named_children[0]
        >>> node_text(declared_value(function, "self"))
        '{}'

    """
    declarators = (
        declarator
        for statement in body_statements(function)
        if is_variable_declaration(statement)
        for declarator in non_comment_children(statement)
    )
    for declarator in declarators:
        if node_text(required_child(declarator, "name")) == name:
            return declarator.child_by_field_name("value")
    return None


def named_functions(tree: Node) -> dict[str, Node]:
    """Return the functions of a file that have a name, e.g. ``function A() {}`` or ``var B = function () {};``.

    Args:
        tree (Node): Syntax tree of the file.

    Returns:
        dict[str, Node]: Function that each name is given anywhere in the file,
            e.g. by a declaration or an assignment, by name.

    Examples:
        >>> list(named_functions(parse_js("function a() {}; var b = function () {}; c = () => 1;")))
        ['a', 'b', 'c']

    """
    functions = {}

    for node in walk(tree):
        if node.type == "function_declaration":
            name, value = node.child_by_field_name("name"), node
        elif node.type == "variable_declarator":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        elif node.type == "assignment_expression":
            name, value = node.child_by_field_name("left"), node.child_by_field_name("right")
        else:
            continue
        function = strip_parentheses(value) if value is not None else None
        if name is not None and name.type == "identifier" and function is not None and is_function(function):
            functions[node_text(name)] = function

    return functions


def created_instances(constructor: Node) -> list[tuple[str, str]]:
    """Return the members of ``this`` that a constructor sets to a new instance of a class.

    Args:
        constructor (Node): Syntax node of the constructor.

    Returns:
        list[tuple[str, str]]: Name of each member of ``this`` that ``constructor``
            sets to a new instance of a class, paired with the name of that class.

    Examples:
        >>> created_instances(parse_js("function C() { this.users = new UsersClient(this); }").named_children[0])
        [('users', 'UsersClient')]

    """
    instances = []

    for statement in body_statements(constructor):
        # Skip if the statement is not an assignment
        if statement.type != "expression_statement":
            continue
        expression = strip_parentheses(non_comment_children(statement)[0])
        if expression.type != "assignment_expression":
            continue

        # Add the member of `this` set to a new instance of a class, e.g. `this.users = new UsersClient(this)`
        created = strip_parentheses(required_child(expression, "right"))
        created_class = created.child_by_field_name("constructor") if created.type == "new_expression" else None
        match member_path(required_child(expression, "left")):
            case ["this", member] if created_class is not None:
                instances.append((member, node_text(created_class)))

    return instances
