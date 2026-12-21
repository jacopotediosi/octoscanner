"""Helpers for Python syntax trees."""

from __future__ import annotations

import ast
import warnings
from functools import cache
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def callee_name(call: ast.Call) -> str | None:
    """Return the name of the function or method called by ``call``, e.g. ``"get_hooks"`` for ``pm.get_hooks(...)``.

    Args:
        call (ast.Call): Call node.

    Returns:
        str | None: Name of the called function or method, or ``None`` when the
            callee is not a plain name or attribute.

    Examples:
        >>> callee_name(ast.parse("pm.get_hooks('x')").body[0].value)
        'get_hooks'
        >>> callee_name(ast.parse("deprecated('msg')(func)").body[0].value) is None
        True

    """
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    if isinstance(call.func, ast.Name):
        return call.func.id
    return None


def call_argument(call: ast.Call, position: int | None, keyword: str) -> ast.expr | None:
    """Return the argument a call passes for a parameter, positionally or by keyword.

    Args:
        call (ast.Call): Call node.
        position (int | None): Zero-based position of the parameter, or ``None``
            for a parameter passed by keyword only.
        keyword (str): Name of the parameter.

    Returns:
        ast.expr | None: Argument ``call`` passes for the parameter, or ``None``
            when ``call`` doesn't pass it.

    Examples:
        >>> call = ast.parse("warnings.warn('x', category=DeprecationWarning)").body[0].value
        >>> ast.unparse(call_argument(call, 0, "message"))
        "'x'"
        >>> ast.unparse(call_argument(call, 1, "category"))
        'DeprecationWarning'
        >>> call_argument(call, 2, "stacklevel") is None
        True

    """
    if position is not None and len(call.args) > position:
        return call.args[position]
    return next((kw.value for kw in call.keywords if kw.arg == keyword), None)


def is_deprecation_warning_call(call: ast.Call) -> bool:
    """Return whether a call emits a deprecation warning, e.g. ``warnings.warn("...", DeprecationWarning)``.

    Args:
        call (ast.Call): Call node.

    Returns:
        bool: Whether ``call`` emits a deprecation warning.

    Examples:
        >>> is_deprecation_warning_call(ast.parse("warnings.warn('x', DeprecationWarning)").body[0].value)
        True
        >>> is_deprecation_warning_call(ast.parse("warn('x', category=PendingDeprecationWarning)").body[0].value)
        True
        >>> is_deprecation_warning_call(ast.parse("warnings.warn('x', UserWarning)").body[0].value)
        False

    """
    if callee_name(call) != "warn":
        return False

    category = call_argument(call, 1, "category")
    return category is not None and ast.unparse(category).endswith("DeprecationWarning")


def string_value(node: ast.AST | None) -> str | None:
    """Return the value of a string literal.

    Args:
        node (ast.AST | None): Node that may be a string literal.

    Returns:
        str | None: Value of ``node``, or ``None`` when ``node`` is not a string literal.

    Examples:
        >>> string_value(ast.parse("'1.8.0'").body[0].value)
        '1.8.0'
        >>> string_value(ast.parse("version").body[0].value) is None
        True

    """
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def string_literals(node: ast.expr) -> list[str]:
    """Return the literal parts of a string expression.

    Args:
        node (ast.expr): Expression building a string, e.g. a string literal, an
            f-string, a ``"...".format(...)`` call, a ``%`` formatting or a
            concatenation.

    Returns:
        list[str]: Literal parts of the string built by ``node``, in order.

    Examples:
        >>> string_literals(ast.parse('f"{name} uses " + "__plugin_init__".upper()').body[0].value)
        [' uses ', '__plugin_init__']

    """
    strings = sorted(
        (string.lineno, string.col_offset, string.value)
        for string in ast.walk(node)
        if isinstance(string, ast.Constant) and isinstance(string.value, str)
    )
    return [value for _, _, value in strings]


def variable_name(node: ast.expr) -> str | None:
    """Return the name of the variable, or ``self`` attribute, that an expression refers to.

    Args:
        node (ast.expr): Expression.

    Returns:
        str | None: Name of the variable, e.g. ``"hooks"``, or of the ``self``
            attribute, e.g. ``"self._hooks"``, otherwise ``None``.

    Examples:
        >>> variable_name(ast.parse("self._hooks", mode="eval").body)
        'self._hooks'
        >>> variable_name(ast.parse("pm.get_hooks('x')", mode="eval").body) is None
        True

    """
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
        return f"self.{node.attr}"
    return None


def parse_python_file(path: Path) -> ast.Module:
    """Parse a Python source file.

    Args:
        path (Path): Python source file.

    Returns:
        ast.Module: Syntax tree of ``path``.

    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        return ast.parse(path.read_text(encoding="utf-8"))


def octoprint_module_trees(source_dir: Path) -> Iterator[ast.Module]:
    """Yield the syntax trees of the Python modules of an OctoPrint source tree.

    Args:
        source_dir (Path): OctoPrint source directory.

    Yields:
        ast.Module: Syntax tree of each Python module of OctoPrint in ``source_dir``.

    """
    for module_file in sorted((source_dir / "src" / "octoprint").rglob("*.py")):
        yield parse_python_file(module_file)


_DEFINITION_STATEMENTS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Assign, ast.AnnAssign)
"""Statements defining a module or class member."""

_CONDITIONAL_STATEMENTS = (ast.If, ast.Try, ast.TryStar, ast.For, ast.AsyncFor, ast.While, ast.Match)
"""Statements whose blocks may run or not, or run more than once."""


@cache
def conditional_definition_lines(filepath: Path) -> frozenset[int]:
    """Return the lines of the member definitions inside conditional blocks of a Python file.

    Definitions are the functions, classes and assignments that a conditional
    block of a module or class body contains, at any depth. The lines of a
    definition are those of its statement and of each of its decorators.

    Args:
        filepath (Path): Python source file.

    Returns:
        frozenset[int]: 1-based line numbers of the member definitions inside
            conditional blocks of ``filepath``, empty when ``filepath`` can't be
            read or parsed.

    Examples:
        For a ``module.py`` file containing::

            X = True                 # line 1
            if X:                    # line 2
                def to_str(b): ...   # line 3
            else:                    # line 4
                @cache               # line 5
                def to_str(s): ...   # line 6
            class Reader:            # line 7
                try:                 # line 8
                    timeout = 5      # line 9
                except ImportError:  # line 10
                    timeout = None   # line 11

        >>> sorted(conditional_definition_lines(Path("module.py")))
        [3, 5, 6, 9, 11]

    """
    try:
        tree = parse_python_file(filepath)
    except (OSError, SyntaxError, ValueError):
        return frozenset()

    lines = set()
    statements = list(tree.body)
    while statements:
        statement = statements.pop()
        if isinstance(statement, ast.ClassDef):
            statements.extend(statement.body)
        elif isinstance(statement, _CONDITIONAL_STATEMENTS):
            for node in ast.walk(statement):
                if isinstance(node, _DEFINITION_STATEMENTS):
                    lines.add(node.lineno)
                    lines.update(decorator.lineno for decorator in getattr(node, "decorator_list", ()))
    return frozenset(lines)
