"""Griffe extension that detects OctoPrint-specific deprecation patterns.

Griffe (and ``griffe-warnings-deprecated``) only handles PEP 702's
``@warnings.deprecated``, missing the custom decorators from ``octoprint.util``
and several imperative patterns used throughout OctoPrint. This extension
plugs into Griffe's loading phase to catch those patterns as well.
"""

from __future__ import annotations

import ast
from typing import Any

import griffe
from typing_extensions import override

from .ast_utils import call_argument, callee_name, is_deprecation_warning_call, string_value
from .models import PythonDeprecation, PythonSymbol, PythonSymbolKind


class _DeprecationASTVisitor(ast.NodeVisitor):
    """AST visitor for OctoPrint-specific deprecation patterns invisible to Griffe.

    Griffe (and ``griffe-warnings-deprecated``) only handles PEP 702's
    ``@warnings.deprecated``. OctoPrint uses custom decorators from
    ``octoprint.util``. This visitor detects the following imperative
    patterns:

    1. ``@deprecated("msg", since="...")`` stacked on ``@property``.
    2. Module-level ``warnings.warn("...", DeprecationWarning)``.
    3. ``self.deprecated_access_methods = {"oldName": "new_name"}`` -
       dict-based dynamic method aliasing in ``__init__``.
    4. ``name = deprecated("msg", since="...")(func)`` or
       ``name = variable_deprecated("msg", since="...")(value)`` -
       curried decorator wrapping a callable or value.

    Attributes:
        module_path (str): Dotted module path analyzed.
        deprecations (list[PythonDeprecation]): Deprecations detected so far.

    Examples:
        >>> tree = ast.parse(open("octoprint_src/2.0.0/src/octoprint/printer/__init__.py").read())
        >>> visitor = _DeprecationASTVisitor("octoprint.printer")
        >>> visitor.visit(tree)
        >>> len(visitor.deprecations)
        1

    """

    def __init__(self, module_path: str) -> None:
        self.module_path = module_path
        self.deprecations: list[PythonDeprecation] = []
        self._current_class: str | None = None
        self._in_function: bool = False

    def _add_deprecation(
        self,
        name: str,
        kind: PythonSymbolKind,
        message: str,
        since: str | None,
        line_number: int,
    ) -> None:
        """Record the deprecation of a member of the module or class being visited."""
        symbol = PythonSymbol(name, kind, self._current_class, self.module_path)
        self.deprecations.append(PythonDeprecation(symbol, message, since, line_number))

    @staticmethod
    def _parse_deprecated_call(node: ast.expr) -> tuple[str, str | None]:
        r"""Extract ``(message, since)`` from a ``@deprecated(...)`` or ``@variable_deprecated(...)`` AST call.

        Args:
            node (ast.expr): Expression that may be a ``deprecated(...)`` or
                ``variable_deprecated(...)`` call.

        Returns:
            tuple[str, str | None]: A ``(message, since)`` tuple.  ``message`` is
                the deprecation text (empty string if not found); ``since`` is the
                OctoPrint version where the symbol was deprecated, or ``None``.

        Examples:
            >>> src = "@deprecated('Use bar', since='1.8.0')\ndef foo(): ..."
            >>> node = ast.parse(src).body[0].decorator_list[0]
            >>> _DeprecationASTVisitor._parse_deprecated_call(node)
            ('Use bar', '1.8.0')

        """
        if not isinstance(node, ast.Call):
            return ("", None)

        func_name = callee_name(node)
        if func_name not in ("deprecated", "variable_deprecated"):
            return ("", None)

        # Positional: @deprecated("msg", ...)
        # Keyword: @deprecated(message="msg", since="1.8.0")
        message = string_value(call_argument(node, 0, "message")) or ""
        since = string_value(call_argument(node, None, "since"))

        return (message, since)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        prev = self._current_class
        self._current_class = node.name
        self.generic_visit(node)
        self._current_class = prev

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev_in = self._in_function
        self._in_function = True
        self._check_deprecated_property(node)
        self.generic_visit(node)
        self._in_function = prev_in

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def _check_deprecated_property(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Detect ``@deprecated(...)`` stacked on ``@property`` (or setter/deleter).

        If ``node`` is a property with a ``@deprecated(...)`` decorator, appends
        its deprecation to ``self.deprecations``.

        This is needed because Griffe only recognizes PEP 702's
        ``@warnings.deprecated``, not OctoPrint's custom ``@deprecated``. When stacked
        on ``@property``, the deprecation is invisible to Griffe's static analysis::

            @property
            @deprecated("Use bar instead", since="1.8.0")
            def foo(self): ...

        Args:
            node (ast.FunctionDef | ast.AsyncFunctionDef): Function or method AST
                node to inspect.

        """
        is_property = any(
            ast.unparse(decorator) == "property"
            or (isinstance(decorator, ast.Attribute) and decorator.attr in ("setter", "deleter"))
            for decorator in node.decorator_list
        )
        if not is_property:
            return

        for decorator in node.decorator_list:
            message, since = self._parse_deprecated_call(decorator)
            if message:
                self._add_deprecation(node.name, PythonSymbolKind.ATTRIBUTE, message, since, node.lineno)

    def visit_Expr(self, node: ast.Expr) -> None:
        # Module-level warnings.warn("...", DeprecationWarning)
        call = node.value
        if (
            self._current_class is None
            and not self._in_function
            and isinstance(call, ast.Call)
            and is_deprecation_warning_call(call)
        ):
            message = string_value(call_argument(call, 0, "message")) or ""
            symbol = PythonSymbol(self.module_path, PythonSymbolKind.MODULE, None, None)
            self.deprecations.append(PythonDeprecation(symbol, message, None, node.lineno))

    def visit_Assign(self, node: ast.Assign) -> None:
        if len(node.targets) != 1:
            return
        target = node.targets[0]

        # OctoPrint's dynamic method aliasing: in ``__init__``, classes set
        # ``self.deprecated_access_methods = {"oldName": "new_name", ...}``.
        # The base class ``__getattr__`` intercepts calls to ``oldName`` and
        # redirects them to ``new_name`` with a deprecation warning. Griffe
        # cannot detect this pattern since it's purely runtime behavior.
        if ast.unparse(target) == "self.deprecated_access_methods":
            pairs = []
            if isinstance(node.value, ast.Dict):
                # {"oldName": "new_name", ...}
                for k, v in zip(node.value.keys, node.value.values, strict=True):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        pairs.append((k.value, string_value(v), k.lineno))
            elif isinstance(node.value, ast.Call) and ast.unparse(node.value.func) == "dict":
                # dict(oldName="new_name", ...)
                for kw in node.value.keywords:
                    repl = string_value(kw.value)
                    if kw.arg and repl is not None:
                        pairs.append((kw.arg, repl, kw.value.lineno))
            for old_name, repl, lineno in pairs:
                message = f"{old_name} has been renamed to {repl}" if repl else f"{old_name} is deprecated"
                self._add_deprecation(old_name, PythonSymbolKind.FUNCTION, message, None, lineno)

        # OctoPrint's curried decorator pattern:
        # ``name = deprecated("msg", since="...")(func)`` or
        # ``name = variable_deprecated("msg", since="...")(val)``.
        # The outer call applies the wrapper, the inner call configures it.
        elif isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Call):
            message, since = self._parse_deprecated_call(node.value.func)
            if message:
                name_id = (
                    target.id
                    if isinstance(target, ast.Name)
                    else (target.attr if isinstance(target, ast.Attribute) else "")
                )
                if name_id:
                    self._add_deprecation(name_id, PythonSymbolKind.FUNCTION, message, since, node.lineno)


class GriffeDeprecationExtension(griffe.Extension):
    """Griffe extension that detects OctoPrint specific deprecation patterns during module loading.

    Attributes:
        deprecations (list[PythonDeprecation]): Deprecations detected in all
            parsed modules.

    Examples:
        >>> ext = GriffeDeprecationExtension()
        >>> octoprint = griffe.load(
        ...     "octoprint", search_paths=[Path("octoprint_src/1.11.8/src")], extensions=griffe.Extensions(ext)
        ... )
        >>> len(ext.deprecations)
        45

    """

    def __init__(self) -> None:
        """Initialize the extension."""
        self.deprecations = []

    @override
    def on_module_members(
        self,
        *,
        node: ast.AST | griffe.ObjectNode,
        agent: griffe.Visitor | griffe.Inspector,
        **kwargs: Any,
    ) -> None:
        if not isinstance(node, ast.Module):
            return
        visitor = _DeprecationASTVisitor(agent.current.path)
        visitor.visit(node)
        self.deprecations.extend(visitor.deprecations)
