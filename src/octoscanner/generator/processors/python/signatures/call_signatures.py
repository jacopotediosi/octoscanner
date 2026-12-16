"""Analyze the calls that a Python function accepts."""

from __future__ import annotations

import ast
import textwrap
from dataclasses import dataclass

import griffe

_KEYWORD_PARAMETER_KINDS = frozenset((griffe.ParameterKind.positional_or_keyword, griffe.ParameterKind.keyword_only))
"""Kinds of the named parameters that can receive a keyword argument."""

_POSITIONAL_PARAMETER_KINDS = frozenset(
    (griffe.ParameterKind.positional_only, griffe.ParameterKind.positional_or_keyword),
)
"""Kinds of the parameters that can receive a positional argument."""

VARIADIC_PARAMETER_KINDS = frozenset((griffe.ParameterKind.var_positional, griffe.ParameterKind.var_keyword))
"""Kinds of the ``*args`` and ``**kwargs`` parameters."""

_KEY_READ_METHODS = frozenset(("get", "pop", "setdefault"))
"""Mapping methods reading the key passed as first argument."""


@dataclass(frozen=True)
class VariadicParameter:
    """A ``*args`` or ``**kwargs`` parameter, with how the function body uses it.

    Attributes:
        name (str): Parameter name, e.g. ``"kwargs"``.
        undecidable (bool): Whether the body's use of the parameter can't be
            fully known, e.g. because the body is a stub or forwards the
            parameter to another call.
        used (bool): Whether the body may use the parameter, always true when
            ``undecidable`` is.
        read_keys (frozenset[str]): Constant keys the body reads from the
            parameter, e.g. ``"port"`` for ``kwargs["port"]``, possibly
            incomplete when ``undecidable`` is true.
        key_destinations (dict[str, frozenset[str | None]]): For each read key
            whose value is assigned, the parameters receiving the value, with
            ``None`` standing for any other assignment target.

    """

    name: str
    undecidable: bool
    used: bool
    read_keys: frozenset[str]
    key_destinations: dict[str, frozenset[str | None]]


def _key_read(node: ast.AST, variable: str) -> str | None:
    """Return the constant key an AST node reads from a variable.

    Args:
        node (ast.AST): AST node that may read a key from ``variable``.
        variable (str): Name of the variable read from.

    Returns:
        str | None: Constant key that ``node`` reads from ``variable``, or
            ``None`` when ``node`` reads no constant key from ``variable``.

    Examples:
        >>> _key_read(ast.parse('kwargs["port"]').body[0].value, "kwargs")
        'port'
        >>> _key_read(ast.parse('kwargs.get("port", None)').body[0].value, "kwargs")
        'port'
        >>> _key_read(ast.parse('options["port"]').body[0].value, "kwargs") is None
        True

    """
    match node:
        case ast.Subscript(value=ast.Name(id=name), slice=ast.Constant(value=str() as key)) if name == variable:
            return key
        case ast.Call(
            func=ast.Attribute(value=ast.Name(id=name), attr=method),
            args=[ast.Constant(value=str() as key), *_],
        ) if name == variable and method in _KEY_READ_METHODS:
            return key
    return None


def _assigned_parameter(target: ast.expr, parameter_names: set[str]) -> str | None:
    """Return the parameter an assignment target sets.

    Args:
        target (ast.expr): Assignment target.
        parameter_names (set[str]): Names of the parameters ``target`` may set.

    Returns:
        str | None: Parameter in ``parameter_names`` that ``target`` sets,
            directly or through an item, or ``None`` when ``target`` sets none
            of them.

    Examples:
        >>> target = ast.parse('parameters["port"] = kwargs["port"]').body[0].targets[0]
        >>> _assigned_parameter(target, {"connector", "parameters"})
        'parameters'
        >>> _assigned_parameter(ast.parse("port = 1").body[0].targets[0], {"connector", "parameters"}) is None
        True

    """
    match target:
        case ast.Name(id=name) | ast.Subscript(value=ast.Name(id=name)) if name in parameter_names:
            return name
    return None


def _variadic_parameter(function: griffe.Function, name: str) -> VariadicParameter:
    """Return a ``*args`` or ``**kwargs`` parameter of a function, with how the function body uses it.

    Args:
        function (griffe.Function): Function declaring the variadic parameter.
        name (str): Name of the variadic parameter.

    Returns:
        VariadicParameter: Parameter ``name`` of ``function``, with how the body
            of ``function`` uses it.

    Examples:
        >>> code = '''
        ... def connect(connector=None, parameters=None, **kwargs):
        ...     parameters["port"] = kwargs.get("port")
        ... '''
        >>> with griffe.temporary_visited_module(code) as module:
        ...     kwargs = _variadic_parameter(module["connect"], "kwargs")
        >>> kwargs.read_keys, kwargs.key_destinations, kwargs.undecidable
        (frozenset({'port'}), {'port': frozenset({'parameters'})}, False)

        Forwarding the parameter makes its use undecidable:

        >>> code = '''
        ... def connect(connector=None, **kwargs):
        ...     return forward(**kwargs)
        ... '''
        >>> with griffe.temporary_visited_module(code) as module:
        ...     _variadic_parameter(module["connect"], "kwargs").undecidable
        True

    """
    # Prepare the result for when the body's use of the parameter can't be known
    undecidable = VariadicParameter(name, undecidable=True, used=True, read_keys=frozenset(), key_destinations={})

    # Parse the function definition from its source
    try:
        definition = ast.parse(textwrap.dedent(function.source)).body[0]
    except (OSError, SyntaxError, IndexError):
        return undecidable
    if not isinstance(definition, ast.FunctionDef | ast.AsyncFunctionDef):
        return undecidable

    # Stub bodies, e.g. made only of a docstring, `pass`, `...` or `raise`, are undecidable
    statements = [s for s in definition.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
    if all(isinstance(statement, ast.Pass | ast.Raise) for statement in statements):
        return undecidable

    # Collect the keys read, as in `kwargs["key"]`, `kwargs.get("key")` and `"key" in kwargs`
    read_keys = []
    for node in ast.walk(definition):
        if (key := _key_read(node, name)) is not None:
            read_keys.append(key)
        elif isinstance(node, ast.Compare) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            read_keys += [node.left.value for c in node.comparators if isinstance(c, ast.Name) and c.id == name]

    # Collect the parameters the read values are assigned to, as in `parameters["port"] = kwargs["port"]`
    parameter_names = {parameter.name for parameter in function.parameters}
    key_destinations = {}
    for node in ast.walk(definition):
        if isinstance(node, ast.Assign | ast.AnnAssign) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            destinations = {_assigned_parameter(target, parameter_names) for target in targets}
            for value_node in ast.walk(node.value):
                if (key := _key_read(value_node, name)) is not None:
                    key_destinations[key] = key_destinations.get(key, frozenset()) | destinations

    # Count the parameter references
    references = sum(isinstance(node, ast.Name) and node.id == name for node in ast.walk(definition))

    # Return
    return VariadicParameter(
        name,
        undecidable=references > len(read_keys),
        used=references > 0,
        read_keys=frozenset(read_keys),
        key_destinations=key_destinations,
    )


@dataclass(frozen=True)
class CallSignature:
    """How a function binds the arguments of a call.

    Attributes:
        parameters (tuple[griffe.Parameter, ...]): Parameters receiving the call
            arguments, i.e. without the implicit ``self`` or ``cls``.
        positional (tuple[griffe.Parameter, ...]): Named parameters that can
            receive a positional argument, in order.
        var_positional (VariadicParameter | None): The ``*args`` parameter, or
            ``None`` without one.
        var_keyword (VariadicParameter | None): The ``**kwargs`` parameter, or
            ``None`` without one.

    """

    parameters: tuple[griffe.Parameter, ...]
    positional: tuple[griffe.Parameter, ...]
    var_positional: VariadicParameter | None
    var_keyword: VariadicParameter | None

    @property
    def named_keywords(self) -> list[str]:
        """Names of the named parameters that can receive a keyword argument."""
        return [p.name for p in self.parameters if p.kind in _KEYWORD_PARAMETER_KINDS]

    @property
    def accepted_keywords(self) -> list[str]:
        """Keyword arguments accepted by name: named parameters, then keys read from ``**kwargs``."""
        if self.var_keyword is None:
            return self.named_keywords
        return self.named_keywords + sorted(self.var_keyword.read_keys - set(self.named_keywords))

    def parameter(self, name: str) -> griffe.Parameter | None:
        """Return the parameter with a given name.

        Args:
            name (str): Parameter name.

        Returns:
            griffe.Parameter | None: Parameter named ``name``, or ``None`` when no
                parameter is named ``name``.

        """
        return next((p for p in self.parameters if p.name == name), None)

    def position(self, name: str) -> int | None:
        """Return the position of the argument that sets a given parameter.

        Args:
            name (str): Parameter name.

        Returns:
            int | None: Zero-based position of the positional argument that sets
                parameter ``name``, or ``None`` when no positional argument can set
                it.

        """
        return next((index for index, p in enumerate(self.positional) if p.name == name), None)


def call_signature(function: griffe.Function) -> CallSignature:
    """Return how a function binds the arguments of a call.

    Args:
        function (griffe.Function): Function or method whose call signature is
            returned.

    Returns:
        CallSignature: How ``function`` binds the arguments of a call.

    """
    # Take the parameters the function declares
    parameters = tuple(function.parameters)

    # Drop the implicit `self` or `cls`, which calls don't pass
    parent = function.parent
    if parameters and parent is not None and parent.is_class and "staticmethod" not in function.labels:
        parameters = parameters[1:]

    # Analyze how the body uses `*args` and `**kwargs`
    variadic_parameters = {
        p.kind: _variadic_parameter(function, p.name) for p in parameters if p.kind in VARIADIC_PARAMETER_KINDS
    }

    # Return
    return CallSignature(
        parameters=parameters,
        positional=tuple(p for p in parameters if p.kind in _POSITIONAL_PARAMETER_KINDS),
        var_positional=variadic_parameters.get(griffe.ParameterKind.var_positional),
        var_keyword=variadic_parameters.get(griffe.ParameterKind.var_keyword),
    )
