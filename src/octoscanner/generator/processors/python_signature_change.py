"""Generate Semgrep rules for OctoPrint members whose way of being called or accessed broke between versions.

For every member present in two consecutive OctoPrint versions, code written
against the older version is checked against the newer one, detecting the
breakages listed in :class:`SignatureBreakageKind`. Each breakage is then restated
for the latest OctoPrint version, which may have undone or changed it.
"""

from __future__ import annotations

import ast
import textwrap
from dataclasses import dataclass
from functools import partial
from itertools import pairwise
from typing import TYPE_CHECKING

import griffe
from typing_extensions import override

from octoscanner.generator.models import PipelineState, RuleFile, SignatureBreakage, SignatureBreakageKind
from octoscanner.generator.python_receivers import format_plugin_self_hint, get_receivers_map, member_access_expressions
from octoscanner.generator.python_utils import (
    EXCLUDE_CALLS_WITH_UNPACKED_ARGUMENTS,
    ancestry_depth,
    filter_subclass_duplicates,
    griffe_mod_path,
    has_reliable_definition,
    resolve_griffe_object,
)
from octoscanner.generator.rules import (
    build_fqn,
    build_rule,
    next_rule_id,
    pattern_either,
    pattern_sig_from_rule,
    positional_arguments_pattern,
    ref_from_rule,
)

from .base import Processor, format_summary

if TYPE_CHECKING:
    from collections.abc import Callable

    from octoscanner.generator.models import PythonAnalysisResult

_KEYWORD_PARAMETER_KINDS = frozenset((griffe.ParameterKind.positional_or_keyword, griffe.ParameterKind.keyword_only))
"""Kinds of the named parameters that can receive a keyword argument."""

_POSITIONAL_PARAMETER_KINDS = frozenset(
    (griffe.ParameterKind.positional_only, griffe.ParameterKind.positional_or_keyword),
)
"""Kinds of the parameters that can receive a positional argument."""

_VARIADIC_PARAMETER_KINDS = frozenset((griffe.ParameterKind.var_positional, griffe.ParameterKind.var_keyword))
"""Kinds of the ``*args`` and ``**kwargs`` parameters."""

_KEYWORD_BREAKAGE_KINDS = frozenset((SignatureBreakageKind.KEYWORD_REJECTED, SignatureBreakageKind.KEYWORD_IGNORED))
"""Kinds of the breakages about a keyword argument."""

_POSITIONAL_BREAKAGE_KINDS = frozenset(
    (
        SignatureBreakageKind.POSITIONAL_REJECTED,
        SignatureBreakageKind.POSITIONAL_IGNORED,
        SignatureBreakageKind.POSITIONAL_REBOUND,
    ),
)
"""Kinds of the breakages about a positional argument."""

_ACCESS_FORM_BREAKAGE_KINDS = frozenset(
    (SignatureBreakageKind.CALL_FORM_REMOVED, SignatureBreakageKind.VALUE_FORM_REMOVED),
)
"""Kinds of the breakages about whether a member is called or read."""


# ---------------------------------------------------------------------------
# Member refs
# ---------------------------------------------------------------------------


def _ref_from_breakage(breakage: SignatureBreakage) -> str:
    """Return the ref of the member a breakage is about.

    Args:
        breakage (SignatureBreakage): Breakage whose member's ref is returned.

    Returns:
        str: FQN of the member ``breakage`` is about, such as
            ``"octoprint.filemanager.FileManager.add_file"``, or of its class when
            the member is a constructor, since code calls a constructor as
            ``ClassName(...)``.

    """
    if (constructor_class := breakage.constructor_class) is not None:
        return build_fqn(constructor_class, None, breakage.module_path)
    return build_fqn(breakage.name, breakage.class_name, breakage.module_path)


def _member_from_ref(module: griffe.Module, ref: str) -> griffe.Object | None:
    """Return the member a ref points to in a Griffe module.

    A class stands for its constructor, since code calls a constructor as
    ``ClassName(...)``.

    Args:
        module (griffe.Module): Griffe module to look ``ref`` up in.
        ref (str): FQN of a member, or of a class for its constructor.

    Returns:
        griffe.Object | None: Member at ``ref``, with aliases resolved, or the
            ``__init__`` method of the class at ``ref``, or ``None`` when
            ``module`` has no such member.

    """
    member = resolve_griffe_object(module, ref)
    if member is not None and member.is_class:
        return resolve_griffe_object(member, "__init__")
    return member


# ---------------------------------------------------------------------------
# Call signatures
# ---------------------------------------------------------------------------

_KEY_READ_METHODS = frozenset(("get", "pop", "setdefault"))
"""Mapping methods reading the key passed as first argument."""


@dataclass(frozen=True)
class _VariadicParameter:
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


def _variadic_parameter(function: griffe.Function, name: str) -> _VariadicParameter:
    """Return a ``*args`` or ``**kwargs`` parameter of a function, with how the function body uses it.

    Args:
        function (griffe.Function): Function declaring the variadic parameter.
        name (str): Name of the variadic parameter.

    Returns:
        _VariadicParameter: Parameter ``name`` of ``function``, with how the body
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
    undecidable = _VariadicParameter(name, undecidable=True, used=True, read_keys=frozenset(), key_destinations={})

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
    return _VariadicParameter(
        name,
        undecidable=references > len(read_keys),
        used=references > 0,
        read_keys=frozenset(read_keys),
        key_destinations=key_destinations,
    )


@dataclass(frozen=True)
class _CallSignature:
    """How a function binds the arguments of a call.

    Attributes:
        parameters (tuple[griffe.Parameter, ...]): Parameters receiving the call
            arguments, i.e. without the implicit ``self`` or ``cls``.
        positional (tuple[griffe.Parameter, ...]): Named parameters that can
            receive a positional argument, in order.
        var_positional (_VariadicParameter | None): The ``*args`` parameter, or
            ``None`` without one.
        var_keyword (_VariadicParameter | None): The ``**kwargs`` parameter, or
            ``None`` without one.

    """

    parameters: tuple[griffe.Parameter, ...]
    positional: tuple[griffe.Parameter, ...]
    var_positional: _VariadicParameter | None
    var_keyword: _VariadicParameter | None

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


def _call_signature(function: griffe.Function) -> _CallSignature:
    """Return how a function binds the arguments of a call.

    Args:
        function (griffe.Function): Function or method whose call signature is
            returned.

    Returns:
        _CallSignature: How ``function`` binds the arguments of a call.

    """
    # Take the parameters the function declares
    parameters = tuple(function.parameters)

    # Drop the implicit `self` or `cls`, which calls don't pass
    parent = function.parent
    if parameters and parent is not None and parent.is_class and "staticmethod" not in function.labels:
        parameters = parameters[1:]

    # Analyze how the body uses `*args` and `**kwargs`
    variadic_parameters = {
        p.kind: _variadic_parameter(function, p.name) for p in parameters if p.kind in _VARIADIC_PARAMETER_KINDS
    }

    # Return
    return _CallSignature(
        parameters=parameters,
        positional=tuple(p for p in parameters if p.kind in _POSITIONAL_PARAMETER_KINDS),
        var_positional=variadic_parameters.get(griffe.ParameterKind.var_positional),
        var_keyword=variadic_parameters.get(griffe.ParameterKind.var_keyword),
    )


# ---------------------------------------------------------------------------
# Call breakages
# ---------------------------------------------------------------------------


def _keyword_breakage(
    keyword: str,
    signature: _CallSignature,
    make_breakage: Callable[..., SignatureBreakage],
) -> SignatureBreakage | None:
    """Detect how passing a keyword argument breaks against a signature.

    Args:
        keyword (str): Name of the keyword argument.
        signature (_CallSignature): Signature to check the keyword argument against.
        make_breakage (Callable[..., SignatureBreakage]): Factory of
            :class:`SignatureBreakage`, taking only the breakage-specific fields,
            such as ``kind``.

    Returns:
        SignatureBreakage | None: Breakage of passing ``keyword``, or ``None``
            when ``signature`` may accept ``keyword``.

    """
    # Rule out keyword arguments a named parameter accepts
    if keyword in signature.named_keywords:
        return None

    # Report keyword arguments rejected for lack of `**kwargs`
    if signature.var_keyword is None:
        return make_breakage(kind=SignatureBreakageKind.KEYWORD_REJECTED, parameter=keyword)

    # Report keyword arguments landing in a `**kwargs` that never reads them
    if not signature.var_keyword.undecidable and keyword not in signature.var_keyword.read_keys:
        return make_breakage(kind=SignatureBreakageKind.KEYWORD_IGNORED, parameter=keyword)

    # Rule out keyword arguments `**kwargs` reads, or uses in ways that can't be known
    return None


def _unknown_keywords_breakage(
    expected: _CallSignature,
    actual: _CallSignature,
    make_breakage: Callable[..., SignatureBreakage],
) -> SignatureBreakage | None:
    """Detect whether arbitrary keyword arguments accepted by a signature break against another one.

    Args:
        expected (_CallSignature): Signature that calls are written against.
        actual (_CallSignature): Signature to check the arbitrary keyword arguments against.
        make_breakage (Callable[..., SignatureBreakage]): Factory of
            :class:`SignatureBreakage`, taking only the breakage-specific fields,
            such as ``kind``.

    Returns:
        SignatureBreakage | None: Breakage of passing ``actual`` the arbitrary
            keyword arguments that ``expected`` accepts, or ``None`` when
            ``actual`` accepts them too.

    """
    # Rule out calls that couldn't pass arbitrary keyword arguments, or still can
    if expected.var_keyword is None or actual.var_keyword is not None:
        return None

    # Report breakages
    return make_breakage(
        kind=SignatureBreakageKind.UNKNOWN_KEYWORDS_REJECTED,
        known_keywords=tuple(sorted({*actual.named_keywords, *expected.accepted_keywords})),
    )


def _positional_breakage(
    position: int,
    intended_parameter: str,
    signature: _CallSignature,
    make_breakage: Callable[..., SignatureBreakage],
) -> SignatureBreakage | None:
    """Detect how a positional argument breaks against a signature.

    Args:
        position (int): Zero-based position of the argument.
        intended_parameter (str): Name of the parameter the argument is meant to set.
        signature (_CallSignature): Signature to check the positional argument against.
        make_breakage (Callable[..., SignatureBreakage]): Factory of
            :class:`SignatureBreakage`, taking only the breakage-specific fields,
            such as ``kind``.

    Returns:
        SignatureBreakage | None: Breakage of the positional argument at
            ``position``, or ``None`` when that argument may still set
            ``intended_parameter``.

    """
    # Find the parameter the argument binds to
    bound_parameter = (
        signature.positional[position] if position < len(signature.positional) else signature.var_positional
    )

    # Report arguments with no parameter to bind to
    if bound_parameter is None:
        return make_breakage(
            kind=SignatureBreakageKind.POSITIONAL_REJECTED,
            parameter=intended_parameter,
            position=position,
        )

    # Rule out arguments that still set the intended parameter
    if bound_parameter.name == intended_parameter:
        return None

    # Report arguments landing in an `*args` the body never uses
    if isinstance(bound_parameter, _VariadicParameter):
        if bound_parameter.used:
            return None
        return make_breakage(
            kind=SignatureBreakageKind.POSITIONAL_IGNORED,
            parameter=intended_parameter,
            position=position,
        )

    # Report a differently named parameter only when a `**kwargs` shim sends the intended one elsewhere,
    # since otherwise it may be a rename
    destinations = signature.var_keyword.key_destinations.get(intended_parameter) if signature.var_keyword else None
    if destinations and bound_parameter.name not in destinations:
        return make_breakage(
            kind=SignatureBreakageKind.POSITIONAL_REBOUND,
            parameter=intended_parameter,
            position=position,
            rebound_parameter=bound_parameter.name,
        )

    return None


def _replaces_removed_parameter(position: int | None, old: _CallSignature, new: _CallSignature) -> bool:
    """Return whether a parameter added to a signature replaces a required parameter removed from it.

    Args:
        position (int | None): Zero-based position of the added parameter, or
            ``None`` when it is keyword-only.
        old (_CallSignature): Signature before the parameter at ``position`` was
            added.
        new (_CallSignature): Signature the parameter at ``position`` was added to.

    Returns:
        bool: Whether the parameter added at ``position`` replaces a required
            parameter that ``new`` removed from ``old``.

    """
    # Rule out a `**kwargs` accepting the removed name, which leaves the added parameter unset
    if new.var_keyword is not None:
        return False

    # Take the parameters the added one may replace: the one at its position, or any keyword-only one
    if position is None:
        candidates = [p for p in old.parameters if p.kind is griffe.ParameterKind.keyword_only]
    else:
        candidates = old.positional[position : position + 1]

    # Check whether one of them was required and removed
    return any(p.required and new.parameter(p.name) is None for p in candidates)


def _required_breakages(
    expected: _CallSignature,
    actual: _CallSignature,
    make_breakage: Callable[..., SignatureBreakage],
) -> list[SignatureBreakage]:
    """Detect the parameters that ``actual`` requires but calls written against ``expected`` don't pass.

    For example, a parameter that ``actual`` adds without a default value.

    Args:
        expected (_CallSignature): Signature that calls are written against.
        actual (_CallSignature): Signature whose required parameters are checked.
        make_breakage (Callable[..., SignatureBreakage]): Factory of
            :class:`SignatureBreakage`, taking only the breakage-specific fields,
            such as ``kind``.

    Returns:
        list[SignatureBreakage]: One breakage for each parameter that ``actual``
            requires but calls written against ``expected`` don't pass.

    """
    breakages = []

    # Collect one breakage per required parameter calls don't pass
    for parameter in actual.parameters:
        # Rule out the parameters calls don't have to pass
        if parameter.kind in _VARIADIC_PARAMETER_KINDS or not parameter.required:
            continue

        # Look the parameter up in both signatures
        position = actual.position(parameter.name)
        expected_parameter = expected.parameter(parameter.name)

        # Rule out a parameter taking the place of a required one, which calls already pass
        if expected_parameter is None and _replaces_removed_parameter(position, expected, actual):
            continue

        # Rule out a parameter calls already had to pass, unless it moved out of reach of its positional argument
        if expected_parameter is not None and expected_parameter.required:
            expected_position = expected.position(parameter.name)
            if position is None or expected_position is None or position <= expected_position:
                continue

        # Report the parameter
        breakages.append(
            make_breakage(kind=SignatureBreakageKind.ARGUMENT_REQUIRED, parameter=parameter.name, position=position),
        )

    return breakages


def _call_breakages(
    old_function: griffe.Function,
    new_function: griffe.Function,
    make_breakage: Callable[..., SignatureBreakage],
) -> list[SignatureBreakage]:
    """Detect how calls written against ``old_function`` break against ``new_function``.

    Args:
        old_function (griffe.Function): Function that calls are written against.
        new_function (griffe.Function): Function to check the calls against.
        make_breakage (Callable[..., SignatureBreakage]): Factory of
            :class:`SignatureBreakage`, taking only the breakage-specific fields,
            such as ``kind``.

    Returns:
        list[SignatureBreakage]: The ways calls written against ``old_function``
            break against ``new_function``.

    """
    # Read how each version of the function binds call arguments
    old, new = _call_signature(old_function), _call_signature(new_function)

    # Check keyword arguments: named parameters, plus keys a `**kwargs` shim read
    breakages = [_keyword_breakage(keyword, new, make_breakage) for keyword in old.accepted_keywords]

    # Check arbitrary keyword arguments
    breakages.append(_unknown_keywords_breakage(old, new, make_breakage))

    # Check positional arguments
    positional_breakages = (
        _positional_breakage(position, parameter.name, new, make_breakage)
        for position, parameter in enumerate(old.positional)
    )
    positional_breakage = next(filter(None, positional_breakages), None)
    if positional_breakage is None and old.var_positional is not None and new.var_positional is None:
        positional_breakage = make_breakage(
            kind=SignatureBreakageKind.POSITIONAL_REJECTED,
            parameter=old.var_positional.name,
            position=len(new.positional),
        )
    breakages.append(positional_breakage)

    # Check required parameters
    breakages.extend(_required_breakages(old, new, make_breakage))

    # Check whether the function became a coroutine function
    if "async" in new_function.labels and "async" not in old_function.labels:
        breakages.append(make_breakage(kind=SignatureBreakageKind.BECAME_COROUTINE))

    # Return only breakages
    return [breakage for breakage in breakages if breakage is not None]


# ---------------------------------------------------------------------------
# Find signature breakages
# ---------------------------------------------------------------------------


def _holds_value(attribute: griffe.Attribute) -> bool:
    """Return whether reading an attribute provably gives a value rather than a method.

    Args:
        attribute (griffe.Attribute): Griffe attribute.

    Returns:
        bool: Whether reading ``attribute`` provably gives a value rather than a
            method.

    """
    return "property" in attribute.labels or isinstance(
        attribute.value,
        str | griffe.ExprDict | griffe.ExprList | griffe.ExprSet | griffe.ExprTuple,
    )


def _find_signature_breakages(
    v_new: str,
    old_results: PythonAnalysisResult,
    new_results: PythonAnalysisResult,
) -> list[SignatureBreakage]:
    """Detect the breakages caused by the signature changes between two OctoPrint versions.

    Args:
        v_new (str): The newer OctoPrint version string.
        old_results (PythonAnalysisResult): Analysis result of the older OctoPrint version.
        new_results (PythonAnalysisResult): Analysis result of the newer OctoPrint version.

    Returns:
        list[SignatureBreakage]: The ways calls and accesses written against the
            older OctoPrint version break against the newer one.

    """
    breakages = []

    # Take the properties of the newer version returning a callable shim
    new_property_shims = new_results.callable_property_shims

    # Walk the modules and classes of the older version, starting from its root module
    parents: list[griffe.Object] = [old_results.griffe_module]
    while parents:
        parent = parents.pop()
        for old_member in parent.members.values():
            # Rule out aliases, checked where defined, and private members other than the constructor `__init__`
            if isinstance(old_member, griffe.Alias) or (
                old_member.name.startswith("_") and old_member.name != "__init__"
            ):
                continue

            # Walk into modules and classes
            if old_member.is_module or old_member.is_class:
                parents.append(old_member)
                continue

            # Rule out members the newer version lacks, or whose definition may not match the member at run time
            new_member = _member_from_ref(new_results.griffe_module, old_member.path)
            if new_member is None or not (has_reliable_definition(old_member) and has_reliable_definition(new_member)):
                continue

            # Build the breakage factory for the member
            class_name = parent.name if parent.is_class else None
            module_path = griffe_mod_path(old_member)
            make_breakage = partial(
                SignatureBreakage,
                name=old_member.name,
                since=v_new,
                class_name=class_name,
                module_path=module_path,
            )

            # Add the breakages of the member, depending on what it is in each version
            match old_member, new_member:
                # Add the call breakages of a member that is still a function
                case griffe.Function(), griffe.Function():
                    breakages.extend(_call_breakages(old_member, new_member, make_breakage))

                # Add the breakage of a function that became a property without a callable shim
                case griffe.Function(), _ if (
                    "property" in new_member.labels
                    and (module_path, class_name, old_member.name) not in new_property_shims
                ):
                    breakages.append(make_breakage(kind=SignatureBreakageKind.CALL_FORM_REMOVED))

                # Add the breakage of a property or value attribute that became a function
                case griffe.Attribute(), griffe.Function() if _holds_value(old_member):
                    breakages.append(make_breakage(kind=SignatureBreakageKind.VALUE_FORM_REMOVED))

    # Add the breakages of the properties that stopped returning a callable shim
    breakages.extend(_find_removed_call_forms(v_new, old_results.callable_property_shims, new_property_shims))

    # Report breakages
    return breakages


def _find_removed_call_forms(
    v_new: str,
    old_property_shims: set[tuple[str, str, str]],
    new_property_shims: set[tuple[str, str, str]],
) -> list[SignatureBreakage]:
    """Detect properties that stopped being callable between OctoPrint versions, because their callable shim is gone.

    Args:
        v_new (str): The newer OctoPrint version string.
        old_property_shims (set[tuple[str, str, str]]): Properties of the older
            version returning a callable shim, as ``(module_path, class_name, name)``
            triples.
        new_property_shims (set[tuple[str, str, str]]): Properties of the newer
            version returning a callable shim, as ``(module_path, class_name, name)``
            triples.

    Returns:
        list[SignatureBreakage]: One breakage per property whose callable shim is
            gone.

    """
    return [
        SignatureBreakage(
            name=name,
            kind=SignatureBreakageKind.CALL_FORM_REMOVED,
            since=v_new,
            class_name=class_name,
            module_path=module_path,
        )
        for module_path, class_name, name in old_property_shims - new_property_shims
    ]


# ---------------------------------------------------------------------------
# Restate for the latest OctoPrint version
# ---------------------------------------------------------------------------


def _access_form_breakage_holds(
    breakage: SignatureBreakage,
    latest_member: griffe.Object | griffe.Alias,
    latest_property_shims: set[tuple[str, str, str]],
) -> bool:
    """Return whether a breakage in how a member is accessed holds in the latest OctoPrint version.

    Args:
        breakage (SignatureBreakage): Breakage of kind ``CALL_FORM_REMOVED`` or
            ``VALUE_FORM_REMOVED``.
        latest_member (griffe.Object | griffe.Alias): Member ``breakage`` is
            about, as defined in the OctoPrint version to check ``breakage``
            against.
        latest_property_shims (set[tuple[str, str, str]]): Properties returning
            a callable shim in the OctoPrint version to check ``breakage``
            against, as ``(module_path, class_name, name)`` triples.

    Returns:
        bool: Whether ``breakage`` still holds in the OctoPrint version of ``latest_member``.

    """
    # Check whether a member that stopped being callable is still not callable
    if breakage.kind is SignatureBreakageKind.CALL_FORM_REMOVED:
        return not (
            isinstance(latest_member, griffe.Function)
            or (breakage.module_path, breakage.class_name, breakage.name) in latest_property_shims
        )

    # Check whether a member that stopped being readable as a value is still a method
    return isinstance(latest_member, griffe.Function)


def _restate_required_breakage(
    parameter: str,
    position: int | None,
    base: _CallSignature,
    latest: _CallSignature,
    make_breakage: Callable[..., SignatureBreakage],
) -> SignatureBreakage | None:
    """Restate a required argument breakage for the latest OctoPrint version.

    Args:
        parameter (str): Name of the parameter the breakage is about.
        position (int | None): Zero-based position of the positional argument
            that sets ``parameter``, or ``None`` when no positional argument can
            set ``parameter``.
        base (_CallSignature): Signature that calls are written against.
        latest (_CallSignature): Signature to restate the breakage for.
        make_breakage (Callable[..., SignatureBreakage]): Factory of
            :class:`SignatureBreakage`, taking only the breakage-specific fields,
            such as ``kind``.

    Returns:
        SignatureBreakage | None: Breakage of the calls lacking ``parameter``,
            or its replacement, in ``latest``, or ``None`` when ``latest``
            requires neither.

    """
    # Look the parameter up in the latest signature
    latest_parameter = latest.parameter(parameter)

    # Take the new parameter at the same position when the latest signature lacks the parameter
    if latest_parameter is None and position is not None and position < len(latest.positional):
        candidate = latest.positional[position]
        if base.parameter(candidate.name) is None:
            latest_parameter = candidate

    # Rule out a parameter the latest signature doesn't require
    if latest_parameter is None or latest_parameter.kind in _VARIADIC_PARAMETER_KINDS or not latest_parameter.required:
        return None

    # Report the breakage
    return make_breakage(
        kind=SignatureBreakageKind.ARGUMENT_REQUIRED,
        parameter=latest_parameter.name,
        position=latest.position(latest_parameter.name),
    )


def _restate_keyword_breakage(
    keyword: str,
    base: _CallSignature,
    latest: _CallSignature,
    make_breakage: Callable[..., SignatureBreakage],
) -> SignatureBreakage | None:
    """Restate a keyword argument breakage for the latest OctoPrint version.

    Args:
        keyword (str): Name of the keyword argument.
        base (_CallSignature): Signature that calls are written against.
        latest (_CallSignature): Signature to restate the breakage for.
        make_breakage (Callable[..., SignatureBreakage]): Factory of
            :class:`SignatureBreakage`, taking only the breakage-specific fields,
            such as ``kind``.

    Returns:
        SignatureBreakage | None: Breakage of the calls passing ``keyword`` to
            ``latest``, or ``None`` when ``latest`` may accept ``keyword``.

    """
    # Check the keyword argument against the latest signature
    keyword_breakage = _keyword_breakage(keyword, latest, make_breakage)

    # Report the keyword argument breakage, unless `**kwargs` now absorbs a keyword that set a required parameter
    base_parameter = base.parameter(keyword)
    absorbed = latest.var_keyword is not None and keyword not in latest.named_keywords
    if not absorbed or base_parameter is None or not base_parameter.required:
        return keyword_breakage

    # Report the new required parameter replacing the keyword, falling back to the keyword argument breakage
    required_breakage = _restate_required_breakage(keyword, base.position(keyword), base, latest, make_breakage)
    return required_breakage or keyword_breakage


def _restate_call_breakage(
    breakage: SignatureBreakage,
    base: _CallSignature,
    latest: _CallSignature,
) -> SignatureBreakage | None:
    """Restate a breakage about call arguments for the latest OctoPrint version.

    Args:
        breakage (SignatureBreakage): Breakage about keyword, positional or required
            arguments.
        base (_CallSignature): Signature that calls are written against.
        latest (_CallSignature): Signature to restate ``breakage`` for.

    Returns:
        SignatureBreakage | None: ``breakage`` restated for ``latest``, or
            ``None`` when ``latest`` undid ``breakage``.

    """
    # Build the breakage factory for the member
    make_breakage = partial(
        SignatureBreakage,
        name=breakage.name,
        since=breakage.since,
        class_name=breakage.class_name,
        module_path=breakage.module_path,
    )

    # Restate arbitrary keyword argument breakages
    if breakage.kind is SignatureBreakageKind.UNKNOWN_KEYWORDS_REJECTED:
        return _unknown_keywords_breakage(base, latest, make_breakage)

    # Report breakages without a parameter unchanged, since they can't be restated
    if breakage.parameter is None:
        return breakage

    # Restate required argument breakages
    if breakage.kind is SignatureBreakageKind.ARGUMENT_REQUIRED:
        return _restate_required_breakage(breakage.parameter, breakage.position, base, latest, make_breakage)

    # Restate positional argument breakages
    if breakage.kind in _POSITIONAL_BREAKAGE_KINDS and breakage.position is not None:
        return _positional_breakage(breakage.position, breakage.parameter, latest, make_breakage)

    # Restate keyword argument breakages
    return _restate_keyword_breakage(breakage.parameter, base, latest, make_breakage)


def _restate_signature_breakage(
    breakage: SignatureBreakage,
    base_results: PythonAnalysisResult,
    latest_results: PythonAnalysisResult,
) -> SignatureBreakage | None:
    """Restate a breakage for the latest OctoPrint version.

    Args:
        breakage (SignatureBreakage): Breakage to restate.
        base_results (PythonAnalysisResult): Analysis result of the OctoPrint
            version that calls are written against.
        latest_results (PythonAnalysisResult): Analysis result of the OctoPrint
            version to restate ``breakage`` for.

    Returns:
        SignatureBreakage | None: ``breakage`` restated for the OctoPrint
            version of ``latest_results``, ``breakage`` itself when ``breakage``
            can't be checked against ``latest_results``, or ``None`` when
            ``breakage`` may no longer hold.

    """
    # Look the member up in both versions
    ref = _ref_from_breakage(breakage)
    base_member = _member_from_ref(base_results.griffe_module, ref)
    latest_member = _member_from_ref(latest_results.griffe_module, ref)

    # Report the breakage unchanged when the latest version lacks the member: removal rules cover it
    if latest_member is None:
        return breakage

    # Rule out breakages whose member may be defined differently at run time in either version
    if not all(has_reliable_definition(member) for member in (base_member, latest_member) if member is not None):
        return None

    # Restate breakages about whether the member is called or read
    if breakage.kind in _ACCESS_FORM_BREAKAGE_KINDS:
        holds = _access_form_breakage_holds(breakage, latest_member, latest_results.callable_property_shims)
        return breakage if holds else None

    # Report the breakage unchanged when the member isn't a function in both versions: access form breakages cover it
    if not isinstance(base_member, griffe.Function) or not isinstance(latest_member, griffe.Function):
        return breakage

    # Restate the breakage of a member that became a coroutine function
    if breakage.kind is SignatureBreakageKind.BECAME_COROUTINE:
        return breakage if "async" in latest_member.labels else None

    # Restate breakages about call arguments
    return _restate_call_breakage(breakage, _call_signature(base_member), _call_signature(latest_member))


# ---------------------------------------------------------------------------
# Rule generation
# ---------------------------------------------------------------------------


def _callee_prefixes(breakage: SignatureBreakage, receivers_map: dict[str, list[str]]) -> list[str]:
    """Build the expressions plugins use to reach the member of a signature breakage.

    Args:
        breakage (SignatureBreakage): Breakage about the member to reach.
        receivers_map (dict[str, list[str]]): Class -> receiver-variables mapping.

    Returns:
        list[str]: Semgrep expressions reaching the member of ``breakage``,
            or an empty list when no reliable expression can be produced.

    """
    # Reach a constructor through every receiver of its class, each a possible target of an instantiation
    if (constructor_class := breakage.constructor_class) is not None:
        return list(receivers_map.get(constructor_class, [constructor_class]))

    # Reach a class member through every receiver of its class
    if breakage.class_name:
        return member_access_expressions(breakage.name, receivers_map.get(breakage.class_name, []))

    # Reach a module-level member through its module path
    return [f"{breakage.module_path}.{breakage.name}"]


def _pattern_body(breakage: SignatureBreakage, prefixes: list[str]) -> dict:
    """Build the Semgrep pattern block matching the code a breakage affects.

    Args:
        breakage (SignatureBreakage): Breakage to build the pattern block for.
        prefixes (list[str]): Semgrep expressions reaching the member of
            ``breakage``.

    Returns:
        dict: Semgrep pattern block matching the code ``breakage`` affects, e.g.
            ``{"pattern": ...}`` or ``{"patterns": [...]}``.

    """
    arguments: str | None = "..."
    clauses = []

    # Match the calls passing the keyword argument
    if breakage.kind in _KEYWORD_BREAKAGE_KINDS:
        arguments = f"..., {breakage.parameter}=$V, ..."
    # Match the calls passing the positional argument
    elif breakage.kind in _POSITIONAL_BREAKAGE_KINDS:
        arguments = f"{positional_arguments_pattern((breakage.position or 0) + 1)}, ..."
        clauses = list(EXCLUDE_CALLS_WITH_UNPACKED_ARGUMENTS)
    # Leave out the calls passing the parameter by name, or enough positional arguments to reach it
    elif breakage.kind is SignatureBreakageKind.ARGUMENT_REQUIRED:
        clauses = [{"pattern-not": f"$CALLEE(..., {breakage.parameter}=$V, ...)"}]
        if breakage.position is not None:
            clauses.append({"pattern-not": f"$CALLEE({positional_arguments_pattern(breakage.position + 1)}, ...)"})
        clauses += EXCLUDE_CALLS_WITH_UNPACKED_ARGUMENTS
    # Match the calls passing any keyword argument
    elif breakage.kind is SignatureBreakageKind.UNKNOWN_KEYWORDS_REJECTED:
        arguments = "..., $KEYWORD=$V, ..."
        if breakage.known_keywords:
            clauses = [
                {
                    "metavariable-regex": {
                        "metavariable": "$KEYWORD",
                        "regex": f"(?!(?:{'|'.join(breakage.known_keywords)})$)",
                    },
                },
            ]
    # Match the reads of the member, leaving out calls to it
    elif breakage.kind is SignatureBreakageKind.VALUE_FORM_REMOVED:
        arguments = None
        clauses = [{"pattern-not-inside": f"{prefix}(...)"} for prefix in prefixes]
    # Leave out the awaited calls
    elif breakage.kind is SignatureBreakageKind.BECAME_COROUTINE:
        clauses = [{"pattern-not-inside": "await $AWAITED"}]

    # Match the member through any of the prefixes
    positive_block = pattern_either(
        [{"pattern": prefix if arguments is None else f"{prefix}({arguments})"} for prefix in prefixes],
    )

    # Return the matches, narrowed by the clauses
    return {"patterns": [positive_block, *clauses]} if clauses else positive_block


def _messages(breakage: SignatureBreakage) -> tuple[str, str]:
    """Build the message and the suggestion of a signature change rule.

    Args:
        breakage (SignatureBreakage): Breakage to describe.

    Returns:
        tuple[str, str]: A ``(message, suggestion)`` tuple, where ``message``
            describes ``breakage`` and ``suggestion`` says how to update the code
            ``breakage`` affects.

    """
    # Name the member in the message, and the call to update in the suggestion
    ref = _ref_from_breakage(breakage)
    if breakage.constructor_class is not None:
        subject, callee = f"`{ref}` constructor", f"`{ref}(...)`"
    else:
        self_hint = format_plugin_self_hint(breakage.class_name, breakage.name)
        subject = callee = f"`{ref}`{f' {self_hint}' if self_hint else ''}"

    # Describe the positional arguments the member still accepts
    position = breakage.position or 0
    if position == 0:
        positional_limit = "no longer accepts positional arguments"
    else:
        positional_limit = f"no longer accepts more than {position} positional argument{'s' if position > 1 else ''}"

    # Describe each kind of breakage
    messages = {
        SignatureBreakageKind.KEYWORD_REJECTED: (
            f"Since OctoPrint {breakage.since}, {subject} no longer accepts the keyword argument "
            f"`{breakage.parameter}`."
        ),
        SignatureBreakageKind.KEYWORD_IGNORED: (
            f"Since OctoPrint {breakage.since}, {subject} silently ignores the keyword argument `{breakage.parameter}`."
        ),
        SignatureBreakageKind.POSITIONAL_REJECTED: f"Since OctoPrint {breakage.since}, {subject} {positional_limit}.",
        SignatureBreakageKind.POSITIONAL_IGNORED: (
            f"Since OctoPrint {breakage.since}, {subject} silently ignores positional argument {position + 1}, "
            f"which set `{breakage.parameter}` in earlier versions."
        ),
        SignatureBreakageKind.POSITIONAL_REBOUND: (
            f"Since OctoPrint {breakage.since}, positional argument {position + 1} of {subject} is "
            f"`{breakage.rebound_parameter}` instead of `{breakage.parameter}`: calls written for earlier versions "
            f"pass their `{breakage.parameter}` value as `{breakage.rebound_parameter}`."
        ),
        SignatureBreakageKind.ARGUMENT_REQUIRED: (
            f"Since OctoPrint {breakage.since}, {subject} requires the argument `{breakage.parameter}`."
        ),
        SignatureBreakageKind.UNKNOWN_KEYWORDS_REJECTED: (
            f"Since OctoPrint {breakage.since}, {subject} no longer accepts arbitrary keyword arguments."
        ),
        SignatureBreakageKind.CALL_FORM_REMOVED: (
            f"Since OctoPrint {breakage.since}, {subject} is no longer callable: it returns a plain value, so "
            f"`{breakage.name}()` raises `TypeError`."
        ),
        SignatureBreakageKind.VALUE_FORM_REMOVED: (
            f"Since OctoPrint {breakage.since}, {subject} is a method: reading `{breakage.name}` returns the "
            "method itself instead of a value."
        ),
        SignatureBreakageKind.BECAME_COROUTINE: (
            f"Since OctoPrint {breakage.since}, {subject} is a coroutine function: calling it returns a coroutine "
            "that does nothing until awaited."
        ),
    }

    # Suggest how to fix each kind of breakage
    suggestions = {
        SignatureBreakageKind.CALL_FORM_REMOVED: (
            f"Read `{breakage.name}` as an attribute instead of calling `{breakage.name}()`."
        ),
        SignatureBreakageKind.VALUE_FORM_REMOVED: f"Call `{breakage.name}()` instead of reading `{breakage.name}`.",
        SignatureBreakageKind.BECAME_COROUTINE: f"Await the call to `{breakage.name}(...)`.",
    }
    default_suggestion = f"Update the call to {callee} to match its new signature."

    # Return the message and the suggestion for the kind of the breakage
    return messages[breakage.kind], suggestions.get(breakage.kind, default_suggestion)


def _make_rule(
    breakage: SignatureBreakage,
    rule_id: str,
    receivers_map: dict[str, list[str]],
) -> dict | None:
    """Create a Semgrep signature change rule.

    Args:
        breakage (SignatureBreakage): The breakage to convert into a rule.
        rule_id (str): Unique rule identifier (e.g. ``"BRK-PY-SIG-0001"``).
        receivers_map (dict[str, list[str]]): Class -> receiver-variables mapping.

    Returns:
        dict | None: A Semgrep rule dict, or ``None`` if no valid patterns
            can be built.

    Examples:
        >>> breakage = SignatureBreakage(
        ...     name="add_file",
        ...     kind=SignatureBreakageKind.KEYWORD_REJECTED,
        ...     since="1.11.0",
        ...     class_name="FileManager",
        ...     module_path="octoprint.filemanager",
        ...     parameter="links",
        ... )
        >>> rule = _make_rule(
        ...     breakage,
        ...     rule_id="BRK-PY-SIG-0001",
        ...     receivers_map={"FileManager": ["FileManager", "_file_manager"]},
        ... )
        >>> from pprint import pprint
        >>> pprint(rule, sort_dicts=False, width=100)
        {'id': 'BRK-PY-SIG-0001',
         'message': 'Since OctoPrint 1.11.0, `octoprint.filemanager.FileManager.add_file` (commonly '
                    'accessed by plugins as `self._file_manager.add_file`) no longer accepts the keyword '
                    'argument `links`.',
         'languages': ['python'],
         'severity': 'HIGH',
         'pattern-either': [{'pattern': 'FileManager.add_file(..., links=$V, ...)'},
                            {'pattern': '$X._file_manager.add_file(..., links=$V, ...)'}],
         'metadata': {'type': 'breaking',
                      'since': '1.11.0',
                      'suggestion': 'Update the call to `octoprint.filemanager.FileManager.add_file` '
                                    '(commonly accessed by plugins as `self._file_manager.add_file`) to '
                                    'match its new signature.',
                      '_kind': 'keyword_rejected',
                      '_parameter': 'links',
                      '_ref': 'octoprint.filemanager.FileManager.add_file'}}

    """
    # Find the expressions reaching the member
    prefixes = _callee_prefixes(breakage, receivers_map)
    if not prefixes:
        return None

    # Describe the breakage
    message, suggestion = _messages(breakage)

    # Build rule metadata
    metadata = {
        "type": RuleFile.python_signature_change.value.rules_type,
        "since": breakage.since,
        "suggestion": suggestion,
        "_kind": breakage.kind.value,
    }
    if breakage.parameter is not None:
        metadata["_parameter"] = breakage.parameter
    if breakage.position is not None:
        metadata["_position"] = breakage.position

    # Build the rule
    return build_rule(
        rule_id=rule_id,
        ref=_ref_from_breakage(breakage),
        message=message,
        pattern_body=_pattern_body(breakage, prefixes),
        metadata=metadata,
        severity=RuleFile.python_signature_change.value.severity,
        languages=["python"],
    )


def _generate_rules(
    breakages: list[SignatureBreakage],
    existing_rules: list[dict],
    class_hierarchy: dict[str, list[str]],
) -> tuple[list[dict], int]:
    """Generate new signature change rules, deduplicating against existing rules.

    Args:
        breakages (list[SignatureBreakage]): Breakages to generate rules for.
        existing_rules (list[dict]): Already-generated signature change rules
            to deduplicate against.
        class_hierarchy (dict[str, list[str]]): Class -> base-names mapping
            for receiver inheritance.

    Returns:
        tuple[list[dict], int]: A ``(new_rules, skipped_count)`` tuple where
            ``new_rules`` is the list of freshly-generated rule dicts and
            ``skipped_count`` is the number of breakages that already had a
            matching rule.

    Examples:
        >>> breakages = [
        ...     SignatureBreakage(
        ...         name="add_file",
        ...         kind=SignatureBreakageKind.KEYWORD_REJECTED,
        ...         since="1.11.0",
        ...         class_name="FileManager",
        ...         module_path="octoprint.filemanager",
        ...         parameter="links",
        ...     ),
        ... ]
        >>> new_rules, skipped = _generate_rules(breakages=breakages, existing_rules=[], class_hierarchy={})
        >>> len(new_rules)
        1

    """
    new_rules = []
    skipped = 0

    existing_patterns = {pattern_sig_from_rule(r) for r in existing_rules}

    receivers_map = get_receivers_map(class_hierarchy)
    next_id = next_rule_id(existing_rules, RuleFile.python_signature_change.value.id_prefix)
    generated_patterns = set()

    # Filter out duplicate breakages affecting the same member on both
    # a base class and its subclass, keeping only the base class breakage.
    filtered_breakages = filter_subclass_duplicates(breakages, class_hierarchy)

    # Sort breakages so base classes come before subclasses. When multiple
    # breakages produce the same Semgrep pattern, the first one wins the dedup.
    # Preferring base classes yields better messages.
    sorted_breakages = sorted(
        filtered_breakages,
        key=lambda c: (
            # Fewer ancestors = base class, preferred in dedup for clearer messages
            ancestry_depth(c.class_name, class_hierarchy) if c.class_name else 0,
            build_fqn(c.name, c.class_name, c.module_path),
            c.kind.value,
            c.parameter or "",
            c.position if c.position is not None else -1,
        ),
    )

    for breakage in sorted_breakages:
        rule = _make_rule(breakage, f"{RuleFile.python_signature_change.value.id_prefix}-{next_id:04d}", receivers_map)
        if rule is None:
            continue

        pattern_sig = pattern_sig_from_rule(rule)
        if pattern_sig in generated_patterns:
            continue

        if pattern_sig in existing_patterns:
            skipped += 1
            continue

        generated_patterns.add(pattern_sig)
        new_rules.append(rule)
        next_id += 1

    return new_rules, skipped


# ---------------------------------------------------------------------------
# Restate existing rules
# ---------------------------------------------------------------------------


def _breakage_from_rule(rule: dict, module: griffe.Module) -> SignatureBreakage | None:
    """Rebuild the breakage a signature change rule reports.

    Args:
        rule (dict): Signature change rule, with its breakage stored in its
            metadata.
        module (griffe.Module): Griffe module to look up the member of
            ``rule`` in.

    Returns:
        SignatureBreakage | None: Breakage that ``rule`` reports, or ``None`` when
            ``module`` doesn't define the member ``rule`` refers to.

    """
    # Look up the member the rule refers to
    member = _member_from_ref(module, ref_from_rule(rule))
    if member is None:
        return None

    # Rebuild the breakage from the member and the metadata of the rule
    metadata = rule["metadata"]
    parent = member.parent
    breakage = SignatureBreakage(
        name=member.name,
        kind=SignatureBreakageKind(metadata["_kind"]),
        since=metadata["since"],
        class_name=parent.name if parent is not None and parent.is_class else None,
        module_path=griffe_mod_path(member),
        parameter=metadata.get("_parameter"),
        position=metadata.get("_position"),
    )

    # Return the breakage only if its member is the one the rule refers to
    return breakage if _ref_from_breakage(breakage) == ref_from_rule(rule) else None


def restate_signature_change_rule(
    rule: dict,
    versions: list[str],
    python_analysis_results: dict[str, PythonAnalysisResult],
) -> dict | None:
    """Restate a signature change rule for the latest OctoPrint version.

    Versions after the one where a breakage appeared may undo the breakage, or
    change how it affects calls written for earlier versions.

    Args:
        rule (dict): Signature change rule, with its breakage stored in its
            metadata.
        versions (list[str]): Analyzed OctoPrint versions, oldest first.
        python_analysis_results (dict[str, PythonAnalysisResult]): Analysis
            result of each OctoPrint version.

    Returns:
        dict | None: ``rule`` rebuilt, with the same ID, from its breakage
            restated for the latest version, ``rule`` itself when its breakage
            can't be restated, or ``None`` when its breakage may no longer hold.

    """
    # Keep the rule when no version before `since` was analyzed
    since = rule["metadata"]["since"]
    if since not in versions[1:]:
        return rule

    # Rebuild the breakage of the rule
    base_results = python_analysis_results[versions[versions.index(since) - 1]]
    breakage = _breakage_from_rule(rule, base_results.griffe_module)
    if breakage is None:
        return rule

    # Restate the breakage for the latest version
    restated_breakage = _restate_signature_breakage(breakage, base_results, python_analysis_results[versions[-1]])
    if restated_breakage is None:
        return None

    # Rebuild the rule with the receivers used when generating it
    receivers_map = get_receivers_map(python_analysis_results[since].class_hierarchy)
    return _make_rule(restated_breakage, rule["id"], receivers_map) or rule


class PythonSignatureChangeProcessor(Processor):
    """Pipeline processor that generates rules for members whose calls or accesses broke between OctoPrint versions."""

    title = "Generating python signature change rules"

    @override
    def run(self, state: PipelineState) -> list[str]:
        output_lines = []

        signature_change_rules = state.rules[RuleFile.python_signature_change]
        latest_results = state.python_analysis_results[state.versions[-1]]

        total_new = 0
        for v_old, v_new in pairwise(state.versions):
            old_results = state.python_analysis_results[v_old]
            new_results = state.python_analysis_results[v_new]

            breakages = [
                restated_breakage
                for breakage in _find_signature_breakages(v_new, old_results, new_results)
                if (restated_breakage := _restate_signature_breakage(breakage, old_results, latest_results)) is not None
            ]

            if not breakages:
                output_lines.append(f"  {v_old} -> {v_new}: no signature changes")
                continue

            new_rules, already = _generate_rules(
                breakages=breakages,
                existing_rules=signature_change_rules,
                class_hierarchy=new_results.class_hierarchy,
            )
            if new_rules:
                signature_change_rules.extend(new_rules)
                total_new += len(new_rules)

            output_lines.append(format_summary(f"{v_old} -> {v_new}", len(new_rules), already, "no signature changes"))

        output_lines.append("  ---")
        output_lines.append(f"  Total: {total_new} new, {len(signature_change_rules)} total")

        return output_lines
