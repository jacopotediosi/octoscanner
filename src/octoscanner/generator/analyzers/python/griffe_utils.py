"""Helpers for Griffe objects."""

from __future__ import annotations

import ast
import contextlib
import textwrap
from pathlib import Path

import griffe

from .ast_utils import conditional_definition_lines
from .models import PythonSymbolKind


def griffe_symbol_kind(member: griffe.Object | griffe.Alias) -> PythonSymbolKind | None:
    """Map a Griffe object to its symbol kind.

    Args:
        member (griffe.Object | griffe.Alias): A Griffe object.

    Returns:
        PythonSymbolKind | None: The symbol kind, or ``None`` if the kind is unknown
            or cannot be determined.

    Examples:
        >>> octoprint = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.10.0/src")])
        >>> griffe_symbol_kind(octoprint["printer.PrinterInterface"])
        <PythonSymbolKind.CLASS: 'class'>
        >>> griffe_symbol_kind(octoprint["access.users.User.is_active"])
        <PythonSymbolKind.ATTRIBUTE: 'attribute'>
        >>> griffe_symbol_kind(octoprint["access.users.UserManager.check_password"])
        <PythonSymbolKind.FUNCTION: 'function'>

    """
    try:
        if member.is_class:
            return PythonSymbolKind.CLASS
        if member.is_function:
            return PythonSymbolKind.FUNCTION
        if member.is_attribute:
            return PythonSymbolKind.ATTRIBUTE
        if member.is_module:
            return PythonSymbolKind.MODULE
    except griffe.AliasResolutionError:
        pass
    return None


def griffe_module_path(member: griffe.Object | griffe.Alias) -> str:
    """Return the dotted module path for a Griffe object.

    Args:
        member (griffe.Object | griffe.Alias): A Griffe object.

    Returns:
        str: Dotted path of the module containing ``member``, or of ``member``
            itself when it is a module, e.g. ``"octoprint.printer"``.

    Examples:
        >>> octoprint = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.10.0/src")])
        >>> griffe_module_path(octoprint["access.users.User.is_active"])
        'octoprint.access.users'
        >>> griffe_module_path(octoprint["printer"])
        'octoprint.printer'

    """
    if member.is_module:
        return member.path
    return member.module.path if member.module else ""


def griffe_class_name(member: griffe.Object | griffe.Alias) -> str | None:
    """Return the name of the class a Griffe object is defined in.

    Args:
        member (griffe.Object | griffe.Alias): A Griffe object.

    Returns:
        str | None: Name of the class containing ``member``, e.g. ``"User"``, or
            ``None`` when ``member`` is not defined in a class.

    Examples:
        >>> octoprint = griffe.load("octoprint", search_paths=[Path("octoprint_src/1.10.0/src")])
        >>> griffe_class_name(octoprint["access.users.User.is_active"])
        'User'
        >>> griffe_class_name(octoprint["access.users.User"]) is None
        True

    """
    parent = member.parent
    return parent.name if parent is not None and parent.is_class else None


def resolve_griffe_object(parent: griffe.Object, path: str) -> griffe.Object | None:
    """Return the Griffe object at a dotted path under another one, through aliases.

    Args:
        parent (griffe.Object): Griffe object to search, e.g. a module or a class.
        path (str): Dotted path of the object to find, either absolute or
            relative to ``parent``.

    Returns:
        griffe.Object | None: Object at ``path``, with an alias resolved to its
            final target, or ``None`` when ``path`` doesn't exist under ``parent``
            or leads to an unresolvable alias.

    Examples:
        >>> octoprint = griffe.load("octoprint", search_paths=[Path("octoprint_src/2.1.0/src")])
        >>> resolve_griffe_object(octoprint, "octoprint.util.comm.MachineCom").path
        'octoprint.plugins.serial_connector.serial_comm.MachineCom'
        >>> resolve_griffe_object(octoprint, "octoprint.util.missing") is None
        True

    """
    try:
        found = parent[path.removeprefix(f"{parent.path}.")]
        return found.final_target if isinstance(found, griffe.Alias) else found
    except (KeyError, griffe.AliasResolutionError, griffe.CyclicAliasError):
        return None


def resolve_griffe_member(member: griffe.Object | griffe.Alias) -> griffe.Object | None:
    """Return the Griffe object that a member stands for, through imports and assignments.

    Unlike :func:`resolve_griffe_object`, this also follows an assignment: the
    attribute ``PrinterInterface = PrinterMixin`` stands for the class
    ``PrinterMixin``.

    Args:
        member (griffe.Object | griffe.Alias): Member of a module or of a class.

    Returns:
        griffe.Object | None: Object that ``member`` stands for, or ``None`` when
            that object is unknown, e.g. because another package defines it.

    Examples:
        >>> octoprint = griffe.load("octoprint", search_paths=[Path("octoprint_src/2.0.0/src")])
        >>> resolve_griffe_member(octoprint["printer.PrinterInterface"]).path
        'octoprint.printer.PrinterMixin'
        >>> resolve_griffe_member(octoprint["util.TemporaryDirectory"]) is None  # Assigned from `tempfile`
        True

    """
    # Follow the import
    try:
        resolved = member.final_target if isinstance(member, griffe.Alias) else member
    except (griffe.AliasResolutionError, griffe.CyclicAliasError):
        return None

    # Follow the assignment, e.g. `PrinterInterface = PrinterMixin`
    if isinstance(resolved, griffe.Attribute) and isinstance(resolved.value, griffe.ExprName | griffe.ExprAttribute):
        return resolve_griffe_object(resolved.parent, str(resolved.value)) if resolved.parent else None

    return resolved


def find_griffe_member(owner: griffe.Object | griffe.Alias, name: str) -> griffe.Object | griffe.Alias | None:
    """Return a member of a module or of a class, which may inherit the member from a base class.

    Args:
        owner (griffe.Object | griffe.Alias): Module or class to search.
        name (str): Name of the member.

    Returns:
        griffe.Object | griffe.Alias | None: Member called ``name``, or ``None``
            when ``owner`` has no such member.

    Examples:
        >>> octoprint = griffe.load("octoprint", search_paths=[Path("octoprint_src/2.0.0/src")])
        >>> find_griffe_member(octoprint["printer"], "PrinterMixin").path
        'octoprint.printer.PrinterMixin'
        >>> find_griffe_member(octoprint["printer"], "missing") is None
        True

    """
    member = owner.members.get(name)
    if member is None and owner.is_class:
        with contextlib.suppress(Exception):
            member = owner.inherited_members.get(name)
    return member


def griffe_classes_by_name(module: griffe.Module) -> dict[str, griffe.Object | griffe.Alias]:
    """Return the classes of a module and of its submodules by name.

    Args:
        module (griffe.Module): Module to search.

    Returns:
        dict[str, griffe.Object | griffe.Alias]: Name of each class mapped to the
            first class found with that name.

    Examples:
        >>> octoprint = griffe.load("octoprint", search_paths=[Path("octoprint_src/2.0.0/src")])
        >>> griffe_classes_by_name(octoprint)["PrinterMixin"].path
        'octoprint.printer.PrinterMixin'

    """
    classes = {}

    def walk(parent: griffe.Object | griffe.Alias) -> None:
        for member in parent.members.values():
            with contextlib.suppress(Exception):
                if member.is_class and member.name not in classes:
                    classes[member.name] = member
                if member.is_module and not member.is_alias:
                    walk(member)

    walk(module)
    return classes


def is_conditionally_defined(member: griffe.Object | griffe.Alias) -> bool:
    """Return whether a Griffe object is defined inside a conditional block.

    Args:
        member (griffe.Object | griffe.Alias): Griffe object.

    Returns:
        bool: Whether ``member``, or a class enclosing it, is defined inside a conditional
            block (e.g., ``if``, ``try``, ``for``, ``while``, ``match``).

    """
    filepath = member.filepath
    if not isinstance(filepath, Path) or member.lineno is None:
        return False
    return member.lineno in conditional_definition_lines(filepath)


def is_click_command(member: griffe.Object | griffe.Alias) -> bool:
    """Return whether the decorators of a function turn it into a click command.

    Click decorators replace the function with a command object, which takes
    command line arguments rather than the function's parameters.

    Args:
        member (griffe.Object | griffe.Alias): Griffe object.

    Returns:
        bool: Whether ``member`` is a function decorated by click, directly
            (e.g. ``@click.option(...)``) or through a click group or command
            (e.g. ``@cli.command()``, where ``cli`` is decorated by
            ``@click.group()``).

    """
    if not isinstance(member, griffe.Function):
        return False

    package_prefix = f"{member.package.path}."
    decorators = list(member.decorators)

    for decorator in member.decorators:
        owner_path = decorator.callable_path.rpartition(".")[0]
        if not owner_path.startswith(package_prefix):
            continue
        try:
            owner = member.package[owner_path.removeprefix(package_prefix)]
        except (KeyError, griffe.AliasResolutionError, griffe.CyclicAliasError):
            continue
        if isinstance(owner, griffe.Function):
            decorators.extend(owner.decorators)

    return any(decorator.callable_path.partition(".")[0] == "click" for decorator in decorators)


def is_abstract_method(member: griffe.Object | griffe.Alias) -> bool:
    """Return whether a method leaves its implementation to the subclasses.

    Args:
        member (griffe.Object | griffe.Alias): Griffe object.

    Returns:
        bool: Whether ``member`` is a method that only subclasses implement.

    Examples:
        >>> code = '''
        ... class Storage:
        ...     def add_file(self, path):
        ...         \"\"\"Add a file.\"\"\"
        ...         raise NotImplementedError()
        ...     def on_file_added(self, path):
        ...         pass
        ...     def has_file(self, path):
        ...         return path in self.files
        ... '''
        >>> with griffe.temporary_visited_module(code) as module:
        ...     [is_abstract_method(module[f"Storage.{name}"]) for name in ("add_file", "on_file_added", "has_file")]
        [True, True, False]

    """
    if not isinstance(member, griffe.Function) or griffe_class_name(member) is None:
        return False
    if "abstractmethod" in member.labels:
        return True

    # Parse the method from its source
    try:
        definition = ast.parse(textwrap.dedent(member.source)).body[0]
    except (OSError, SyntaxError, IndexError):
        return False
    if not isinstance(definition, ast.FunctionDef | ast.AsyncFunctionDef):
        return False

    # Check whether the method is empty or only raises `NotImplementedError`, apart from its docstring
    statements = [s for s in definition.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
    match statements:
        case [] | [ast.Pass()]:
            return True
        case [ast.Raise(exc=ast.Name(id="NotImplementedError") | ast.Call(func=ast.Name(id="NotImplementedError")))]:
            return True
    return False


def has_reliable_definition(member: griffe.Object | griffe.Alias) -> bool:
    """Return whether the definition Griffe has of a member matches the member at run time.

    A member defined inside a conditional block may be defined differently, or
    not at all, at run time. A function decorated by click is replaced at run
    time by a command object, and an abstract method by the one of a subclass,
    which may take other parameters.

    Args:
        member (griffe.Object | griffe.Alias): Griffe object.

    Returns:
        bool: Whether the definition Griffe has of ``member`` matches ``member``
            at run time.

    """
    return not (is_conditionally_defined(member) or is_click_command(member) or is_abstract_method(member))
