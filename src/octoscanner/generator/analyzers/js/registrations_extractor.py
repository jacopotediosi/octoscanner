"""Extract the client components and viewmodels that OctoPrint's JavaScript code registers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .models import OCTOPRINT_CLIENT, OCTOPRINT_CLIENT_CLASS, JSRootKind, JSSymbol
from .tree_sitter_utils import (
    call_arguments,
    callee_path,
    created_instances,
    line_number,
    named_functions,
    node_text,
    non_comment_children,
    object_properties,
    string_value,
    strip_parentheses,
    walk,
)

if TYPE_CHECKING:
    from tree_sitter import Node

_COMPONENT_REGISTRATION_FUNCTIONS = {
    "registerComponent": (),
    "registerPluginComponent": ("plugins",),
}
"""Functions of ``OctoPrintClient`` that register a component, mapped to the path of its parent under ``OctoPrint``."""

_VIEWMODEL_LISTS = {"OCTOPRINT_VIEWMODELS", "ADDITIONAL_VIEWMODELS"}
"""Names of the global lists that viewmodels are registered in."""


@dataclass(frozen=True)
class ViewmodelRegistration:
    """A viewmodel that OctoPrint registers.

    Attributes:
        name (str): Name the viewmodel is registered by, e.g. ``"settingsViewModel"``.
        dependencies (tuple[str | None, ...]): Names of the viewmodels injected
            into the constructor of the viewmodel, in order, or ``None`` for those
            whose name is unknown.
        additional_names (tuple[str, ...]): Other names the viewmodel is
            registered by, e.g. ``("gcodeFilesViewModel",)`` for ``filesViewModel``.

    """

    name: str
    dependencies: tuple[str | None, ...]
    additional_names: tuple[str, ...] = ()


@dataclass
class Registrations:
    """Client components and viewmodels that the JavaScript files of an OctoPrint version register.

    Attributes:
        components (dict[tuple[str, str], JSSymbol]): Component of the JavaScript
            client that each class implements, by file path and class name,
            e.g. ``OctoPrint.printer`` for ``OctoPrintPrinterClient``.
        viewmodels (dict[tuple[str, str], ViewmodelRegistration]): Registration
            of each viewmodel, by file path and constructor name.

    """

    components: dict[tuple[str, str], JSSymbol] = field(default_factory=dict)
    viewmodels: dict[tuple[str, str], ViewmodelRegistration] = field(default_factory=dict)

    @property
    def additional_viewmodel_names(self) -> dict[str, str]:
        """Name of each viewmodel by its other names, e.g. ``filesViewModel`` for ``gcodeFilesViewModel``."""
        return {
            additional_name: viewmodel.name
            for viewmodel in self.viewmodels.values()
            for additional_name in viewmodel.additional_names
        }


def _viewmodel_registration(node: Node) -> tuple[str, ViewmodelRegistration] | None:
    """Parse the registration of a viewmodel.

    Args:
        node (Node): Item added to a list of viewmodels, e.g.
            ``{construct: FooViewModel, dependencies: ["settingsViewModel"]}``,
            ``[FooViewModel, ["settingsViewModel"], ...]`` or ``FooViewModel``.

    Returns:
        tuple[str, ViewmodelRegistration] | None: Name of the constructor of the
            viewmodel and its registration, or ``None`` when ``node`` doesn't
            name the constructor.

    Examples:
        >>> from octoscanner.generator.analyzers.js.tree_sitter_utils import parse_js
        >>> node = parse_js("({construct: FooViewModel, dependencies: ['a']})").named_children[0].named_children[0]
        >>> _viewmodel_registration(node)
        ('FooViewModel', ViewmodelRegistration(name='fooViewModel', dependencies=('a',), additional_names=()))

    """
    # Get the constructor, the names and the dependencies, depending on the form of the registration
    node = strip_parentheses(node)
    additional_names = None
    if node.type == "object":
        properties = object_properties(node)
        construct, name, dependencies = (properties.get(key) for key in ("construct", "name", "dependencies"))
        additional_names = properties.get("additionalNames")
    elif node.type == "array":
        # Take the first two items of the array, or None for a missing one
        construct, dependencies, *_ = [*non_comment_children(node), None, None]
        name = None
    else:
        construct, name, dependencies = node, None, None

    # Skip if the constructor is not a name
    if construct is None or construct.type != "identifier":
        return None

    constructor = node_text(construct)
    registered_name = string_value(name) if name is not None else None
    dependency_names = tuple(
        string_value(item) for item in (non_comment_children(dependencies) if dependencies is not None else [])
    )

    # Name a viewmodel registered without a name after its constructor, with the first letter lowercase,
    # as OctoPrint does, e.g. `fooBarViewModel` for `FooBarViewModel`
    viewmodel_name = registered_name or constructor[0].lower() + constructor[1:]

    # Get the other names of the viewmodel, leaving out those that are not known ones
    other_names = (string_value(item) for item in (non_comment_children(additional_names) if additional_names else []))
    known_names = tuple(other_name for other_name in other_names if other_name is not None)

    return constructor, ViewmodelRegistration(viewmodel_name, dependency_names, known_names)


def extract_registrations(trees: dict[str, Node]) -> Registrations:
    """Extract the components of the JavaScript client and the viewmodels that some JavaScript files register.

    Args:
        trees (dict[str, Node]): Syntax tree of each JavaScript file, by path.

    Returns:
        Registrations: Components of the JavaScript client and registrations of the viewmodels.

    Raises:
        ValueError: If a file registers a component whose name or class can't be
            read, or a viewmodel whose constructor can't be read.

    """
    registrations = Registrations()

    # Find the functions that each file binds to names, e.g. the constructors of the classes
    functions = {
        (file_path, name): function
        for file_path, tree in trees.items()
        for name, function in named_functions(tree).items()
    }

    # Find the components and the viewmodels that each file registers
    for file_path, tree in trees.items():
        for call in walk(tree):
            if call.type != "call_expression":
                continue

            match callee_path(call), call_arguments(call):
                # A component, e.g. `OctoPrintClient.registerComponent("printer", OctoPrintPrinterClient)`
                case [*_, owner, function], arguments if (
                    owner == OCTOPRINT_CLIENT_CLASS and function in _COMPONENT_REGISTRATION_FUNCTIONS
                ):
                    # Get the name and the class of the component, which must be a string and a name
                    name, class_name = arguments if len(arguments) == 2 else (None, None)
                    component_name = string_value(name) if name is not None else None
                    if component_name is None or class_name is None or class_name.type != "identifier":
                        msg = (
                            f"Cannot read the component registered at {file_path}:{line_number(call)}. "
                            "Manual intervention required."
                        )
                        raise ValueError(msg)

                    path = (*_COMPONENT_REGISTRATION_FUNCTIONS[function], component_name)
                    component = JSSymbol(JSRootKind.CLIENT, OCTOPRINT_CLIENT.root, path)
                    registrations.components[file_path, node_text(class_name)] = component

                # Some viewmodels, e.g. `OCTOPRINT_VIEWMODELS.push({construct: SettingsViewModel, ...})`
                case [*_, owner, "push"], items if owner in _VIEWMODEL_LISTS:
                    for item in items:
                        registration = _viewmodel_registration(item)
                        if registration is None:
                            msg = (
                                f"Cannot read the viewmodel registered at {file_path}:{line_number(item)}. "
                                "Manual intervention required."
                            )
                            raise ValueError(msg)

                        constructor, viewmodel = registration
                        registrations.viewmodels[file_path, constructor] = viewmodel

    # Find the components that the constructors of other components create, e.g. `OctoPrint.access.users`
    # for `this.users = new OctoPrintAccessUsersClient(this)` in the constructor of `OctoPrintAccessClient`
    pending = list(registrations.components.items())
    while pending:
        # Take a component whose constructor wasn't looked at yet
        (file_path, class_name), component = pending.pop()
        constructor = functions.get((file_path, class_name))
        if constructor is None:
            continue

        # Add the components it creates, unless already found, so that their constructors are looked at too
        for member, created_class in created_instances(constructor):
            key = (file_path, created_class)
            if key not in registrations.components:
                registrations.components[key] = component.member(member)
                pending.append((key, component.member(member)))

    return registrations
