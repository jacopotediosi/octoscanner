"""Extract the hooks an OctoPrint source tree supports or declares obsolete, and their handlers' keyword arguments."""

from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from .ast_utils import (
    call_argument,
    callee_name,
    octoprint_module_trees,
    parse_python_file,
    string_value,
    variable_name,
)

if TYPE_CHECKING:
    from pathlib import Path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _requested_hooks(node: ast.AST) -> set[str]:
    """Return the names of the plugin hooks passed to ``get_hooks`` in an expression.

    Args:
        node (ast.AST): Expression, e.g. ``pm.get_hooks("octoprint.comm.protocol.action")``.

    Returns:
        set[str]: Names of the plugin hooks passed as string literals to ``get_hooks``.

    Examples:
        >>> _requested_hooks(ast.parse('pm.get_hooks("octoprint.comm.protocol.action")'))
        {'octoprint.comm.protocol.action'}

    """
    hooks = (
        string_value(call_argument(call, 0, "hook"))
        for call in ast.walk(node)
        if isinstance(call, ast.Call) and callee_name(call) == "get_hooks"
    )
    return {hook for hook in hooks if hook is not None}


def _hooks_by_variable(node: ast.AST) -> dict[str, dict[str | None, set[str]]]:
    """Return the plugin hooks assigned to each variable and ``self`` attribute in some code.

    Args:
        node (ast.AST): Code, e.g. a module or a function.

    Returns:
        dict[str, dict[str | None, set[str]]]: Names of the plugin hooks held by
            each variable or ``self`` attribute, by key for a dict of hooks, and
            under ``None`` otherwise.

    Examples:
        >>> _hooks_by_variable(ast.parse('self._hooks = {"sent": pm.get_hooks("octoprint.comm.protocol.gcode.sent")}'))
        {'self._hooks': {'sent': {'octoprint.comm.protocol.gcode.sent'}}}

    """
    hooks_by_variable = {}
    for assignment in ast.walk(node):
        if not isinstance(assignment, ast.Assign):
            continue
        if isinstance(assignment.value, ast.Dict):
            values = zip(assignment.value.keys, assignment.value.values, strict=True)
            hooks_by_key = {string_value(key): _requested_hooks(value) for key, value in values}
        else:
            hooks_by_key = {None: _requested_hooks(assignment.value)}
        if not any(hooks_by_key.values()):
            continue
        for target in assignment.targets:
            name = variable_name(target)
            if name is not None:
                hooks_by_variable[name] = hooks_by_key
    return hooks_by_variable


def _hooks_in_iterable(iterable: ast.expr, hooks_by_variable: dict[str, dict[str | None, set[str]]]) -> set[str]:
    """Return the plugin hooks of the handlers in an iterable expression.

    Args:
        iterable (ast.expr): Iterable expression, e.g. ``hooks.items()``,
            ``self._hooks[phase].items()`` or ``sorted(hooks.items(), ...)``.
        hooks_by_variable (dict[str, dict[str | None, set[str]]]): Plugin hooks
            held by each variable and ``self`` attribute, by key for a dict of
            hooks, and under ``None`` otherwise.

    Returns:
        set[str]: Names of the plugin hooks, or an empty set if unknown.

    Examples:
        >>> hooks_by_variable = {"hooks": {None: {"octoprint.comm.protocol.action"}}}
        >>> _hooks_in_iterable(ast.parse("sorted(hooks.items())", mode="eval").body, hooks_by_variable)
        {'octoprint.comm.protocol.action'}

    """
    # Unwrap `sorted(...)`, `.items()` and `.values()`
    node = iterable
    while isinstance(node, ast.Call):
        if callee_name(node) == "sorted" and node.args:
            node = node.args[0]
        elif isinstance(node.func, ast.Attribute) and node.func.attr in {"items", "values"}:
            node = node.func.value
        else:
            break

    # Hooks requested in the expression itself, e.g. `pm.get_hooks("...").items()`
    requested_hooks = _requested_hooks(node)
    if requested_hooks:
        return requested_hooks

    # Hooks held by a variable or a `self` attribute, possibly a dict of them, e.g. `self._hooks[phase]`
    key = None
    if isinstance(node, ast.Subscript):
        key = string_value(node.slice)
        node = node.value
    hooks_by_key = hooks_by_variable.get(variable_name(node) or "", {})
    if key in hooks_by_key:
        return hooks_by_key[key]
    return set().union(*hooks_by_key.values())


# ---------------------------------------------------------------------------
# Extractors
# ---------------------------------------------------------------------------


def extract_supported_hooks(source_dir: Path) -> set[str]:
    """Return the names of the plugin hooks an OctoPrint source tree supports.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        set[str]: Names of the plugin hooks supported by OctoPrint.

    Examples:
        >>> from pathlib import Path
        >>> "octoprint.comm.protocol.gcode.sent" in extract_supported_hooks(Path("octoprint_src/2.0.0"))
        True

    """
    supported_hooks = set()

    for tree in octoprint_module_trees(source_dir):
        # Functions receiving a hook name, as name -> (position, keyword) of the hook name argument
        hook_name_parameters = {"get_hooks": (0, "hook")}
        for function in ast.walk(tree):
            if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            parameters = [arg.arg for arg in function.args.args if arg.arg not in {"self", "cls"}]
            for descendant in ast.walk(function):
                if (
                    isinstance(descendant, ast.Call)
                    and callee_name(descendant) == "get_hooks"
                    and descendant.args
                    and isinstance(descendant.args[0], ast.Name)
                    and descendant.args[0].id in parameters
                ):
                    forwarded_parameter = descendant.args[0].id
                    hook_name_parameters[function.name] = (parameters.index(forwarded_parameter), forwarded_parameter)

        # Hook names passed as string literals to those functions
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call):
                continue
            hook_name_parameter = hook_name_parameters.get(callee_name(call) or "")
            if hook_name_parameter is None:
                continue
            hook = string_value(call_argument(call, *hook_name_parameter))
            if hook is not None:
                supported_hooks.add(hook)

    return supported_hooks


def extract_hook_handler_keywords(source_dir: Path) -> dict[str, frozenset[str]]:
    """Return the keyword arguments an OctoPrint source tree passes to the handlers of each plugin hook.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        dict[str, frozenset[str]]: Names of the keyword arguments passed to the
            handlers of each plugin hook, by hook name.

    Examples:
        >>> from pathlib import Path
        >>> keywords = extract_hook_handler_keywords(Path("octoprint_src/2.0.0"))
        >>> sorted(keywords["octoprint.comm.protocol.action"])
        ['name', 'params']
        >>> keywords["octoprint.comm.protocol.gcode.received"]
        frozenset()

    """
    hook_handler_keywords: dict[str, set[str]] = {}

    for tree in octoprint_module_trees(source_dir):
        # Hooks held by `self` attributes anywhere in the module
        hooks_by_attribute = {
            name: hooks_by_key for name, hooks_by_key in _hooks_by_variable(tree).items() if name.startswith("self.")
        }

        # Each function of the module
        for function in ast.walk(tree):
            if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
                continue

            # Hooks held by `self` attributes or by the function's variables
            hooks_by_variable = {**hooks_by_attribute, **_hooks_by_variable(function)}

            # Each loop of the function
            for loop in ast.walk(function):
                if not isinstance(loop, ast.For | ast.AsyncFor):
                    continue

                # Hooks of the handlers the loop goes through, and the (last) loop variable holding each handler
                hooks = _hooks_in_iterable(loop.iter, hooks_by_variable)
                handler = loop.target.elts[-1] if isinstance(loop.target, ast.Tuple) else loop.target

                # Skip the loops that don't go through hook handlers
                if not hooks or not isinstance(handler, ast.Name):
                    continue

                # Calls to the handler in the loop
                calls = [
                    node
                    for node in ast.walk(loop)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == handler.id
                ]
                if not calls:
                    continue

                # Keyword arguments of those calls, added to each hook
                keywords = {keyword.arg for call in calls for keyword in call.keywords if keyword.arg is not None}
                for hook in hooks:
                    hook_handler_keywords.setdefault(hook, set()).update(keywords)

    return {hook: frozenset(keywords) for hook, keywords in hook_handler_keywords.items()}


def extract_obsolete_hooks(source_dir: Path) -> set[str]:
    """Return the plugin hooks an OctoPrint source tree declares obsolete.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        set[str]: Names, or :func:`fnmatch.fnmatch` patterns, of the plugin hooks
            OctoPrint declares obsolete.

    Raises:
        ValueError: If the plugin hooks OctoPrint declares obsolete cannot be
            found, or are not all string literals.

    Examples:
        >>> from pathlib import Path
        >>> extract_obsolete_hooks(Path("octoprint_src/2.0.0"))
        {'octoprint.comm.protocol.gcode'}

    """
    # Declared as default of the `plugin_obsolete_hooks` argument of `octoprint.plugin.plugin_manager`
    plugin_file = source_dir / "src" / "octoprint" / "plugin" / "__init__.py"
    if plugin_file.is_file():
        for node in ast.walk(parse_python_file(plugin_file)):
            if (
                isinstance(node, ast.Assign)
                and any(
                    isinstance(target, ast.Name) and target.id == "plugin_obsolete_hooks" for target in node.targets
                )
                and isinstance(node.value, ast.List | ast.Tuple)
                and all(string_value(element) is not None for element in node.value.elts)
            ):
                hooks = (string_value(element) for element in node.value.elts)
                return {hook for hook in hooks if hook is not None}

    # `plugin_obsolete_hooks` not found
    msg = f"Default `plugin_obsolete_hooks` not found in {plugin_file}. Manual intervention required."
    raise ValueError(msg)
