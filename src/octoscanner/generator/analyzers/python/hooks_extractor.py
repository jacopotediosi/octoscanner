"""Extract the plugin hooks an OctoPrint source tree calls or declares obsolete."""

from __future__ import annotations

import ast
import warnings
from typing import TYPE_CHECKING

from octoscanner.generator.python_utils import callee_name

if TYPE_CHECKING:
    from pathlib import Path


def extract_supported_hooks(source_dir: Path) -> set[str]:
    """Return the names of the plugin hooks an OctoPrint source tree supports.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        set[str]: Names of the plugin hooks supported by OctoPrint.

    Examples:
        >>> "octoprint.comm.protocol.gcode.sent" in extract_supported_hooks(Path("octoprint_src/2.0.0"))
        True

    """
    supported_hooks = set()

    for module_file in sorted((source_dir / "src" / "octoprint").rglob("*.py")):
        # Some OctoPrint modules contain invalid escape sequences
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(module_file.read_text(encoding="utf-8"))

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
            position, keyword = hook_name_parameter
            arguments = [call.args[position]] if len(call.args) > position else []
            arguments += [kw.value for kw in call.keywords if kw.arg == keyword]
            supported_hooks.update(
                argument.value
                for argument in arguments
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str)
            )

    return supported_hooks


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
        >>> extract_obsolete_hooks(Path("octoprint_src/2.0.0"))
        {'octoprint.comm.protocol.gcode'}

    """
    # Declared as default of the `plugin_obsolete_hooks` argument of `octoprint.plugin.plugin_manager`
    plugin_file = source_dir / "src" / "octoprint" / "plugin" / "__init__.py"
    if plugin_file.is_file():
        for node in ast.walk(ast.parse(plugin_file.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Assign)
                and any(
                    isinstance(target, ast.Name) and target.id == "plugin_obsolete_hooks" for target in node.targets
                )
                and isinstance(node.value, ast.List | ast.Tuple)
                and all(
                    isinstance(element, ast.Constant) and isinstance(element.value, str) for element in node.value.elts
                )
            ):
                return {
                    element.value
                    for element in node.value.elts
                    if isinstance(element, ast.Constant) and isinstance(element.value, str)
                }

    # `plugin_obsolete_hooks` not found
    msg = f"Default `plugin_obsolete_hooks` not found in {plugin_file}. Manual intervention required."
    raise ValueError(msg)
