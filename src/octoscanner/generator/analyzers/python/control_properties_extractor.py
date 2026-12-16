"""Extract the plugin control properties an OctoPrint source tree reads or declares deprecated."""

from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING

from octoscanner.generator.python_utils import is_deprecation_warning_call, octoprint_module_trees, string_literals

if TYPE_CHECKING:
    from pathlib import Path

_CONTROL_PROPERTY_REGEX = re.compile(r"__plugin_\w+__")
"""Regex matching a plugin control property name, e.g. ``__plugin_name__``."""


def extract_control_properties(source_dir: Path) -> set[str]:
    """Return the plugin control properties an OctoPrint source tree reads.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        set[str]: Names of the control properties OctoPrint reads from plugin
            modules, e.g. ``"__plugin_name__"``.

    Raises:
        ValueError: If the source tree reads no control property.

    Examples:
        >>> "__plugin_init__" in extract_control_properties(Path("octoprint_src/1.5.0"))
        True
        >>> "__plugin_init__" in extract_control_properties(Path("octoprint_src/1.6.0"))
        False

    """
    # Control properties are read by name, e.g. `getattr(module, "__plugin_name__")`
    control_properties = {
        node.value
        for tree in octoprint_module_trees(source_dir)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and _CONTROL_PROPERTY_REGEX.fullmatch(node.value)
    }

    if not control_properties:
        msg = f"No plugin control property found in {source_dir}. Manual intervention required."
        raise ValueError(msg)

    return control_properties


def extract_deprecated_control_properties(source_dir: Path) -> dict[str, str | None]:
    """Return the plugin control properties an OctoPrint source tree declares deprecated.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        dict[str, str | None]: Names of the deprecated control properties, each
            mapped to the control property replacing it, if any, otherwise to
            ``None``.

    Examples:
        >>> sorted(extract_deprecated_control_properties(Path("octoprint_src/1.5.0")).items())
        [('__plugin_implementations__', '__plugin_implementation__'), ('__plugin_init__', '__plugin_load__')]
        >>> extract_deprecated_control_properties(Path("octoprint_src/2.0.0"))
        {}

    """
    deprecated_control_properties = {}

    for tree in octoprint_module_trees(source_dir):
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call) or not call.args or not is_deprecation_warning_call(call):
                continue

            # Take the control properties named in the warning message: the first one is deprecated, the next one,
            # if any, replaces it, as in "__plugin_init__ is deprecated, use __plugin_load__ instead"
            names = list(
                dict.fromkeys(
                    name
                    for literal in string_literals(call.args[0])
                    for name in _CONTROL_PROPERTY_REGEX.findall(literal)
                ),
            )
            if names:
                deprecated_control_properties[names[0]] = names[1] if len(names) > 1 else None

    return deprecated_control_properties
