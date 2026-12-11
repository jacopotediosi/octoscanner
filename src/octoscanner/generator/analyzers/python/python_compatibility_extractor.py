"""Extract Python compatibility information from an OctoPrint source tree."""

from __future__ import annotations

import ast
import tomllib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path


def extract_python_requires(source_dir: Path) -> str:
    """Return the Python versions an OctoPrint source tree requires.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        str: Python versions required by OctoPrint, as a PEP 440 specifier
            (e.g. ``">=3.9, <3.16"``).

    Raises:
        ValueError: If no known packaging layout declares the Python versions
            required by OctoPrint. This signals that OctoPrint has changed how
            it declares them.

    Examples:
        >>> extract_python_requires(Path("octoprint_src/2.0.0"))
        '>=3.9, <3.16'
        >>> extract_python_requires(Path("octoprint_src/1.8.0"))
        '>=3.7, <4'

    """
    # Declared in `pyproject.toml` since OctoPrint 2.0.0
    pyproject_file = source_dir / "pyproject.toml"
    if pyproject_file.is_file():
        pyproject = tomllib.loads(pyproject_file.read_text(encoding="utf-8"))
        python_requires = pyproject.get("project", {}).get("requires-python")
        if isinstance(python_requires, str):
            return python_requires

    # Declared in a `setup.py` constant before OctoPrint 2.0.0
    setup_file = source_dir / "setup.py"
    if setup_file.is_file():
        for node in ast.parse(setup_file.read_text(encoding="utf-8")).body:
            if (
                isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == "PYTHON_REQUIRES" for target in node.targets)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                return node.value.value

    # Not declared in any known packaging layout
    msg = f"No supported Python versions declared in {source_dir}. Manual intervention required."
    raise ValueError(msg)


def extract_default_pythoncompat(source_dir: Path) -> str:
    """Return the Python versions OctoPrint assumes a plugin supports when the plugin doesn't declare them.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        str: Python versions OctoPrint assumes for plugins that don't declare
            them, as a PEP 440 specifier (e.g. ``">=2.7,<3"``).

    Raises:
        ValueError: If the Python versions OctoPrint assumes for plugins that
            don't declare them cannot be found.

    Examples:
        >>> extract_default_pythoncompat(Path("octoprint_src/2.0.0"))
        '>=2.7,<3'

    """
    # The default is the fallback that the `PluginInfo.pythoncompat` property passes
    # when reading the plugin's `__plugin_pythoncompat__`
    core_file = source_dir / "src" / "octoprint" / "plugin" / "core.py"
    if core_file.is_file():
        for node in ast.parse(core_file.read_text(encoding="utf-8")).body:
            if not (isinstance(node, ast.ClassDef) and node.name == "PluginInfo"):
                continue
            for member in node.body:
                if not (isinstance(member, ast.FunctionDef) and member.name == "pythoncompat"):
                    continue
                for descendant in ast.walk(member):
                    if (
                        isinstance(descendant, ast.keyword)
                        and descendant.arg == "default"
                        and isinstance(descendant.value, ast.Constant)
                        and isinstance(descendant.value.value, str)
                    ):
                        return descendant.value.value

    # No fallback passed by the `PluginInfo.pythoncompat` property
    msg = f"Default `PluginInfo.pythoncompat` not found in {core_file}. Manual intervention required."
    raise ValueError(msg)
