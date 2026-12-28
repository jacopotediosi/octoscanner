"""Extract the plugins that an OctoPrint version considers bundled even when installed as separate packages."""

from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.python.ast_utils import parse_python_file, string_value

if TYPE_CHECKING:
    from pathlib import Path

_PACKAGING_FILES = ("setup.py", "pyproject.toml")
"""Files that may list the packages OctoPrint depends on, relative to its source directory."""

_PLUGIN_PACKAGE_RE = re.compile(
    r"""["']OctoPrint-([A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?)\s*(?:[<>=!~;\[][^"']*)?["']""",
)
"""Regex matching a dependency on the package of an OctoPrint plugin, e.g. ``"OctoPrint-PiSupport>=2021.3.26"``."""


def _plugin_packages(source_dir: Path) -> set[str]:
    """Return the packages of OctoPrint plugins that an OctoPrint version depends on.

    Args:
        source_dir (Path): Path to the OctoPrint source directory.

    Returns:
        set[str]: Names of the packages, without the ``OctoPrint-`` prefix, e.g.
            ``"PiSupport"``.

    """
    # Read the lines of the packaging files without their comments, e.g. a dependency that is commented out
    paths = [source_dir / name for name in _PACKAGING_FILES if (source_dir / name).is_file()]
    lines = [line.partition("#")[0] for path in paths for line in path.read_text().splitlines()]

    # Get the names of the plugin packages that the lines depend on
    return {name for line in lines for name in _PLUGIN_PACKAGE_RE.findall(line)}


def extract_plugins_considered_bundled(source_dir: Path) -> frozenset[str]:
    """Extract the plugins that an OctoPrint version considers bundled even when installed as separate packages.

    Args:
        source_dir (Path): Path to the OctoPrint source directory.

    Returns:
        frozenset[str]: Identifiers of the plugins, e.g. ``"pi_support"``.

    Raises:
        ValueError: If the plugins can't be read reliably.

    Examples:
        >>> from pathlib import Path
        >>> sorted(extract_plugins_considered_bundled(Path("octoprint_src/2.0.0")))
        ['file_check', 'firmware_check', 'pi_support']

    """
    # Parse the file whose `plugin_manager` function gives `plugin_considered_bundled` its default value
    plugin_file = source_dir / "src" / "octoprint" / "plugin" / "__init__.py"
    nodes = ast.walk(parse_python_file(plugin_file)) if plugin_file.is_file() else ()

    # Collect the identifiers that the file assigns to that variable
    identifiers = set()
    for node in nodes:
        # Skip unless the node assigns a list or a tuple
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.List | ast.Tuple):
            continue

        # Get the names of the variables that the node assigns
        names = {target.id for target in node.targets if isinstance(target, ast.Name)}

        # Skip unless the variable is one of them
        if "plugin_considered_bundled" not in names:
            continue

        # Add the identifiers written as string literals
        strings = (string_value(element) for element in node.value.elts)
        identifiers.update(string for string in strings if string is not None)

    # Check that the plugins are as many as the packages of plugins that OctoPrint depends on
    packages = _plugin_packages(source_dir)
    if len(identifiers) != len(packages):
        msg = (
            f"Default `plugin_considered_bundled` in {plugin_file} lists {len(identifiers)} plugins "
            f"({', '.join(sorted(identifiers)) or 'none'}), but OctoPrint depends on {len(packages)} packages of "
            f"plugins ({', '.join(sorted(packages)) or 'none'}). Manual intervention required."
        )
        raise ValueError(msg)

    return frozenset(identifiers)
