"""Find the JavaScript symbols removed between two OctoPrint versions."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.js.models import BUNDLED_PLUGINS_DIRECTORY, JSRootKind, JSSymbol
from octoscanner.generator.analyzers.js.symbols_extractor import is_member_possibly_defined
from octoscanner.generator.processors.js.models import JSRemoval

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.js.models import JSAnalysisResult

_PLUGIN_FILE_RE = re.compile(rf"^{BUNDLED_PLUGINS_DIRECTORY}/([^/]+)/")
"""Regex matching the path of a file of a bundled plugin, relative to the OctoPrint package, capturing the plugin."""


def is_possibly_defined(ref: str, analysis: JSAnalysisResult) -> bool:
    """Return whether an OctoPrint version may define a symbol.

    Args:
        ref (str): Dotted name of the symbol, e.g. ``"OctoPrint.printer.initSd"``.
        analysis (JSAnalysisResult): JavaScript analysis result of the version.

    Returns:
        bool: Whether the version of ``analysis`` defines the symbol, or an object
            that the symbol belongs to and that may have members the analysis
            doesn't know.

    """
    is_registered = ref in analysis.viewmodels or ref in analysis.client_components
    return is_registered or is_member_possibly_defined(ref, analysis.symbols, analysis.symbols_with_unknown_members)


def _is_in_separate_package(file_path: str, analysis: JSAnalysisResult) -> bool:
    """Return whether a file belongs to a plugin that an OctoPrint version installs as a separate package.

    Args:
        file_path (str): Path of the file in an older version, relative to the
            OctoPrint package.
        analysis (JSAnalysisResult): JavaScript analysis result of the version.

    Returns:
        bool: Whether ``file_path`` is a file of a plugin that the version of
            ``analysis`` considers bundled even when installed as a package of
            its own.

    """
    plugin = _PLUGIN_FILE_RE.match(file_path)
    return plugin is not None and plugin.group(1) in analysis.plugins_considered_bundled


def find_removals(v_new: str, old_analysis: JSAnalysisResult, new_analysis: JSAnalysisResult) -> list[JSRemoval]:
    """Find the symbols that an OctoPrint version defines and a newer one doesn't.

    Args:
        v_new (str): The newer OctoPrint version string.
        old_analysis (JSAnalysisResult): JavaScript analysis result of the older version.
        new_analysis (JSAnalysisResult): JavaScript analysis result of the newer version.

    Returns:
        list[JSRemoval]: Removals of the viewmodels and of the other symbols
            that the older version defines and the newer one certainly doesn't.
            Those of a bundled plugin that the newer version installs as a
            separate package instead are left out.

    """
    removals = []

    # Find the viewmodels that the newer version no longer registers
    for name, viewmodel in old_analysis.viewmodels.items():
        is_in_separate_package = _is_in_separate_package(viewmodel.file_path, new_analysis)
        if name not in new_analysis.viewmodels and not is_in_separate_package:
            removals.append(JSRemoval(JSSymbol(JSRootKind.VIEWMODEL, name), v_new))

    # Find the other symbols that the newer version no longer defines
    for defined in old_analysis.symbols.values():
        is_in_separate_package = _is_in_separate_package(defined.file_path, new_analysis)
        if not is_possibly_defined(defined.symbol.ref, new_analysis) and not is_in_separate_package:
            removals.append(JSRemoval(defined.symbol, v_new))

    return removals
