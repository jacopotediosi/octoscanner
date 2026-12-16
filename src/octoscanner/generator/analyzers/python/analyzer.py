from __future__ import annotations

import warnings
from concurrent.futures import ProcessPoolExecutor
from typing import TYPE_CHECKING, cast

import griffe
from typing_extensions import override

from octoscanner.generator.analyzers.base import Analyzer
from octoscanner.generator.models import PythonAnalysisResult

from .callable_shim_extension import GriffeCallableShimExtension
from .control_properties_extractor import extract_control_properties, extract_deprecated_control_properties
from .deprecation_extension import GriffeDeprecationExtension
from .griffe_walker import walk_griffe
from .hooks_extractor import extract_obsolete_hooks, extract_supported_hooks
from .python_compatibility_extractor import extract_default_pythoncompat, extract_python_requires
from .settings_extractor import extract_compat_settings_paths, extract_settings_paths

if TYPE_CHECKING:
    from pathlib import Path

    from octoscanner.generator.models import PipelineState


def _python_analyze(source_dir: Path, version: str) -> PythonAnalysisResult:
    """Perform Python analysis on an OctoPrint source directory.

    Args:
        source_dir (Path): Path to the OctoPrint source directory (must
            contain ``src/octoprint/``).
        version (str): OctoPrint version string (e.g. ``"1.10.0"``).

    Returns:
        PythonAnalysisResult: A ``PythonAnalysisResult`` with results of the analysis.

    Raises:
        ValueError: If ``source_dir / src / octoprint`` does not exist.

    Examples:
        >>> result = _python_analyze(Path("octoprint_src/1.10.0"), "1.10.0")
        >>> len(result.deprecations)
        58
        >>> result.class_hierarchy["AnonymousUser"]
        ['AnonymousUserMixin', 'User']

    """
    if not (source_dir / "src" / "octoprint").is_dir():
        msg = f"OctoPrint source not found at {source_dir / 'src' / 'octoprint'}"
        raise ValueError(msg)

    deprecations = []
    class_hierarchy = {}

    griffe_deprecation_extension = GriffeDeprecationExtension()
    griffe_callable_shim_extension = GriffeCallableShimExtension()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        griffe_module = cast(
            "griffe.Module",
            griffe.load(
                "octoprint",
                search_paths=[source_dir / "src"],
                extensions=griffe.Extensions(griffe_deprecation_extension, griffe_callable_shim_extension),
            ),
        )

    # Populate deprecations and class_hierarchy
    walk_griffe(griffe_module, deprecations, class_hierarchy)
    deprecations.extend(griffe_deprecation_extension.deprecations)
    deprecations.sort(key=lambda d: (d.module_path or d.name, d.line_number))

    # Apply "since" fallback for deprecations without an explicit version
    for dep in deprecations:
        if dep.since is None:
            dep.since = version

    # Populate settings paths
    settings_paths = extract_settings_paths(griffe_module)
    compat_settings_paths = extract_compat_settings_paths(source_dir)

    # Populate supported Python versions
    python_requires = extract_python_requires(source_dir)
    default_pythoncompat = extract_default_pythoncompat(source_dir)

    # Populate plugin control properties
    control_properties = extract_control_properties(source_dir)
    deprecated_control_properties = extract_deprecated_control_properties(source_dir)

    # Populate plugin hooks
    supported_hooks = extract_supported_hooks(source_dir)
    obsolete_hooks = extract_obsolete_hooks(source_dir)

    # Populate callable property shims
    return PythonAnalysisResult(
        deprecations=deprecations,
        class_hierarchy=class_hierarchy,
        griffe_module=griffe_module,
        settings_paths=settings_paths,
        compat_settings_paths=compat_settings_paths,
        callable_property_shims=griffe_callable_shim_extension.shims,
        python_requires=python_requires,
        default_pythoncompat=default_pythoncompat,
        control_properties=control_properties,
        deprecated_control_properties=deprecated_control_properties,
        supported_hooks=supported_hooks,
        obsolete_hooks=obsolete_hooks,
    )


class PythonAnalyzer(Analyzer):
    """Pipeline analyzer for OctoPrint's Python source code."""

    title = "Analyzing OctoPrint python sources"

    @override
    def run(self, state: PipelineState, source_dirs: dict[str, Path]) -> list[str]:
        """Run Python analysis on OctoPrint source directories.

        Populates ``state.python_analysis_results`` with analysis results
        for each version.

        Args:
            state (PipelineState): Pipeline state to populate.
            source_dirs (dict[str, Path]): Version -> source directory mapping.

        Returns:
            list[str]: Log lines describing analysis results.

        """
        output_lines = []

        versions = list(source_dirs.keys())
        paths = list(source_dirs.values())

        with ProcessPoolExecutor() as executor:
            results = list(executor.map(_python_analyze, paths, versions))

        state.python_analysis_results = dict(zip(versions, results, strict=True))

        for version, result in state.python_analysis_results.items():
            dep_count = len(result.deprecations)
            class_count = len(result.class_hierarchy)
            settings_paths_count = len(result.settings_paths)
            compat_settings_paths_count = len(result.compat_settings_paths)
            callable_shim_count = len(result.callable_property_shims)
            control_properties_count = len(result.control_properties)
            deprecated_control_properties_count = len(result.deprecated_control_properties)
            supported_hooks_count = len(result.supported_hooks)
            obsolete_hooks_count = len(result.obsolete_hooks)
            output_lines.append(
                f"  {version}: {class_count} classes, {dep_count} deprecations, "
                f"{settings_paths_count} settings paths, {compat_settings_paths_count} compat settings paths, "
                f"{callable_shim_count} callable property shims, {control_properties_count} control properties "
                f"({deprecated_control_properties_count} deprecated), "
                f"{supported_hooks_count} supported hooks, {obsolete_hooks_count} obsolete hooks, "
                f"Python {result.python_requires} required",
            )

        return output_lines
