from __future__ import annotations

import warnings
from concurrent.futures import ProcessPoolExecutor
from typing import TYPE_CHECKING, cast

import griffe
from typing_extensions import override

from octoscanner.generator.pipeline_step import PipelineStep

from .callable_shim_extension import GriffeCallableShimExtension
from .compat_settings_extractor import extract_compat_settings_paths
from .control_properties_extractor import extract_control_properties, extract_deprecated_control_properties
from .deprecation_extension import GriffeDeprecationExtension
from .griffe_walker import walk_griffe
from .hooks_extractor import extract_obsolete_hooks, extract_supported_hooks
from .models import PythonAnalysisResult
from .python_compatibility_extractor import extract_default_pythoncompat, extract_python_requires
from .settings_extractor import extract_settings_paths

if TYPE_CHECKING:
    from pathlib import Path

    from octoscanner.generator.pipeline_state import PipelineState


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
        >>> analysis = _python_analyze(Path("octoprint_src/1.10.0"), "1.10.0")
        >>> len(analysis.deprecations)
        58
        >>> analysis.class_hierarchy["AnonymousUser"]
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
    deprecations.sort(
        key=lambda deprecation: (
            deprecation.symbol.module_path or deprecation.symbol.name,
            deprecation.line_number,
        ),
    )

    # Apply "since" fallback for deprecations without an explicit version
    for deprecation in deprecations:
        if deprecation.since is None:
            deprecation.since = version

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


class PythonAnalyzer(PipelineStep):
    """Pipeline analyzer for OctoPrint's Python source code."""

    title = "Analyzing OctoPrint python sources"

    @override
    def run(self, state: PipelineState) -> list[str]:
        """Run Python analysis on OctoPrint source directories.

        Populates ``state.python_analysis_results`` with analysis results
        for each version.

        Args:
            state (PipelineState): Pipeline state to populate.

        Returns:
            list[str]: Log lines describing analysis results.

        """
        output_lines = []

        versions = list(state.source_dirs.keys())
        paths = list(state.source_dirs.values())

        with ProcessPoolExecutor() as executor:
            analyses = list(executor.map(_python_analyze, paths, versions))

        state.python_analysis_results = dict(zip(versions, analyses, strict=True))

        for version, analysis in state.python_analysis_results.items():
            deprecation_count = len(analysis.deprecations)
            class_count = len(analysis.class_hierarchy)
            settings_paths_count = len(analysis.settings_paths)
            compat_settings_paths_count = len(analysis.compat_settings_paths)
            callable_shim_count = len(analysis.callable_property_shims)
            control_properties_count = len(analysis.control_properties)
            deprecated_control_properties_count = len(analysis.deprecated_control_properties)
            supported_hooks_count = len(analysis.supported_hooks)
            obsolete_hooks_count = len(analysis.obsolete_hooks)
            output_lines.append(
                f"  {version}: {class_count} classes, {deprecation_count} deprecations, "
                f"{settings_paths_count} settings paths, {compat_settings_paths_count} compat settings paths, "
                f"{callable_shim_count} callable property shims, {control_properties_count} control properties "
                f"({deprecated_control_properties_count} deprecated), "
                f"{supported_hooks_count} supported hooks, {obsolete_hooks_count} obsolete hooks, "
                f"Python {analysis.python_requires} required",
            )

        return output_lines
