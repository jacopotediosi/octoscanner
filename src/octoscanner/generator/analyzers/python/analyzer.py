from __future__ import annotations

import warnings
from concurrent.futures import ProcessPoolExecutor
from typing import TYPE_CHECKING, cast

import griffe
from typing_extensions import override

from octoscanner.generator.output import StepTable, count_cell, count_column, step_title, text_column
from octoscanner.generator.pipeline_step import PipelineStep

from .callable_shim_extension import GriffeCallableShimExtension
from .compat_settings_extractor import extract_compat_settings_paths
from .control_properties_extractor import extract_control_properties, extract_deprecated_control_properties
from .deprecation_extension import GriffeDeprecationExtension
from .griffe_walker import walk_griffe
from .hooks_extractor import extract_hook_handler_keywords, extract_obsolete_hooks, extract_supported_hooks
from .models import PythonAnalysisResult
from .python_compatibility_extractor import extract_default_pythoncompat, extract_python_requires
from .settings_extractor import extract_settings_paths

if TYPE_CHECKING:
    from pathlib import Path

    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState


def _without_exclusions(python_requires: str) -> str:
    """Drop the exclusions from a version specifier.

    Args:
        python_requires (str): PEP 440 version specifier, e.g. ``">=2.7.9, !=3.0.*, <4"``.

    Returns:
        str: ``python_requires`` without its ``!=`` clauses.

    Examples:
        >>> _without_exclusions(">=2.7.9, !=3.0.*, !=3.1.*, <4")
        '>=2.7.9, <4'
        >>> _without_exclusions(">=3.9,<3.16")
        '>=3.9, <3.16'

    """
    clauses = (clause.strip() for clause in python_requires.split(","))
    return ", ".join(clause for clause in clauses if not clause.startswith("!="))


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
        >>> from pathlib import Path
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
    hook_handler_keywords = extract_hook_handler_keywords(source_dir)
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
        hook_handler_keywords=hook_handler_keywords,
        obsolete_hooks=obsolete_hooks,
    )


class PythonAnalyzer(PipelineStep):
    """Pipeline analyzer for OctoPrint's Python source code."""

    title = "Python analyzer"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        """Run Python analysis on OctoPrint source directories.

        Populates ``state.python_analysis_results`` with analysis results
        for each version.

        Args:
            state (PipelineState): Pipeline state to populate.

        Returns:
            list[RenderableType]: Tables with what the analysis found in each version.

        """
        symbols_and_settings_table = StepTable(
            step_title(self.title, "symbols and settings"),
            text_column("Version", no_wrap=True),
            count_column("Classes"),
            count_column("Deprecated symbols"),
            count_column("Callable property shims"),
            count_column("Settings paths"),
            count_column("Compat overlay settings paths"),
        )
        plugin_interface_table = StepTable(
            step_title(self.title, "plugin interface"),
            text_column("Version", no_wrap=True),
            count_column("Control properties"),
            count_column("Deprecated control properties"),
            count_column("Supported hooks"),
            count_column("Handler keyword arguments"),
            count_column("Obsolete hooks"),
            text_column("Python required", no_wrap=True),
        )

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
            handler_keywords_count = sum(len(keywords) for keywords in analysis.hook_handler_keywords.values())
            obsolete_hooks_count = len(analysis.obsolete_hooks)
            symbols_and_settings_table.add_row(
                version,
                count_cell(class_count),
                count_cell(deprecation_count),
                count_cell(callable_shim_count),
                count_cell(settings_paths_count),
                count_cell(compat_settings_paths_count),
            )
            plugin_interface_table.add_row(
                version,
                count_cell(control_properties_count),
                count_cell(deprecated_control_properties_count),
                count_cell(supported_hooks_count),
                count_cell(handler_keywords_count),
                count_cell(obsolete_hooks_count),
                _without_exclusions(analysis.python_requires),
            )

        return [symbols_and_settings_table, plugin_interface_table]
