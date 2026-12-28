from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.output import StepTable, count_cell, count_column, step_title, text_column
from octoscanner.generator.pipeline_step import PipelineStep

from .callbacks_extractor import extract_callbacks, extract_mentioned_names
from .deprecations_extractor import extract_deprecations
from .interpreter import Interpreter
from .models import BUNDLED_PLUGINS_DIRECTORY, JSAnalysisResult, JSViewmodel
from .plugins_considered_bundled_extractor import extract_plugins_considered_bundled
from .registrations_extractor import extract_registrations
from .symbols_extractor import extract_symbols
from .tree_sitter_utils import octoprint_js_trees

if TYPE_CHECKING:
    from pathlib import Path

    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState


def _js_analyze(source_dir: Path, version: str) -> JSAnalysisResult:
    """Perform JavaScript analysis on an OctoPrint source directory.

    Args:
        source_dir (Path): Path to the OctoPrint source directory (must
            contain ``src/octoprint/``).
        version (str): OctoPrint version string (e.g. ``"2.0.0"``).

    Returns:
        JSAnalysisResult: A ``JSAnalysisResult`` with results of the analysis.

    Raises:
        ValueError: If ``source_dir / src / octoprint`` contains no JavaScript file,
            none of a bundled plugin, or its JavaScript files register no component
            of the JavaScript client or no viewmodel, or call no callback on the
            viewmodels.

    Examples:
        >>> from pathlib import Path
        >>> analysis = _js_analyze(Path("octoprint_src/2.0.0"), "2.0.0")
        >>> "OctoPrint.printer.initSd" in {deprecation.ref for deprecation in analysis.deprecations}
        True
        >>> analysis.client_components["OctoPrint.printer"]
        'OctoPrintPrinterClient'

    """
    package_dir = source_dir / "src" / "octoprint"
    trees = octoprint_js_trees(source_dir)
    if not trees:
        msg = f"No JavaScript file found in {package_dir}"
        raise ValueError(msg)
    if not any(path.startswith(f"{BUNDLED_PLUGINS_DIRECTORY}/") for path in trees):
        msg = f"No JavaScript file found in {package_dir / BUNDLED_PLUGINS_DIRECTORY}. Manual intervention required."
        raise ValueError(msg)

    registrations = extract_registrations(trees)
    if not registrations.components:
        msg = f"No component of the JavaScript client registered in {package_dir}. Manual intervention required."
        raise ValueError(msg)
    if not registrations.viewmodels:
        msg = f"No viewmodel registered in {package_dir}. Manual intervention required."
        raise ValueError(msg)

    interpreter = Interpreter(trees, registrations)

    symbol_definitions = interpreter.run()
    symbols, symbols_with_unknown_members = extract_symbols(symbol_definitions, interpreter, registrations)

    deprecations = extract_deprecations(symbol_definitions, interpreter, registrations)
    deprecations.sort(key=lambda deprecation: (deprecation.file_path, deprecation.line_number, deprecation.ref))

    # Apply "since" fallback for deprecations without an explicit version
    for deprecation in deprecations:
        if deprecation.since is None:
            deprecation.since = version

    callbacks = extract_callbacks(trees)
    if not callbacks:
        msg = f"No callback called on the viewmodels found in {package_dir}. Manual intervention required."
        raise ValueError(msg)

    mentioned_names = extract_mentioned_names(trees)
    plugins_considered_bundled = extract_plugins_considered_bundled(source_dir)

    return JSAnalysisResult(
        file_count=len(trees),
        client_components={
            component.ref: class_name for (_, class_name), component in sorted(registrations.components.items())
        },
        viewmodels={
            viewmodel.name: JSViewmodel(constructor, viewmodel.additional_names, file_path)
            for (file_path, constructor), viewmodel in sorted(registrations.viewmodels.items())
        },
        deprecations=deprecations,
        symbols=symbols,
        symbols_with_unknown_members=symbols_with_unknown_members,
        callbacks=callbacks,
        mentioned_names=mentioned_names,
        plugins_considered_bundled=plugins_considered_bundled,
    )


class JSAnalyzer(PipelineStep):
    """Pipeline analyzer for OctoPrint's JavaScript source code."""

    title = "JS analyzer"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        """Run JavaScript analysis on OctoPrint source directories.

        Populates ``state.js_analysis_results`` with analysis results
        for each version.

        Args:
            state (PipelineState): Pipeline state to populate.

        Returns:
            list[RenderableType]: Table with what the analysis found in each version.

        """
        table = StepTable(
            step_title(self.title, "symbols"),
            text_column("Version", no_wrap=True),
            count_column("Files"),
            count_column("Client components"),
            count_column("Viewmodels"),
            count_column("Symbols"),
            count_column("Callbacks"),
            count_column("Deprecated symbols"),
            count_column("Deprecated call forms"),
        )

        versions = list(state.source_dirs.keys())
        paths = list(state.source_dirs.values())

        with ProcessPoolExecutor() as executor:
            analyses = list(executor.map(_js_analyze, paths, versions))

        state.js_analysis_results = dict(zip(versions, analyses, strict=True))

        for version, analysis in state.js_analysis_results.items():
            call_form_count = sum(deprecation.call_form is not None for deprecation in analysis.deprecations)
            table.add_row(
                version,
                count_cell(analysis.file_count),
                count_cell(len(analysis.client_components)),
                count_cell(len(analysis.viewmodels)),
                count_cell(len(analysis.symbols)),
                count_cell(len(analysis.callbacks)),
                count_cell(len(analysis.deprecations) - call_form_count),
                count_cell(call_form_count),
            )

        return [table]
