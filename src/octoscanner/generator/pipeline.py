"""Generator pipeline orchestration.

Architecture
------------
The generator is a modular pipeline driven by :func:`generate`. It runs the
phases of :class:`PipelinePhase` in order, printing each as a numbered section:

1. **Analysis** - Each OctoPrint version is loaded and analyzed on its own
   by analyzers (``analyzers/`` sub-package), which e.g. extract information
   like class hierarchies and deprecation markers from the source code.

2. **Generation** - The analysis results are fed through a sequence of
   processors (``processors/`` sub-package), executed sequentially over a
   shared :class:`~pipeline_state.PipelineState`. Each processor reads the analysis
   data and current rule sets, e.g. comparing consecutive versions, and
   mutates the rules in place.

3. **Filtering** - Processors drop the rules that must not be kept (e.g., known
    false positives, etc).

4. **Normalization** - Processors rework the rules as a whole, e.g. dropping
   those superseded by another rule.

5. **Result** - The rules are compared with those loaded from the rule files,
   and written to them when asked.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import TYPE_CHECKING

from packaging.version import Version
from rich.console import Console

from octoscanner import OCTOPRINT_ALL_VERSION_BRANCHES, OCTOPRINT_SRC_DIR, get_version
from octoscanner.rule_files import RuleFileMetadata, read_rule_file, write_rule_file

from .analyzers import ANALYZERS
from .output import changes_tables, closing_line, opening_line, phase_heading, print_block, rule_files_table
from .pipeline_state import PipelineState
from .processors import FILTERING_PROCESSORS, GENERATION_PROCESSORS, NORMALIZATION_PROCESSORS
from .rules.changes import rule_file_changes
from .rules.registry import RuleFile

if TYPE_CHECKING:
    from .pipeline_step import PipelineStep


class PipelinePhase(Enum):
    """Phase of the generator pipeline.

    The phases run in the order they are declared.

    Attributes:
        title (str): Title of the phase (e.g. ``"Analysis"``).
        steps (list[PipelineStep]): Steps of the phase, in the order they must run.

    """

    ANALYSIS = ("Analysis", ANALYZERS)
    GENERATION = ("Generation", GENERATION_PROCESSORS)
    FILTERING = ("Filtering", FILTERING_PROCESSORS)
    NORMALIZATION = ("Normalization", NORMALIZATION_PROCESSORS)
    RESULT = ("Result", [])

    def __init__(self, title: str, steps: list[PipelineStep]) -> None:
        """Initialize the phase."""
        self.title = title
        self.steps = steps


def _annotate_octoprint_versions_with_branches(versions: list[str]) -> list[str]:
    """Return ``versions`` with branch annotations applied.

    Returns:
        list[str]: The input versions, with `` (<branch> branch)`` appended to
            those that come from a branch.

    Examples:
        >>> _annotate_octoprint_versions_with_branches(["1.11.7", "2.1.0"])
        ['1.11.7', '2.1.0 (dev branch)']

    """
    return [
        f"{v} ({OCTOPRINT_ALL_VERSION_BRANCHES[v]} branch)" if v in OCTOPRINT_ALL_VERSION_BRANCHES else v
        for v in versions
    ]


def _build_metadata(
    octoscanner_version: str,
    generated_at: str,
    octoprint_versions: list[str],
    existing_metadata: RuleFileMetadata | None,
) -> RuleFileMetadata:
    """Build the :class:`RuleFileMetadata` of a rule file.

    Args:
        octoscanner_version: OctoScanner version string to record.
        generated_at: Timestamp string to record.
        octoprint_versions: OctoPrint versions to record, each optionally
            followed by a branch annotation, e.g. ``"2.0.0 (dev branch)"``.
        existing_metadata: Metadata whose OctoPrint versions are recorded along
            with ``octoprint_versions``, or ``None`` to record only
            ``octoprint_versions``.

    Returns:
        RuleFileMetadata: Metadata of the rule file.

    Examples:
        >>> _build_metadata(
        ...     octoscanner_version="0.1.0",
        ...     generated_at="2026-04-30T12:00:00+00:00",
        ...     octoprint_versions=["1.4.0", "2.0.0 (next branch)"],
        ...     existing_metadata=None,
        ... )
        RuleFileMetadata(octoscanner_version='0.1.0',
                         generated_at='2026-04-30T12:00:00+00:00',
                         octoprint_versions=['1.4.0', '2.0.0 (next branch)'])

    """
    existing_versions = list(existing_metadata.octoprint_versions) if existing_metadata else []

    # Dedup by bare version (without considering branch annotations).
    # Entry from new wins on collision so updated branch annotations are preserved.
    by_bare = {}
    for entry in existing_versions:
        by_bare.setdefault(entry.split(" ", 1)[0], entry)
    for entry in octoprint_versions:
        by_bare[entry.split(" ", 1)[0]] = entry
    merged_versions = sorted(by_bare.values(), key=lambda e: Version(e.split(" ", 1)[0]))

    return RuleFileMetadata(
        octoscanner_version=octoscanner_version,
        generated_at=generated_at,
        octoprint_versions=merged_versions,
    )


def generate(
    versions: list[str],
    *,
    force: bool = False,
    save: bool = False,
) -> None:
    """Analyze the given OctoPrint versions and generate Semgrep rules into the rules directory.

    Args:
        versions (list[str]): Ordered list of OctoPrint version strings to
            analyze (e.g. ``["1.4.0", "1.5.0", ..., "2.0.0"]``).
        force (bool): Clear all existing rules before generating. Implies
            ``save=True``.
        save (bool): Write the resulting rules to disk.

    Raises:
        FileNotFoundError: If any version's source directory is missing.

    Examples:
        Progress is printed to stdout and rules are written to the rules directory:

            >>> generate(["1.4.0", "1.5.0", "1.6.0"], force=True)
            Generating rules from 3 OctoPrint versions (1.4.0 → 1.6.0)...

    """
    # Save when forcing
    save = save or force

    # Collect the generation metadata
    octoscanner_version = get_version()
    generated_at = datetime.now(UTC).isoformat(timespec="seconds")
    octoprint_versions_with_branches = _annotate_octoprint_versions_with_branches(versions)

    # Find the OctoPrint sources
    source_dirs = {}
    for version in versions:
        version_dir = OCTOPRINT_SRC_DIR / version
        if not version_dir.is_dir():
            msg = f"Source not found: {version_dir}"
            raise FileNotFoundError(msg)
        source_dirs[version] = version_dir

    # Load the rules and build the metadata of each rule file
    rules, metadata = {}, {}
    for rule_file in RuleFile:
        rules[rule_file], existing_metadata = ([], None) if force else read_rule_file(rule_file.path)
        metadata[rule_file] = _build_metadata(
            octoscanner_version=octoscanner_version,
            generated_at=generated_at,
            octoprint_versions=octoprint_versions_with_branches,
            existing_metadata=existing_metadata,
        )

    # Create the console
    console = Console(highlight=False, markup=False)

    # Print the opening line
    print_block(console, opening_line(versions, force=force, save=save))

    # Clear the existing rules if needed
    if force:
        for rule_file in RuleFile:
            write_rule_file(rule_file.path, rule_file.title, [], metadata[rule_file])

    # Create the pipeline state
    pipeline_state = PipelineState(versions=versions, source_dirs=source_dirs, rules=rules)

    # Run the phases
    for phase_number, phase in enumerate(PipelinePhase, start=1):
        # Print the phase header
        print_block(console, phase_heading(f"{phase_number}. {phase.title}"))

        # Run the phase steps and print their outputs
        for step in phase.steps:
            for renderable in step.run(pipeline_state):
                print_block(console, renderable)

    # Run the result phase
    _run_result_phase(console, pipeline_state, metadata, force=force, save=save)


def _run_result_phase(
    console: Console,
    pipeline_state: PipelineState,
    metadata: dict[RuleFile, RuleFileMetadata],
    *,
    force: bool,
    save: bool,
) -> None:
    """Print how the run changed the rule files, and write them when asked.

    Args:
        console (Console): Console to print to.
        pipeline_state (PipelineState): State of the run, after all its other phases.
        metadata (dict[RuleFile, RuleFileMetadata]): Metadata to write in each rule file.
        force (bool): Whether the existing rules were cleared before generating.
        save (bool): Whether the resulting rules are written to disk.

    """
    # Print the rule files before and after the run
    loaded_rules = pipeline_state.rules_loaded_from_files
    changes = {
        rule_file: rule_file_changes(loaded_rules[rule_file], pipeline_state.rules[rule_file]) for rule_file in RuleFile
    }
    print_block(console, rule_files_table(loaded_rules, pipeline_state.rules, changes))

    # Check whether the rules changed
    changed = pipeline_state.rules != loaded_rules

    # Print the changed rules, unless forcing
    if changed and not force:
        for table in changes_tables(changes):
            print_block(console, table)

    # Write the rules
    if changed and save:
        for rule_file, rule_list in pipeline_state.rules.items():
            write_rule_file(rule_file.path, rule_file.title, rule_list, metadata[rule_file])

    # Print the closing line
    console.print(closing_line(changed=changed, save=save))
