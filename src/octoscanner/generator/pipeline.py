"""Generator pipeline orchestration.

Architecture
------------
The generator is a modular pipeline driven by :func:`generate`. It works
in two phases:

1. **Analysis** - Each OctoPrint version is loaded and analyzed on its own
   by analyzers (``analyzers/`` sub-package), which e.g. extract information
   like class hierarchies and deprecation markers from the source code.

2. **Processing** - The analysis results are fed through a sequence of
   processors (``processors/`` sub-package), executed sequentially over a
   shared :class:`~pipeline_state.PipelineState`. Each processor reads the analysis
   data and current rule sets, e.g. comparing consecutive versions, and
   mutates the rules in place.
"""

from __future__ import annotations

from datetime import UTC, datetime

from packaging.version import Version

from octoscanner import OCTOPRINT_ALL_VERSION_BRANCHES, OCTOPRINT_SRC_DIR, get_version
from octoscanner.rule_files import RuleFileMetadata, read_rule_file, write_rule_file

from .analyzers import ANALYZERS
from .pipeline_state import PipelineState
from .processors import PROCESSORS
from .rules.registry import RuleFile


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


def _print_rule_counts(heading: str, rules: dict[RuleFile, list[dict]]) -> None:
    """Print a heading followed by the number of rules of each rule file."""
    print(heading)
    for rule_file, rule_list in rules.items():
        print(f"  {rule_file.path} ({len(rule_list)} rules)")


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
            Cleared existing rules.
            <BLANKLINE>
            === Analyzing OctoPrint python sources ===
            ...

    """
    save = save or force

    octoscanner_version = get_version()
    generated_at = datetime.now(UTC).isoformat(timespec="seconds")
    octoprint_versions_with_branches = _annotate_octoprint_versions_with_branches(versions)

    source_dirs = {}
    for version in versions:
        version_dir = OCTOPRINT_SRC_DIR / version
        if not version_dir.is_dir():
            msg = f"Source not found: {version_dir}"
            raise FileNotFoundError(msg)
        source_dirs[version] = version_dir

    rules, metadata = {}, {}
    for rule_file in RuleFile:
        rules[rule_file], existing_metadata = ([], None) if force else read_rule_file(rule_file.path)
        metadata[rule_file] = _build_metadata(
            octoscanner_version=octoscanner_version,
            generated_at=generated_at,
            octoprint_versions=octoprint_versions_with_branches,
            existing_metadata=existing_metadata,
        )

    if force:
        for rule_file in RuleFile:
            write_rule_file(rule_file.path, rule_file.title, [], metadata[rule_file])
        print("Cleared existing rules.")
        print()

    original_rules = {f: list(r) for f, r in rules.items()}

    pipeline_state = PipelineState(versions=versions, source_dirs=source_dirs, rules=rules)

    for step in (*ANALYZERS, *PROCESSORS):
        print(f"=== {step.title} ===")
        for log_line in step.run(pipeline_state):
            print(log_line)
        print()

    if pipeline_state.rules == original_rules:
        print("Nothing to update.")
        _print_rule_counts("Current rules:", pipeline_state.rules)
        return

    if save:
        for rule_file, rule_list in pipeline_state.rules.items():
            write_rule_file(rule_file.path, rule_file.title, rule_list, metadata[rule_file])
        _print_rule_counts("Saved:", pipeline_state.rules)
    else:
        _print_rule_counts("Generated:", pipeline_state.rules)
        print("Use --save to write to disk.")
