"""Interface to the scan engines (e.g., Semgrep/Opengrep)."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from octoscanner import PLUGINS_SRC_DIR
from octoscanner.models import ScanEngineMessage

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True)
class Engine:
    """Scan engine that matches rules against source code.

    Attributes:
        name (str): Name of the engine, e.g. ``"Semgrep"``.
        executable (str): Name of the command that runs the engine.
        arguments (tuple[str, ...]): Command-line arguments that the engine needs,
            besides those common to all engines.

    """

    name: str
    executable: str
    arguments: tuple[str, ...] = ()


SEMGREP = Engine(name="Semgrep", executable="semgrep", arguments=("--metrics=off",))
OPENGREP = Engine(name="Opengrep", executable="opengrep")

ENGINES = {"opengrep": OPENGREP, "semgrep": SEMGREP}
"""Scan engines by their command-line name, in the order they're tried when none is chosen."""

_RULE_TIMEOUT = 30
"""Maximum time that a rule can take on a file, in seconds."""

_LIBRARY_FILES = (
    "Chart[.-]*js",
    "chart.umd[.-]*js",
    "chartjs[.-]*js",
    "d3[.-]*js",
    "fontawesome[.-]*js",
    "jquery.*js",
    "jquery-[0-9]*js",
    "jquery-ui[.-]*js",
    "knockout[.-]*js",
    "lodash[.-]*js",
    "moment[.-]*js",
    "plotly[.-]*js",
    "quill[.-]*js",
    "select2[.-]*js",
    "three[.-]*js",
    "vue[.-]*js",
)
"""Patterns of the popular JavaScript libraries to skip."""


@dataclass(frozen=True)
class ScanOptions:
    """Options that tune a scan.

    Attributes:
        engine (Engine | None): Engine that runs the scan, or ``None`` for the first one installed.
        exclude (list[str]): Patterns of the files to skip.
        exclude_rules (list[str]): IDs of the rules to skip.
        no_git_ignore (bool): Whether to scan also the files ignored by ``.gitignore``.

    """

    engine: Engine | None = None
    exclude: list[str] = field(default_factory=list)
    exclude_rules: list[str] = field(default_factory=list)
    no_git_ignore: bool = False


class EngineError(RuntimeError):
    """Failure of the scan engine.

    Attributes:
        errors (list[ScanEngineMessage]): Errors that the engine reported, if any.
        warnings (list[ScanEngineMessage]): Warnings that the engine reported, if any.

    """

    def __init__(
        self,
        message: str,
        errors: list[ScanEngineMessage] | None = None,
        warnings: list[ScanEngineMessage] | None = None,
    ) -> None:
        """Initialize the error."""
        super().__init__(message + "".join(f"\n  {error}" for error in errors or []))
        self.errors = errors or []
        self.warnings = warnings or []


def find_installed_engine() -> Engine:
    """Return the first scan engine installed, trying them in the order of ``ENGINES``.

    Returns:
        Engine: The first scan engine whose command is on the ``PATH``.

    Raises:
        EngineError: If no scan engine is installed.

    """
    for engine in ENGINES.values():
        if shutil.which(engine.executable):
            return engine
    msg = f"No scan engine found: install {' or '.join(engine.name for engine in ENGINES.values())}"
    raise EngineError(msg)


def run_engine(
    targets: list[Path],
    rule_paths: list[Path],
    options: ScanOptions,
) -> tuple[list[dict], list[ScanEngineMessage]]:
    """Run the scan engine with the given rule paths and return the JSON results list, with the engine's warnings."""
    engine = options.engine or find_installed_engine()

    configs = [arg for rule_path in rule_paths for arg in ("--config", str(rule_path))]
    targets_str = [str(target) for target in targets]

    # Bypass octoscanner's own .gitignore when scanning PLUGINS_SRC_DIR
    plugins_src_root = PLUGINS_SRC_DIR.resolve()
    targets_plugins_src = any(target.resolve().is_relative_to(plugins_src_root) for target in targets)

    cmd = [
        engine.executable,
        "scan",
        *configs,
        "--json",
        *engine.arguments,
        "--no-rewrite-rule-ids",
        "--quiet",
        "--timeout",
        str(_RULE_TIMEOUT),
        *(arg for pattern in (*_LIBRARY_FILES, *options.exclude) for arg in ("--exclude", pattern)),
        *(arg for rule_id in options.exclude_rules for arg in ("--exclude-rule", rule_id)),
        *(["--no-git-ignore"] if options.no_git_ignore or targets_plugins_src else []),
        *targets_str,
    ]

    # Run the scan engine
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603 - no shell, args from the CLI
    except FileNotFoundError as exc:
        msg = f"{engine.name} is not installed or not on PATH"
        raise EngineError(msg) from exc

    # Read the JSON report
    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError:
        report = None
    if not (
        isinstance(report, dict)
        and isinstance(report.get("results"), list)
        and isinstance(report.get("errors", []), list)
    ):
        details = completed.stderr.strip() or "no error message"
        msg = f"{engine.name} exited with code {completed.returncode} without a JSON report: {details}"
        raise EngineError(msg)

    # Split the errors from the warnings
    errors, warnings = [], []
    for entry in report.get("errors", []):
        is_warning = isinstance(entry, dict) and entry.get("level") in ("warn", "info")
        (warnings if is_warning else errors).append(_scan_engine_message(entry, engine.name))

    # Fail on any error or non-zero exit code
    if errors or completed.returncode != 0:
        msg = f"{engine.name} failed with exit code {completed.returncode}"
        if not errors:
            msg += f": {completed.stderr.strip() or 'no error message'}"
        raise EngineError(msg, errors, warnings)

    return report["results"], warnings


def _scan_engine_message(entry: object, engine: str) -> ScanEngineMessage:
    """Build the message of an error or warning reported by the scan engine.

    Args:
        entry (object): Error or warning, as reported by the scan engine.
        engine (str): Name of the engine that reported ``entry``, e.g. ``"Semgrep"``.

    Returns:
        ScanEngineMessage: Kind, file and single-line message of ``entry``.

    """
    if not isinstance(entry, dict):
        return ScanEngineMessage(engine=engine, type=None, path=None, message=str(entry))

    # Take the kind, which some entries give as a list starting with it
    kind = entry.get("type")
    if isinstance(kind, list):
        kind = kind[0] if kind else None

    # Take the message, which some entries give only in their long or short form
    message = entry.get("message") or entry.get("long_msg") or entry.get("short_msg") or ""

    # Take the file, which some entries give only in their spans
    spans = entry.get("spans")
    span_file = spans[0].get("file") if isinstance(spans, list) and spans and isinstance(spans[0], dict) else None
    path = entry.get("path") or span_file

    return ScanEngineMessage(
        engine=engine,
        type=str(kind) if kind else None,
        path=str(path) if path else None,
        message=" ".join(str(message).split()),
    )
