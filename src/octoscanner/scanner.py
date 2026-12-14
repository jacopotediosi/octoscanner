from __future__ import annotations

import json
import linecache
import subprocess
from pathlib import Path

from packaging.version import Version

from . import PLUGINS_SRC_DIR
from .models import Finding, Rule, RuleType, ScanEngineMessage, ScanReport, ScanResult

SNIPPET_CONTEXT_LINES = 1
"""Lines of context around matched lines in code snippets."""


class EngineError(RuntimeError):
    """Failure of the scan engine (e.g., Semgrep/Opengrep).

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


def scan(
    plugin_paths: list[Path],
    rule_files: list[Path],
    extra_args: list[str] | None = None,
    *,
    use_opengrep: bool = False,
) -> ScanReport:
    """Scan plugin directories by running Semgrep/Opengrep once and mapping results."""
    semgrep_results, warnings = _run_semgrep(plugin_paths, rule_files, extra_args, use_opengrep=use_opengrep)

    # Pre-compute plugin_paths_set
    plugin_paths_set = {plugin_path.resolve(): plugin_path for plugin_path in plugin_paths}

    findings_by_plugin_path = {plugin_path: [] for plugin_path in plugin_paths}
    for semgrep_result in semgrep_results:
        semgrep_result_abs_path = Path(semgrep_result.get("path", "")).resolve()
        # Find which plugin this finding belongs to
        # Walk up parents to find matching plugin path
        plugin_path = _find_plugin_path_by_file_path(semgrep_result_abs_path, plugin_paths_set)
        if plugin_path is None:
            tool_name = "Opengrep" if use_opengrep else "Semgrep"
            msg = f"{tool_name} reported a finding outside the scanned plugins: {semgrep_result_abs_path}"
            raise EngineError(msg, warnings=warnings)
        finding = _semgrep_json_to_finding(semgrep_result, plugin_path)
        findings_by_plugin_path[plugin_path].append(finding)

    scan_results = []
    for plugin_path in plugin_paths:
        findings = sorted(findings_by_plugin_path[plugin_path], key=lambda f: f.rule.id)
        scan_results.append((plugin_path, ScanResult(findings)))

    return ScanReport(results=scan_results, warnings=warnings)


# ---------------------------------------------------------------------------
# Semgrep execution
# ---------------------------------------------------------------------------


def _run_semgrep(
    targets: list[Path],
    rule_files: list[Path],
    extra_args: list[str] | None = None,
    *,
    use_opengrep: bool = False,
) -> tuple[list[dict], list[ScanEngineMessage]]:
    """Run semgrep/opengrep with the given rule files and return the JSON results list, with the engine's warnings."""
    tool_name = "Opengrep" if use_opengrep else "Semgrep"

    configs = [arg for rf in rule_files for arg in ("--config", str(rf))]
    targets_str = [str(target) for target in targets]

    extra_args = list(extra_args or [])

    # Bypass octoscanner's own .gitignore when scanning PLUGINS_SRC_DIR
    plugins_src_root = PLUGINS_SRC_DIR.resolve()
    targets_plugins_src = any(
        plugins_src_root in target.resolve().parents or target.resolve() == plugins_src_root for target in targets
    )
    if targets_plugins_src and "--no-git-ignore" not in extra_args:
        extra_args.append("--no-git-ignore")

    if use_opengrep:
        cmd = [
            "opengrep",
            "scan",
            *configs,
            "--json",
            "--no-rewrite-rule-ids",
            "--quiet",
            *extra_args,
            *targets_str,
        ]
    else:
        cmd = [
            "semgrep",
            "scan",
            *configs,
            "--json",
            "--metrics=off",
            "--no-rewrite-rule-ids",
            "--quiet",
            *extra_args,
            *targets_str,
        ]

    # Run the scan engine
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603 - no shell, args from the CLI
    except FileNotFoundError as exc:
        msg = f"{tool_name} is not installed or not on PATH"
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
        msg = f"{tool_name} exited with code {completed.returncode} without a JSON report: {details}"
        raise EngineError(msg)

    # Split the errors from the warnings
    errors, warnings = [], []
    for entry in report.get("errors", []):
        is_warning = isinstance(entry, dict) and entry.get("level") in ("warn", "info")
        (warnings if is_warning else errors).append(_scan_engine_message(entry, tool_name))

    # Fail on any error or non-zero exit code
    if errors or completed.returncode != 0:
        msg = f"{tool_name} failed with exit code {completed.returncode}"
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


# ---------------------------------------------------------------------------
# Result parsing
# ---------------------------------------------------------------------------


def _find_plugin_path_by_file_path(file_path: Path, plugin_paths_set: dict[Path, Path]) -> Path | None:
    """Find the plugin path that contains the given file path."""
    current = file_path.parent
    while current != current.parent:  # Stop at root
        if current in plugin_paths_set:
            return plugin_paths_set[current]
        current = current.parent
    return None


def _semgrep_json_to_finding(
    semgrep_result: dict,
    plugin_path: Path,
) -> Finding:
    """Convert a result reported by the scan engine into a Finding object."""
    rule = _parse_rule(semgrep_result)

    abs_path = semgrep_result.get("path", "")
    try:
        rel_path = str(Path(abs_path).relative_to(plugin_path))
    except ValueError:
        rel_path = abs_path

    start = semgrep_result.get("start", {})
    end = semgrep_result.get("end", {})
    line = start.get("line", 0)
    end_line = end.get("line")
    snippet = _build_snippet(abs_path, line)

    return Finding(
        rule=rule,
        file_path=rel_path,
        line_number=line,
        end_line_number=end_line,
        code_snippet=snippet,
    )


def _parse_rule(item: dict) -> Rule:
    """Build the Rule that reported a result of the scan engine.

    Args:
        item (dict): Result, as reported by the scan engine.

    Returns:
        Rule: Rule that reported ``item``.

    Raises:
        ValueError: If the metadata of the rule that reported ``item`` is invalid.

    """
    extra = item.get("extra", {})
    meta = extra.get("metadata", {})
    check_id = item.get("check_id", "")
    rule_id = check_id.rsplit(".", 1)[-1]

    try:
        rule_type = RuleType(meta.get("type"))
    except ValueError as exc:
        valid_types = ", ".join(rule_type.value for rule_type in RuleType)
        msg = f"Rule {rule_id} has no valid metadata type: {meta.get('type')!r} is not one of {valid_types}"
        raise ValueError(msg) from exc

    since = Version(str(meta["since"])) if "since" in meta else None

    return Rule(
        id=rule_id,
        type=rule_type,
        message=extra.get("message", ""),
        severity=extra.get("severity", "MEDIUM"),
        suggestion=meta.get("suggestion"),
        since=since,
    )


# ---------------------------------------------------------------------------
# Snippet generation
# ---------------------------------------------------------------------------


def _build_snippet(abs_path: str, start_line: int) -> str:
    """Build a numbered code snippet from the source file."""
    if start_line < 1:
        return ""

    first = max(start_line - SNIPPET_CONTEXT_LINES, 1)
    last = start_line + SNIPPET_CONTEXT_LINES
    result = []
    for lineno in range(first, last + 1):
        content = linecache.getline(abs_path, lineno)
        if not content:
            break
        marker = ">" if lineno == start_line else " "
        result.append(f"  {marker} {lineno:>4} | {content.rstrip()}")
    return "\n".join(result)
