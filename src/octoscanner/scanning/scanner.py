from __future__ import annotations

import linecache
from dataclasses import replace
from pathlib import Path

from packaging.version import Version

from octoscanner.models import Finding, Rule, RuleCategory, ScanReport, ScanResult
from octoscanner.rule_files import resolve_rule_selectors, summarize_rules

from .engine import EngineError, ScanOptions, find_installed_engine, run_engine

_SNIPPET_CONTEXT_LINES = 1
"""Lines of context around matched lines in code snippets."""


def scan(plugin_paths: list[Path], rule_selectors: list[str] | None, options: ScanOptions) -> ScanReport:
    """Scan plugin directories by running the scan engine once and mapping results."""
    plugin_paths = [plugin_path.resolve() for plugin_path in plugin_paths]
    for plugin_path in plugin_paths:
        if not plugin_path.is_dir():
            msg = f"{plugin_path} is not a directory"
            raise FileNotFoundError(msg)

    rule_paths = resolve_rule_selectors(rule_selectors)

    engine = options.engine or find_installed_engine()
    engine_results, warnings = run_engine(plugin_paths, rule_paths, replace(options, engine=engine))

    findings_by_plugin_path = {plugin_path: [] for plugin_path in plugin_paths}
    for engine_result in engine_results:
        engine_result_abs_path = Path(engine_result.get("path", "")).resolve()
        plugin_path = next(
            (parent for parent in engine_result_abs_path.parents if parent in findings_by_plugin_path),
            None,
        )
        if plugin_path is None:
            msg = f"{engine.name} reported a finding outside the scanned plugins: {engine_result_abs_path}"
            raise EngineError(msg, warnings=warnings)

        finding = _finding_from_engine_result(engine_result, plugin_path)
        findings_by_plugin_path[plugin_path].append(finding)

    scan_results = []
    for plugin_path in plugin_paths:
        findings = sorted(findings_by_plugin_path[plugin_path], key=lambda f: f.rule.id)
        scan_results.append((plugin_path, ScanResult(findings)))

    return ScanReport(
        results=scan_results,
        rules=summarize_rules(rule_paths),
        engine=engine.name,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Result parsing
# ---------------------------------------------------------------------------


def _finding_from_engine_result(
    engine_result: dict,
    plugin_path: Path,
) -> Finding:
    """Convert a result reported by the scan engine into a Finding object."""
    rule = _rule_from_engine_result(engine_result)

    abs_path = engine_result.get("path", "")
    try:
        rel_path = str(Path(abs_path).relative_to(plugin_path))
    except ValueError:
        rel_path = abs_path

    start = engine_result.get("start", {})
    end = engine_result.get("end", {})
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


def _rule_from_engine_result(engine_result: dict) -> Rule:
    """Build the Rule that reported a result of the scan engine.

    Args:
        engine_result (dict): Result, as reported by the scan engine.

    Returns:
        Rule: Rule that reported ``engine_result``.

    Raises:
        ValueError: If the metadata of the rule that reported ``engine_result`` is invalid.

    """
    extra = engine_result.get("extra", {})
    meta = extra.get("metadata", {})
    check_id = engine_result.get("check_id", "")
    rule_id = check_id.rsplit(".", 1)[-1]

    try:
        category = RuleCategory(meta.get("type"))
    except ValueError as exc:
        valid_categories = ", ".join(category.value for category in RuleCategory)
        msg = f"Rule {rule_id} has no valid metadata type: {meta.get('type')!r} is not one of {valid_categories}"
        raise ValueError(msg) from exc

    since = Version(str(meta["since"])) if "since" in meta else None

    return Rule(
        id=rule_id,
        type=category,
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

    first = max(start_line - _SNIPPET_CONTEXT_LINES, 1)
    last = start_line + _SNIPPET_CONTEXT_LINES
    result = []
    for lineno in range(first, last + 1):
        content = linecache.getline(abs_path, lineno)
        if not content:
            break
        marker = ">" if lineno == start_line else " "
        result.append(f"  {marker} {lineno:>4} | {content.rstrip()}")
    return "\n".join(result)
