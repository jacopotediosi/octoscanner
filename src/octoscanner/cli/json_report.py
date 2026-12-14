from __future__ import annotations

from dataclasses import asdict, fields
from enum import Enum
from typing import TYPE_CHECKING

from packaging.version import Version

from octoscanner import get_version
from octoscanner.models import RuleFileMetadata, ScanEngineMessage
from octoscanner.scanner import EngineError

if TYPE_CHECKING:
    from octoscanner.models import ScanReport


def build_json_report(
    scan_report: ScanReport,
    rule_files_metadata: list[tuple[str, RuleFileMetadata | None]],
) -> dict:
    """Build the JSON report of a completed scan.

    Args:
        scan_report (ScanReport): Results of the scan.
        rule_files_metadata (list[tuple[str, RuleFileMetadata | None]]): Each rule file used by the scan,
            with its metadata.

    Returns:
        dict: JSON report of ``scan_report``.

    """
    plugins = []
    for plugin_path, scan_result in scan_report.results:
        findings_by_category = {
            "breaking": scan_result.breaking,
            "security": scan_result.security,
            "deprecation": scan_result.deprecation,
            "quality": scan_result.quality,
        }
        plugins.append(
            {
                "plugin_path": str(plugin_path),
                "summary": {category: len(findings) for category, findings in findings_by_category.items()},
                **{
                    category: [
                        asdict(
                            finding,
                            dict_factory=lambda items: {
                                name: value.value
                                if isinstance(value, Enum)
                                else str(value)
                                if isinstance(value, Version)
                                else value
                                for name, value in items
                            },
                        )
                        for finding in findings
                    ]
                    for category, findings in findings_by_category.items()
                },
            },
        )

    return _json_report(
        errors=[],
        warnings=[asdict(warning) for warning in scan_report.warnings],
        rule_files=[
            {
                "path": path,
                **(asdict(metadata) if metadata else dict.fromkeys(field.name for field in fields(RuleFileMetadata))),
            }
            for path, metadata in rule_files_metadata
        ],
        plugins=plugins,
        rule_statistics=[asdict(statistic) for statistic in scan_report.rule_statistics()],
    )


def build_json_error_report(error: Exception) -> dict:
    """Build the JSON report of a failed command.

    Args:
        error (Exception): Error that made the command fail.

    Returns:
        dict: the JSON error report.

    """
    if isinstance(error, EngineError) and error.errors:
        errors = [asdict(engine_error) for engine_error in error.errors]
    else:
        errors = [{**dict.fromkeys(field.name for field in fields(ScanEngineMessage)), "message": str(error)}]
    warnings = [asdict(warning) for warning in error.warnings] if isinstance(error, EngineError) else []

    return _json_report(errors=errors, warnings=warnings, rule_files=[], plugins=[], rule_statistics=[])


def _json_report(
    errors: list[dict],
    warnings: list[dict],
    rule_files: list[dict],
    plugins: list[dict],
    rule_statistics: list[dict],
) -> dict:
    """Assemble the top-level keys of the JSON report."""
    return {
        "octoscanner_version": get_version(),
        "errors": errors,
        "warnings": warnings,
        "rule_files": rule_files,
        "plugins": plugins,
        "rule_statistics": rule_statistics,
    }
