from __future__ import annotations

import json
import sys
from dataclasses import asdict, fields
from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING, TextIO

from packaging.version import Version

from octoscanner.models import ScanEngineMessage
from octoscanner.rule_files import RulesSummary
from octoscanner.scanning import EngineError
from octoscanner.version_info import get_version_info

if TYPE_CHECKING:
    from _typeshed import DataclassInstance

    from octoscanner.models import ScanReport


def _json_dict(items: list[tuple[str, object]]) -> dict:
    """Build a dict from the fields of a dataclass instance, converting enum members, versions and times for JSON.

    Args:
        items (list[tuple[str, object]]): ``(name, value)`` pair of each field.

    Returns:
        dict: Fields by name, with enum members as their value, versions as strings and times in ISO 8601.

    """
    return {name: _json_value(value) for name, value in items}


def _json_value(value: object) -> object:
    """Convert a value of a dataclass field for JSON.

    Args:
        value (object): Value of the field.

    Returns:
        object: The value of an enum member, a version as a string, a time in ISO 8601, or the value itself.

    Examples:
        >>> _json_value(datetime.fromisoformat("2026-12-23 10:30Z"))
        '2026-12-23T10:30:00+00:00'

    """
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Version):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _null_fields(dataclass_type: type[DataclassInstance]) -> dict[str, None]:
    """Build a dict mapping each field of a dataclass to ``None``.

    Args:
        dataclass_type (type[DataclassInstance]): Dataclass to take the field names from.

    Returns:
        dict[str, None]: ``None`` by field name, in the order of the fields.

    """
    return dict.fromkeys(field.name for field in fields(dataclass_type))


def _build_json_report(scan_report: ScanReport) -> dict:
    """Build the JSON report of a completed scan.

    Args:
        scan_report (ScanReport): Results of the scan.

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
                    category: [asdict(finding, dict_factory=_json_dict) for finding in findings]
                    for category, findings in findings_by_category.items()
                },
            },
        )

    return _json_report(
        errors=[],
        warnings=[asdict(warning) for warning in scan_report.warnings],
        rules=asdict(scan_report.rules),
        engine=scan_report.engine,
        plugins=plugins,
        rule_statistics=[asdict(statistic) for statistic in scan_report.rule_statistics()],
    )


def _build_json_error_report(error: Exception) -> dict:
    """Build the JSON report of a failed command.

    Args:
        error (Exception): Error that made the command fail.

    Returns:
        dict: the JSON error report.

    """
    if isinstance(error, EngineError) and error.errors:
        errors = [asdict(engine_error) for engine_error in error.errors]
    else:
        errors = [{**_null_fields(ScanEngineMessage), "message": str(error)}]
    warnings = [asdict(warning) for warning in error.warnings] if isinstance(error, EngineError) else []

    return _json_report(
        errors=errors,
        warnings=warnings,
        rules=_null_fields(RulesSummary),
        engine=None,
        plugins=[],
        rule_statistics=[],
    )


def _json_report(
    errors: list[dict],
    warnings: list[dict],
    rules: dict,
    engine: str | None,
    plugins: list[dict],
    rule_statistics: list[dict],
) -> dict:
    """Assemble the top-level keys of the JSON report."""
    return {
        "octoscanner": asdict(get_version_info(), dict_factory=_json_dict),
        "rules": rules,
        "engine": engine,
        "errors": errors,
        "warnings": warnings,
        "plugins": plugins,
        "rule_statistics": rule_statistics,
    }


def print_scan_report_json(scan_report: ScanReport, out: TextIO = sys.stdout) -> None:
    """Print a scan report as JSON.

    Args:
        scan_report (ScanReport): Results of the scan to print.
        out (TextIO): Output stream to write to.

    Examples:
        >>> print_scan_report_json(scan_report)
        >>> print_scan_report_json(scan_report, out=open("out.json", "w"))

    """
    json.dump(_build_json_report(scan_report), out, indent=2)
    out.write("\n")


def print_error_json(error: Exception, out: TextIO = sys.stdout) -> None:
    """Print the error of a failed command as JSON.

    Args:
        error (Exception): Error that made the command fail.
        out (TextIO): Output stream to write to.

    """
    json.dump(_build_json_error_report(error), out, indent=2)
    out.write("\n")
