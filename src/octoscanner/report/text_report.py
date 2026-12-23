from __future__ import annotations

import sys
from typing import TYPE_CHECKING, TextIO

from rich.text import Text

from .formatting import (
    FINDING_SECTIONS,
    SINCE_LABELS,
    create_console,
    format_rule_statistics_title,
    format_scanner_setup,
    get_style,
    style_finding,
    style_plugin_title,
    style_rule_statistic_message,
    style_section_title,
    style_update_notice,
)

if TYPE_CHECKING:
    from pathlib import Path

    from octoscanner.models import RuleStatistic, ScanReport, ScanResult

_INDENT = "  "
"""Indentation of each nesting level."""


def print_scan_report_text(
    scan_report: ScanReport,
    out: TextIO = sys.stdout,
    *,
    color: bool = True,
    update_notice: str | None = None,
) -> None:
    """Print a scan report as plain text.

    Args:
        scan_report (ScanReport): Results of the scan to print.
        out (TextIO): Output stream to write to.
        color (bool): Whether to color the output when ``out`` is a terminal.
        update_notice (str | None): Notice about a newer octoscanner, or
            ``None`` for no notice.

    Examples:
        >>> print_scan_report_text(scan_report)
        >>> print_scan_report_text(scan_report, out=sys.stderr, color=False)

    """

    def print_lines(lines: list[Text], level: int = 0) -> None:
        """Print lines of text, indented to a nesting level.

        Args:
            lines (list[Text]): Text to print, each one possibly spanning several lines.
            level (int): Nesting level of the text.

        """
        for text in lines:
            for line in text.split("\n", allow_blank=True):
                console.print(Text(_INDENT * level).append_text(line) if line.plain else line)

    def print_plugin(plugin_path: Path, scan_result: ScanResult) -> None:
        """Print a single plugin's findings.

        Args:
            plugin_path (Path): Path to the plugin directory.
            scan_result (ScanResult): Scan result containing findings for this plugin.

        """
        summary = ", ".join(
            f"{len(getattr(scan_result, scan_result_attr))} {title.lower()}"
            for title, scan_result_attr, _ in FINDING_SECTIONS
            if getattr(scan_result, scan_result_attr)
        )
        summary_title = f"Summary ({len(scan_result.findings)} total findings): "
        print_lines([style_plugin_title(plugin_path)])
        print_lines([Text.assemble((summary_title, get_style("header")), summary)], level=1)

        for title, scan_result_attr, style_keys in FINDING_SECTIONS:
            findings = getattr(scan_result, scan_result_attr)
            if findings:
                since_label = SINCE_LABELS.get(scan_result_attr)

                console.print()
                print_lines([style_section_title(title, findings, style_keys)], level=1)
                for i, finding in enumerate(findings):
                    if i > 0:
                        console.print()
                    print_lines(style_finding(finding, since_label=since_label), level=2)

    def print_rule_statistics(rule_statistics: list[RuleStatistic]) -> None:
        """Print a table of how often each rule matched.

        Args:
            rule_statistics (list[RuleStatistic]): How often each rule matched, in the order of the table rows.

        """
        cells = [("Total matches", "Plugins matched", "Rule ID")]
        cells.extend(
            (str(statistic.total_matches), str(statistic.plugins_matched), statistic.rule_id)
            for statistic in rule_statistics
        )
        matches_width, plugins_width, rule_id_width = (max(len(row[column]) for row in cells) for column in range(3))
        aligned_cells = [
            f"{total_matches:>{matches_width}}  {plugins_matched:>{plugins_width}}  {rule_id:<{rule_id_width}}  "
            for total_matches, plugins_matched, rule_id in cells
        ]

        table_lines = [Text(f"{aligned_cells[0]}Message", style=get_style("header"))]
        table_lines.extend(
            Text(row_cells).append_text(style_rule_statistic_message(statistic))
            for row_cells, statistic in zip(aligned_cells[1:], rule_statistics, strict=True)
        )

        print_lines([Text(format_rule_statistics_title(scan_report, rule_statistics), style=get_style("header"))])
        print_lines(table_lines, level=1)

    for warning in scan_report.warnings:
        print(f"Warning: {warning}", file=sys.stderr)

    console = create_console(out, color=color, soft_wrap=True)

    console.print()
    print_lines([Text(format_scanner_setup(scan_report))])
    if update_notice:
        print_lines([style_update_notice(update_notice)])

    plugins_without_issues_paths = []
    for plugin_path, scan_result in scan_report.results:
        if scan_result.has_issues:
            console.print()
            print_plugin(plugin_path, scan_result)
        else:
            plugins_without_issues_paths.append(plugin_path)

    if plugins_without_issues_paths:
        console.print()
        print_lines([Text(f"Plugins without issues ({len(plugins_without_issues_paths)})", style=get_style("header"))])
        print_lines(
            [Text(str(plugin_path), style=get_style("file_path")) for plugin_path in plugins_without_issues_paths],
            level=1,
        )

    rule_statistics = scan_report.rule_statistics()
    if rule_statistics:
        console.print()
        print_rule_statistics(rule_statistics)
