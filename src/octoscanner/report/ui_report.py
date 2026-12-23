from __future__ import annotations

import sys
from typing import TYPE_CHECKING, TextIO

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .formatting import (
    create_console,
    finding_sections,
    format_findings_summary,
    format_findings_summary_title,
    format_plugins_without_issues_title,
    format_rule_statistics_title,
    format_scanner_setup,
    get_style,
    print_scan_warnings,
    split_plugins_by_issues,
    style_finding,
    style_finding_section_title,
    style_plugin_title,
    style_rule_statistic_message,
    style_update_notice,
)

if TYPE_CHECKING:
    from pathlib import Path

    from octoscanner.models import ScanReport, ScanResult


def print_scan_report_ui(
    scan_report: ScanReport,
    out: TextIO = sys.stdout,
    *,
    color: bool = True,
    update_notice: str | None = None,
) -> None:
    """Print a scan report as nested panels.

    Args:
        scan_report (ScanReport): Results of the scan to print.
        out (TextIO): Output stream to write to.
        color (bool): Whether to color the output when ``out`` is a terminal.
        update_notice (str | None): Notice about a newer octoscanner, or
            ``None`` for no notice.

    Examples:
        >>> print_scan_report_ui(scan_report)
        >>> print_scan_report_ui(scan_report, out=sys.stderr, color=False)

    """

    def build_plugin_panel(plugin_path: Path, scan_result: ScanResult) -> Panel:
        """Build a panel for a single plugin's findings.

        Args:
            plugin_path (Path): Path to the plugin directory.
            scan_result (ScanResult): Scan result containing findings for this plugin.

        Returns:
            Panel: A ``Panel`` containing the plugin's findings.

        Examples:
            >>> panel = build_plugin_panel(Path("/home/user/myplugin"), scan_result)

        """
        summary_panel = Panel(
            format_findings_summary(scan_result),
            title=Text(format_findings_summary_title(scan_result), style=get_style("header")),
        )
        plugin_subpanels = [summary_panel]

        for section in finding_sections(scan_result):
            finding_lines = []
            for i, finding in enumerate(section.findings):
                if i > 0:
                    finding_lines.append("")
                finding_lines.extend(style_finding(finding, since_label=section.since_label))

            finding_section_panel = Panel(
                Group(*finding_lines),
                title=style_finding_section_title(section),
            )
            plugin_subpanels.append(finding_section_panel)

        return Panel(
            Group(*plugin_subpanels),
            title=style_plugin_title(plugin_path),
        )

    def build_plugins_without_issues_panel(plugin_paths: list[Path]) -> Panel | None:
        """Build a panel listing plugin paths without issues.

        Args:
            plugin_paths (list[Path]): List of plugin paths without issues.

        Returns:
            Panel | None: A ``Panel`` listing the plugin paths, or ``None`` if empty.

        """
        if not plugin_paths:
            return None

        content = Text()
        for i, plugin_path in enumerate(plugin_paths):
            if i > 0:
                content.append("\n")
            content.append(str(plugin_path), style=get_style("file_path"))

        return Panel(
            content,
            title=Text(format_plugins_without_issues_title(plugin_paths), style=get_style("header")),
        )

    def build_rule_statistics_panel(scan_report: ScanReport) -> Panel | None:
        """Build a panel with aggregated rule statistics.

        Aggregates rule match counts across all plugins and displays them
        in a tabular format sorted by frequency.

        Args:
            scan_report (ScanReport): Results of the scan.

        Returns:
            Panel | None: A ``Panel`` containing the rule statistics table, or ``None`` if no matches.

        Examples:
            >>> panel = build_rule_statistics_panel(scan_report)

        """
        rule_statistics = scan_report.rule_statistics()
        if not rule_statistics:
            return None

        table = Table(box=None, show_header=True, padding=(0, 2, 0, 0))
        table.add_column("Total\nmatches", justify="right")
        table.add_column("Plugins\nmatched", justify="right")
        table.add_column("Rule ID")
        table.add_column("Message")
        for statistic in rule_statistics:
            table.add_row(
                str(statistic.total_matches),
                str(statistic.plugins_matched),
                statistic.rule_id,
                style_rule_statistic_message(statistic),
            )

        return Panel(
            table,
            title=Text(format_rule_statistics_title(scan_report, rule_statistics), style=get_style("header")),
        )

    print_scan_warnings(scan_report)

    console = create_console(out, color=color)

    plugins_with_issues, plugins_without_issues_paths = split_plugins_by_issues(scan_report)

    plugin_panels = [build_plugin_panel(plugin_path, scan_result) for plugin_path, scan_result in plugins_with_issues]
    footer_panels = []

    plugins_without_issues_panel = build_plugins_without_issues_panel(plugins_without_issues_paths)
    if plugins_without_issues_panel:
        footer_panels.append(plugins_without_issues_panel)

    rule_statistics_panel = build_rule_statistics_panel(scan_report)
    if rule_statistics_panel:
        footer_panels.append(rule_statistics_panel)

    all_panels = [*plugin_panels, *footer_panels]

    version_line = Text(format_scanner_setup(scan_report), justify="center")
    spaced_panels = ["", version_line]
    if update_notice:
        update_line = style_update_notice(update_notice)
        update_line.justify = "center"
        spaced_panels.append(update_line)

    spaced_panels.append("")
    for plugin_panel in all_panels:
        spaced_panels.append(plugin_panel)
        spaced_panels.append("")

    outer_panel = Panel(
        Group(*spaced_panels),
        title=Text("OctoScanner", style=get_style("header")),
    )
    console.print()
    console.print(outer_panel)
