from __future__ import annotations

import re
import sys
from datetime import UTC, datetime
from typing import TYPE_CHECKING, TextIO

from rich.console import Console, Group
from rich.panel import Panel
from rich.style import Style
from rich.table import Table
from rich.text import Text

from octoscanner import get_version

if TYPE_CHECKING:
    from pathlib import Path

    from octoscanner.models import Finding, ScanReport, ScanResult
    from octoscanner.rule_files import RuleFileMetadata

_FINDING_SECTIONS = (
    # (header title, ScanResult attr, style keys)
    ("Breaking", "breaking", ("error", "header")),
    ("Security", "security", ("error", "header")),
    ("Deprecation", "deprecation", ("warning", "header")),
    ("Quality", "quality", ("warning", "header")),
)

_SINCE_LABELS = {
    "breaking": "Breaking since",
    "deprecation": "Deprecated since",
}

_BACKTICK_RE = re.compile(r"```(.*?)```|`([^`]+)`", re.DOTALL)


# ---------------------------------------------------------------------------
# Styling
# ---------------------------------------------------------------------------


def _get_style(*style_keys: str) -> Style:
    """Return a Rich Style combining one or more predefined style keys.

    Args:
        *style_keys (str): One or more style key names to combine.
            Available keys:
            - ``header``
            - ``rule_id``
            - ``file_path``
            - ``code_snippet``
            - ``inline_code``
            - ``error``
            - ``warning``

    Returns:
        Style: A combined ``Style`` instance.

    Examples:
        >>> _get_style("header")           # bold
        >>> _get_style("header", "error")  # bold red

    """
    styles = {
        "header": "bold",
        "rule_id": "bold",
        "file_path": "cyan",
        "code_snippet": "grey62",
        "inline_code": "cyan",
        "error": "red",
        "warning": "yellow",
    }
    return Style.combine([Style.parse(styles[k]) for k in style_keys])


def _style_code_fragments(text: str) -> Text:
    r"""Parse backtick-delimited fragments and apply code styles.

    Converts markdown-style backtick code (inline \`code\` and fenced \`\`\`blocks\`\`\`)
    into Rich Text with appropriate styling.

    Args:
        text (str): Plain text possibly containing backtick-delimited code fragments.

    Returns:
        Text: A ``Text`` instance with styled code fragments.

    Examples:
        >>> _style_code_fragments("Use `foo()` here")
        >>> _style_code_fragments("Example:\n```python\nprint('hi')\n```")

    """
    result = Text()
    last = 0
    for m in _BACKTICK_RE.finditer(text):
        if m.start() > last:
            result.append(text[last : m.start()])
        is_block = m.group(1) is not None
        code = m.group(1) if is_block else m.group(2)
        if is_block:
            code = re.sub(r"^\w*\n", "", code).strip("\n")
        result.append(code, style=_get_style("code_snippet" if is_block else "inline_code"))
        last = m.end()
    if last < len(text):
        result.append(text[last:])
    return result


# ---------------------------------------------------------------------------
# Scan report printers
# ---------------------------------------------------------------------------


def print_scan_report_text(
    scan_report: ScanReport,
    out: TextIO = sys.stdout,
    *,
    color: bool = True,
) -> None:
    """Print a scan report as nested panels with colored output.

    Includes per-plugin findings and aggregated rule statistics.

    Args:
        scan_report (ScanReport): Results of the scan to print.
        out (TextIO): Output stream to write to.
        color (bool): Whether to color the output when ``out`` is a terminal.

    Examples:
        >>> print_scan_report_text(scan_report)
        >>> print_scan_report_text(scan_report, out=sys.stderr, color=False)

    """

    def format_finding(finding: Finding, since_label: str | None = None) -> list[Text | str]:
        """Return formatted lines for a single finding.

        Generates a list of styled text lines including rule ID, message,
        since label, file location, code snippet, and suggestion.

        Args:
            finding (Finding): The finding to format.
            since_label (str | None): Optional since label (e.g., "Deprecated since").

        Returns:
            list[Text | str]: List of ``Text`` or plain strings representing the finding.

        Examples:
            >>> lines = format_finding(finding, since_label="Breaking since")

        """
        lines = []

        lines.append(Text(finding.rule.id, style=_get_style("rule_id")))
        lines.append(_style_code_fragments(finding.rule.message.strip()))
        if since_label and finding.rule.since:
            lines.append(f"{since_label}: {finding.rule.since}")
        lines.append(Text("File: ").append(f"{finding.file_path}:{finding.line_number}", style=_get_style("file_path")))
        if finding.code_snippet:
            lines.append(Text(finding.code_snippet, style=_get_style("code_snippet")))
        if finding.rule.suggestion:
            lines.append(_style_code_fragments(f"Suggestion: {finding.rule.suggestion.strip()}"))

        return lines

    def format_generated_at(value: str | None) -> str:
        """Render an ISO-8601 timestamp as ``YYYY-MM-DD HH:MM:SS UTC``.

        Returns:
            str: The formatted timestamp, ``"-"`` for ``None``/empty input, or
                the raw string if parsing fails.

        """
        if not value:
            return "-"
        try:
            dt = datetime.fromisoformat(value)
        except ValueError:
            return value
        if dt.tzinfo is not None:
            dt = dt.astimezone(UTC)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    def build_rule_files_panel(rule_files: list[tuple[str, RuleFileMetadata | None]]) -> Panel:
        """Build a panel listing rule files with their generation metadata.

        Args:
            rule_files (list[tuple[str, RuleFileMetadata | None]]): Each rule file
                used by the scan, with its metadata.

        Returns:
            Panel: A ``Panel`` containing the table.

        """
        table = Table(box=None, show_header=True, padding=(0, 2, 0, 0))
        table.add_column("Rule file")
        table.add_column("Generated by")
        table.add_column("Generated at")
        table.add_column("For OctoPrint versions")
        for path, meta in rule_files:
            if meta is None:
                table.add_row(Text(path, style=_get_style("file_path")), "-", "-", "-")
                continue
            table.add_row(
                Text(path, style=_get_style("file_path")),
                meta.octoscanner_version or "-",
                format_generated_at(meta.generated_at),
                ", ".join(meta.octoprint_versions) if meta.octoprint_versions else "-",
            )

        return Panel(
            table,
            title=Text(f"Loaded rule files ({len(rule_files)})", style=_get_style("header")),
        )

    def build_plugin_panel(plugin_path: Path, scan_result: ScanResult) -> Panel | None:
        """Build a panel for a single plugin's findings.

        Creates a nested panel structure with a summary panel at the top,
        followed by section panels for each finding section
        (see ``_FINDING_SECTIONS``).

        Args:
            plugin_path (Path): Path to the plugin directory.
            scan_result (ScanResult): Scan result containing findings for this plugin.

        Returns:
            Panel | None: A ``Panel`` containing the plugin's findings, or ``None`` if no issues.

        Examples:
            >>> panel = build_plugin_panel(Path("/home/user/myplugin"), scan_result)

        """
        if not scan_result.has_issues:
            return None

        plugin_subpanels = []
        summary_panel_parts = []
        finding_section_panels = []

        for title, scan_result_attr, style_keys in _FINDING_SECTIONS:
            findings = getattr(scan_result, scan_result_attr)
            if findings:
                since_label = _SINCE_LABELS.get(scan_result_attr)

                finding_lines = []
                for i, finding in enumerate(findings):
                    if i > 0:
                        finding_lines.append("")
                    finding_lines.extend(format_finding(finding, since_label=since_label))

                finding_section_panel = Panel(
                    Group(*finding_lines),
                    title=Text(f"{title} ({len(findings)} findings)", style=_get_style(*style_keys)),
                )
                finding_section_panels.append(finding_section_panel)

                summary_panel_parts.append(f"{len(findings)} {title.lower()}")

        summary_panel = Panel(
            ", ".join(summary_panel_parts),
            title=Text(f"Summary ({len(scan_result.findings)} total findings)", style=_get_style("header")),
        )
        plugin_subpanels.append(summary_panel)
        plugin_subpanels.extend(finding_section_panels)

        return Panel(
            Group(*plugin_subpanels),
            title=Text("Plugin ", style=_get_style("header")).append(str(plugin_path), style=_get_style("file_path")),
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
            content.append(str(plugin_path), style=_get_style("file_path"))

        return Panel(
            content,
            title=Text(f"Plugins without issues ({len(plugin_paths)})", style=_get_style("header")),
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

        total_rules = len(rule_statistics)
        total_matches = sum(statistic.total_matches for statistic in rule_statistics)
        plugins_with_matches = sum(1 for _, scan_result in scan_report.results if scan_result.findings)
        total_plugins = len(scan_report.results)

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
                _style_code_fragments(statistic.message.strip().split("\n")[0]),
            )

        return Panel(
            table,
            title=Text(
                f"Rule Statistics ({total_rules} rules matched {total_matches} times "
                f"on {plugins_with_matches}/{total_plugins} plugins)",
                style=_get_style("header"),
            ),
        )

    for warning in scan_report.warnings:
        print(f"Warning: {warning}", file=sys.stderr)

    scan_results = scan_report.results
    color = color and out.isatty()
    console = Console(file=out, no_color=not color, highlight=False)

    plugin_panels = []
    footer_panels = []

    plugins_without_issues_paths = []

    rule_files_panel = build_rule_files_panel(scan_report.rule_files)

    for plugin_path, scan_result in scan_results:
        plugin_panel = build_plugin_panel(plugin_path, scan_result)
        if plugin_panel:
            plugin_panels.append(plugin_panel)
        else:
            plugins_without_issues_paths.append(plugin_path)

    plugins_without_issues_panel = build_plugins_without_issues_panel(plugins_without_issues_paths)
    if plugins_without_issues_panel:
        footer_panels.append(plugins_without_issues_panel)

    rule_statistics_panel = build_rule_statistics_panel(scan_report)
    if rule_statistics_panel:
        footer_panels.append(rule_statistics_panel)

    all_panels = [rule_files_panel, *plugin_panels, *footer_panels]

    spaced_panels = [""]
    for plugin_panel in all_panels:
        spaced_panels.append(plugin_panel)
        spaced_panels.append("")

    outer_panel = Panel(
        Group(*spaced_panels),
        title=Text(f"OctoScanner {get_version()}", style=_get_style("header")),
    )
    console.print()
    console.print(outer_panel)
