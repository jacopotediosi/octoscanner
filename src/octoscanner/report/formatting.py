"""Formatting of the scan reports."""

from __future__ import annotations

import re
import sys
from typing import TYPE_CHECKING, NamedTuple, TextIO

from rich.console import Console
from rich.style import Style
from rich.text import Text

from octoscanner.version_info import get_version_info

if TYPE_CHECKING:
    from pathlib import Path

    from octoscanner.models import Finding, RuleStatistic, ScanReport, ScanResult

FINDING_SECTIONS = (
    # (header title, ScanResult attr, style keys)
    ("Breaking", "breaking", ("error", "header")),
    ("Security", "security", ("error", "header")),
    ("Deprecation", "deprecation", ("warning", "header")),
    ("Quality", "quality", ("warning", "header")),
)
"""Sections of findings of a report, in their order."""

SINCE_LABELS = {
    "breaking": "Breaking since",
    "deprecation": "Deprecated since",
}
"""Label of the version since which a rule applies, by ``ScanResult`` attr of its section."""

BACKTICK_RE = re.compile(r"```(.*?)```|`([^`]+)`", re.DOTALL)
"""Backtick-delimited code fragments: a fenced block in group 1, inline code in group 2."""


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def create_console(out: TextIO, *, color: bool, soft_wrap: bool = False) -> Console:
    """Create a Rich console that colors its output only on terminals.

    Args:
        out (TextIO): Output stream to write to.
        color (bool): Whether to color the output when ``out`` is a terminal.
        soft_wrap (bool): Whether to leave long lines unwrapped.

    Returns:
        Console: A ``Console`` writing to ``out``.

    """
    color = color and out.isatty()
    return Console(file=out, no_color=not color, highlight=False, soft_wrap=soft_wrap)


def print_scan_warnings(scan_report: ScanReport) -> None:
    """Print the warnings of a scan to stderr.

    Args:
        scan_report (ScanReport): Results of the scan.

    """
    for warning in scan_report.warnings:
        print(f"Warning: {warning}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Styling
# ---------------------------------------------------------------------------


def get_style(*style_keys: str) -> Style:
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
        >>> str(get_style("header"))
        'bold'
        >>> str(get_style("header", "error"))
        'bold red'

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


def style_code_fragments(text: str) -> Text:
    r"""Parse backtick-delimited fragments and apply code styles.

    Converts markdown-style backtick code (inline \`code\` and fenced \`\`\`blocks\`\`\`)
    into Rich Text with appropriate styling.

    Args:
        text (str): Plain text possibly containing backtick-delimited code fragments.

    Returns:
        Text: A ``Text`` instance with styled code fragments.

    Examples:
        >>> style_code_fragments("Use `foo()` here").markup
        'Use [cyan]foo()[/cyan] here'
        >>> style_code_fragments("Example:\n```python\nprint('hi')\n```").markup
        "Example:\n[grey62]print('hi')[/grey62]"

    """
    result = Text()
    last = 0
    for m in BACKTICK_RE.finditer(text):
        if m.start() > last:
            result.append(text[last : m.start()])
        is_block = m.group(1) is not None
        code = m.group(1) if is_block else m.group(2)
        if is_block:
            code = re.sub(r"^\w*\n", "", code).strip("\n")
        result.append(code, style=get_style("code_snippet" if is_block else "inline_code"))
        last = m.end()
    if last < len(text):
        result.append(text[last:])
    return result


# ---------------------------------------------------------------------------
# Report structure
# ---------------------------------------------------------------------------


class FindingSection(NamedTuple):
    """A section of a plugin's findings in a report.

    Attributes:
        title (str): Name of the section, e.g. ``"Breaking"``.
        findings (list[Finding]): Findings of the section.
        style_keys (tuple[str, ...]): Style keys of the title (see ``get_style``).
        since_label (str | None): Label of the version since which the rules of the section apply,
            or ``None`` for sections without one.

    """

    title: str
    findings: list[Finding]
    style_keys: tuple[str, ...]
    since_label: str | None


def finding_sections(scan_result: ScanResult) -> list[FindingSection]:
    """Return the sections of a plugin's findings.

    Args:
        scan_result (ScanResult): Scan result of the plugin.

    Returns:
        list[FindingSection]: Sections that have findings, in the order of ``FINDING_SECTIONS``.

    """
    sections = []
    for title, scan_result_attr, style_keys in FINDING_SECTIONS:
        findings = getattr(scan_result, scan_result_attr)
        if findings:
            sections.append(FindingSection(title, findings, style_keys, SINCE_LABELS.get(scan_result_attr)))
    return sections


def split_plugins_by_issues(scan_report: ScanReport) -> tuple[list[tuple[Path, ScanResult]], list[Path]]:
    """Split the plugins of a scan into those with issues and those without.

    Args:
        scan_report (ScanReport): Results of the scan.

    Returns:
        tuple[list[tuple[Path, ScanResult]], list[Path]]: Each plugin with issues, with its scan result,
            and the path of each plugin without issues.

    """
    plugins_with_issues = [
        (plugin_path, scan_result) for plugin_path, scan_result in scan_report.results if scan_result.has_issues
    ]
    plugins_without_issues_paths = [
        plugin_path for plugin_path, scan_result in scan_report.results if not scan_result.has_issues
    ]
    return plugins_with_issues, plugins_without_issues_paths


# ---------------------------------------------------------------------------
# Report text
# ---------------------------------------------------------------------------


def format_scanner_setup(scan_report: ScanReport) -> str:
    """Format the octoscanner, rules and engine that ran a scan.

    Args:
        scan_report (ScanReport): Results of the scan.

    Returns:
        str: Octoscanner, rules and engine that ran the scan.

    """
    return f"{get_version_info().describe()}, with {scan_report.rules.describe()}, using {scan_report.engine}"


def format_findings_summary_title(scan_result: ScanResult) -> str:
    """Format the title of the summary of a plugin's findings.

    Args:
        scan_result (ScanResult): Scan result of the plugin.

    Returns:
        str: Title of the summary.

    """
    return f"Summary ({len(scan_result.findings)} total findings)"


def format_findings_summary(scan_result: ScanResult) -> str:
    """Format the summary of a plugin's findings.

    Args:
        scan_result (ScanResult): Scan result of the plugin.

    Returns:
        str: Summary of the findings.

    """
    return ", ".join(f"{len(section.findings)} {section.title.lower()}" for section in finding_sections(scan_result))


def format_finding_section_title(section: FindingSection) -> str:
    """Format the title of a finding section.

    Args:
        section (FindingSection): The finding section.

    Returns:
        str: Title of the finding section.

    """
    return f"{section.title} ({len(section.findings)} findings)"


def format_plugins_without_issues_title(plugin_paths: list[Path]) -> str:
    """Format the title of the plugins without issues.

    Args:
        plugin_paths (list[Path]): Paths to the directories of the plugins without issues.

    Returns:
        str: Title of the plugins without issues.

    """
    return f"Plugins without issues ({len(plugin_paths)})"


def format_rule_statistics_title(scan_report: ScanReport, rule_statistics: list[RuleStatistic]) -> str:
    """Format the title of the rule statistics of a scan.

    Args:
        scan_report (ScanReport): Results of the scan.
        rule_statistics (list[RuleStatistic]): How often each rule matched in ``scan_report``.

    Returns:
        str: Title of the rule statistics.

    """
    total_rules = len(rule_statistics)
    total_matches = sum(statistic.total_matches for statistic in rule_statistics)
    plugins_with_matches = sum(1 for _, scan_result in scan_report.results if scan_result.findings)
    total_plugins = len(scan_report.results)

    return (
        f"Rule Statistics ({total_rules} rules matched {total_matches} times "
        f"on {plugins_with_matches}/{total_plugins} plugins)"
    )


def format_rule_statistic_message(statistic: RuleStatistic) -> str:
    """Format the message of a rule in the rule statistics.

    Args:
        statistic (RuleStatistic): Statistic of the rule.

    Returns:
        str: Message of the rule.

    """
    return statistic.message.strip().split("\n")[0]


def style_rule_statistic_message(statistic: RuleStatistic) -> Text:
    """Style the message of a rule in the rule statistics.

    Args:
        statistic (RuleStatistic): Statistic of the rule.

    Returns:
        Text: Message of the rule.

    """
    return style_code_fragments(format_rule_statistic_message(statistic))


def style_update_notice(notice: str) -> Text:
    """Style the notice about an octoscanner update available.

    Args:
        notice (str): Notice about an octoscanner update available.

    Returns:
        Text: The styled notice.

    """
    update_line = style_code_fragments(notice)
    update_line.stylize(get_style("warning"))
    return update_line


def style_plugin_title(plugin_path: Path) -> Text:
    """Style the title of a plugin's findings.

    Args:
        plugin_path (Path): Path to the plugin directory.

    Returns:
        Text: Title of the plugin's findings.

    """
    return Text("Plugin ", style=get_style("header")).append(str(plugin_path), style=get_style("file_path"))


def style_finding_section_title(section: FindingSection) -> Text:
    """Style the title of a finding section.

    Args:
        section (FindingSection): The finding section.

    Returns:
        Text: Title of the finding section.

    """
    return Text(format_finding_section_title(section), style=get_style(*section.style_keys))


def style_finding(finding: Finding, since_label: str | None = None) -> list[Text]:
    """Style a single finding.

    Args:
        finding (Finding): The finding to style.
        since_label (str | None): Optional since label (e.g., "Deprecated since").

    Returns:
        list[Text]: Lines of the finding.

    Examples:
        >>> lines = style_finding(finding, since_label="Breaking since")

    """
    lines = []

    lines.append(Text(finding.rule.id, style=get_style("rule_id")))

    lines.append(style_code_fragments(finding.rule.message.strip()))

    if since_label and finding.rule.since:
        lines.append(Text(f"{since_label}: {finding.rule.since}"))

    lines.append(Text("File: ").append(f"{finding.file_path}:{finding.line_number}", style=get_style("file_path")))
    if finding.code_snippet:
        lines.append(Text(finding.code_snippet, style=get_style("code_snippet")))

    if finding.rule.suggestion:
        lines.append(style_code_fragments(f"Suggestion: {finding.rule.suggestion.strip()}"))

    return lines
