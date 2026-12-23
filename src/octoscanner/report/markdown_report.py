from __future__ import annotations

import re
import sys
from typing import TYPE_CHECKING, TextIO

from .formatting import (
    BACKTICK_RE,
    finding_sections,
    format_finding_section_title,
    format_findings_summary,
    format_findings_summary_title,
    format_plugins_without_issues_title,
    format_rule_statistic_message,
    format_rule_statistics_title,
    format_scanner_setup,
    print_scan_warnings,
    split_plugins_by_issues,
)

if TYPE_CHECKING:
    from pathlib import Path

    from octoscanner.models import Finding, RuleStatistic, ScanReport, ScanResult

_BACKTICK_RUN_RE = re.compile(r"`+")
"""Runs of consecutive backticks."""

_MARKDOWN_SPECIAL_RE = re.compile(
    r"""(?x)
    [\\*<]                                  # escapes, emphasis and HTML tags
    | (?<![A-Za-z0-9])_ | _(?![A-Za-z0-9])  # underscores that can delimit emphasis, unlike those inside words
    """,
)
"""Characters of plain text that Markdown would read as formatting."""


def print_scan_report_markdown(
    scan_report: ScanReport,
    out: TextIO = sys.stdout,
    *,
    update_notice: str | None = None,
) -> None:
    """Print a scan report as Markdown.

    Args:
        scan_report (ScanReport): Results of the scan to print.
        out (TextIO): Output stream to write to.
        update_notice (str | None): Notice about a newer octoscanner, or
            ``None`` for no notice.

    Examples:
        >>> print_scan_report_markdown(scan_report)
        >>> print_scan_report_markdown(scan_report, out=open("report.md", "w"))

    """

    def build_finding_blocks(finding: Finding, since_label: str | None) -> list[str]:
        """Build the Markdown blocks of a single finding.

        Args:
            finding (Finding): The finding to format.
            since_label (str | None): Optional since label (e.g., "Deprecated since").

        Returns:
            list[str]: Markdown blocks of the finding.

        """
        blocks = [f"#### {finding.rule.id}", _format_text(finding.rule.message.strip())]

        if since_label and finding.rule.since:
            blocks.append(f"**{since_label}:** {finding.rule.since}")

        blocks.append(f"**File:** {_format_code_span(f'{finding.file_path}:{finding.line_number}')}")
        if finding.code_snippet:
            blocks.append(_format_code_block(finding.code_snippet))

        if finding.rule.suggestion:
            blocks.append(f"**Suggestion:** {_format_text(finding.rule.suggestion.strip())}")

        return blocks

    def build_plugin_blocks(plugin_path: Path, scan_result: ScanResult) -> list[str]:
        """Build the Markdown blocks of a single plugin's findings.

        Args:
            plugin_path (Path): Path to the plugin directory.
            scan_result (ScanResult): Scan result containing findings for this plugin.

        Returns:
            list[str]: Markdown blocks of the plugin's findings.

        """
        blocks = [
            f"## Plugin {_format_code_span(str(plugin_path))}",
            f"**{format_findings_summary_title(scan_result)}:** {format_findings_summary(scan_result)}",
        ]

        for section in finding_sections(scan_result):
            blocks.append(f"### {format_finding_section_title(section)}")
            for finding in section.findings:
                blocks.extend(build_finding_blocks(finding, since_label=section.since_label))

        return blocks

    def build_rule_statistics_table(rule_statistics: list[RuleStatistic]) -> str:
        """Build a Markdown table of how often each rule matched.

        Args:
            rule_statistics (list[RuleStatistic]): How often each rule matched, in the order of the table rows.

        Returns:
            str: Markdown of the table.

        """
        rows = [
            "| Total matches | Plugins matched | Rule ID | Message |",
            "| ---: | ---: | --- | --- |",
        ]
        for statistic in rule_statistics:
            # Escape the pipes, which would end the cell even inside code spans
            message = _format_text(format_rule_statistic_message(statistic)).replace("|", "\\|")
            cells = [str(statistic.total_matches), str(statistic.plugins_matched), statistic.rule_id, message]
            rows.append(f"| {' | '.join(cells)} |")
        return "\n".join(rows)

    print_scan_warnings(scan_report)

    blocks = ["# OctoScanner", _format_text(format_scanner_setup(scan_report))]
    if update_notice:
        blocks.append(_format_text(update_notice))

    plugins_with_issues, plugins_without_issues_paths = split_plugins_by_issues(scan_report)

    for plugin_path, scan_result in plugins_with_issues:
        blocks.extend(build_plugin_blocks(plugin_path, scan_result))

    if plugins_without_issues_paths:
        blocks.append(f"## {format_plugins_without_issues_title(plugins_without_issues_paths)}")
        blocks.append("\n".join(f"- {_format_code_span(str(path))}" for path in plugins_without_issues_paths))

    rule_statistics = scan_report.rule_statistics()
    if rule_statistics:
        blocks.append(f"## {format_rule_statistics_title(scan_report, rule_statistics)}")
        blocks.append(build_rule_statistics_table(rule_statistics))

    out.write("\n\n".join(blocks) + "\n")


def _format_text(text: str) -> str:
    r"""Format text as Markdown, keeping its backtick-delimited code fragments.

    Args:
        text (str): Plain text possibly containing backtick-delimited code fragments.

    Returns:
        str: Markdown of the text.

    Examples:
        >>> _format_text("Use `foo()` in __init__.py, not plugins.*")
        'Use `foo()` in \\_\\_init\\_\\_.py, not plugins.\\*'

    """
    result = []
    last = 0
    for m in BACKTICK_RE.finditer(text):
        result.append(_MARKDOWN_SPECIAL_RE.sub(r"\\\g<0>", text[last : m.start()]))
        result.append(m.group(0))
        last = m.end()
    result.append(_MARKDOWN_SPECIAL_RE.sub(r"\\\g<0>", text[last:]))
    return "".join(result)


def _format_code_span(code: str) -> str:
    """Format code as a Markdown code span.

    Args:
        code (str): Code to format, possibly containing backticks.

    Returns:
        str: Markdown of the code span.

    Examples:
        >>> _format_code_span("plugin/__init__.py")
        '`plugin/__init__.py`'
        >>> _format_code_span("`quoted`")
        '`` `quoted` ``'

    """
    fence = _code_fence(code, min_length=1)
    padding = " " if code.startswith("`") or code.endswith("`") else ""
    return f"{fence}{padding}{code}{padding}{fence}"


def _format_code_block(code: str) -> str:
    """Format code as a Markdown fenced code block.

    Args:
        code (str): Code to format, possibly containing backticks.

    Returns:
        str: Markdown of the code block.

    """
    fence = _code_fence(code, min_length=3)
    return f"{fence}\n{code}\n{fence}"


def _code_fence(code: str, min_length: int) -> str:
    """Return a backtick fence that the backticks inside code can't close.

    Args:
        code (str): Code that the fence delimits.
        min_length (int): Minimum number of backticks of the fence.

    Returns:
        str: The fence.

    """
    longest_run = max((len(run) for run in _BACKTICK_RUN_RE.findall(code)), default=0)
    return "`" * max(min_length, longest_run + 1)
