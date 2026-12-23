"""Report the outcome of a scan in the supported output formats."""

from .json_report import print_error_json, print_scan_report_json
from .markdown_report import print_scan_report_markdown
from .text_report import print_scan_report_text
from .ui_report import print_scan_report_ui

__all__ = [
    "print_error_json",
    "print_scan_report_json",
    "print_scan_report_markdown",
    "print_scan_report_text",
    "print_scan_report_ui",
]
