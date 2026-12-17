"""Report the outcome of a scan in the supported output formats."""

from .json_report import print_error_json, print_scan_report_json
from .text_report import print_scan_report_text

__all__ = ["print_error_json", "print_scan_report_json", "print_scan_report_text"]
