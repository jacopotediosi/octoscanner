from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from octoscanner import OCTOPRINT_ALL_VERSION_BRANCHES, OCTOPRINT_ALL_VERSION_TAGS
from octoscanner.downloader import download_octoprint, download_plugins, downloaded_octoprint_versions
from octoscanner.generator import generate
from octoscanner.report import (
    print_scan_report_json,
    print_scan_report_markdown,
    print_scan_report_text,
    print_scan_report_ui,
)
from octoscanner.scanning import ENGINES, ScanOptions, scan
from octoscanner.update_check import find_update

from .exit_codes import ExitCode

if TYPE_CHECKING:
    import argparse

# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------


def cmd_download_octoprint(args: argparse.Namespace) -> None:
    """Download OctoPrint sources."""
    refs = []
    if args.download_type == "all":
        refs += [(tag, tag, "tag") for tag in OCTOPRINT_ALL_VERSION_TAGS]
        refs += [(branch, name, "branch") for name, branch in OCTOPRINT_ALL_VERSION_BRANCHES.items()]
    elif args.download_type == "tag":
        refs.append((args.tag, args.tag, "tag"))
    elif args.download_type == "branch":
        refs.append((args.branch, args.name, "branch"))

    for ref, name, kind in refs:
        download_octoprint(ref=ref, kind=kind, name=name, force=args.force)


def cmd_download_plugins(args: argparse.Namespace) -> None:
    """Download OctoPrint plugins."""
    download_plugins(
        identifiers=args.identifiers,
        author=args.author,
        subfolder=args.subfolder,
        max_workers=args.workers,
        force=args.force,
    )


def cmd_generate(args: argparse.Namespace) -> None:
    """Generate Semgrep rules from OctoPrint sources."""
    versions = downloaded_octoprint_versions() if args.versions == ["all"] else args.versions
    generate(versions, force=args.force, save=args.save)


def cmd_scan(args: argparse.Namespace) -> None:
    """Scan OctoPrint plugins."""
    scan_report = scan(
        plugin_paths=args.plugin_paths,
        rule_selectors=args.rules,
        options=ScanOptions(
            engine=ENGINES[args.engine] if args.engine else None,
            exclude=args.exclude,
            exclude_rules=args.exclude_rule,
            no_git_ignore=args.no_git_ignore,
        ),
    )

    output_format = args.format or ("ui" if sys.stdout.isatty() else "text")
    if output_format == "json":
        print_scan_report_json(scan_report)
    else:
        update_notice = find_update() if sys.stdout.isatty() and not args.no_update_check else None
        if output_format == "ui":
            print_scan_report_ui(scan_report, color=not args.no_color, update_notice=update_notice)
        elif output_format == "markdown":
            print_scan_report_markdown(scan_report, update_notice=update_notice)
        else:
            print_scan_report_text(scan_report, color=not args.no_color, update_notice=update_notice)

    if scan_report.has_issues:
        sys.exit(ExitCode.ISSUES_FOUND)
