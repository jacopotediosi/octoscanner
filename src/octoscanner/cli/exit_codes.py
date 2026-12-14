from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """Exit codes of the octoscanner command."""

    SUCCESS = 0
    ISSUES_FOUND = 1
    ERROR = 2

    @property
    def description(self) -> str:
        """Meaning of the exit code."""
        return _EXIT_CODE_DESCRIPTIONS[self]


_EXIT_CODE_DESCRIPTIONS = {
    ExitCode.SUCCESS: "the command completed, and no scanned plugin has issues",
    ExitCode.ISSUES_FOUND: "at least one scanned plugin has issues",
    ExitCode.ERROR: "the command failed, e.g. because of invalid arguments or internal errors",
}
"""Meaning of each exit code."""
