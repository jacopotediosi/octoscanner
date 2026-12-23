"""Describe the version of octoscanner that is running.

If octoscanner is running from a release, it's described by its version number and release date.
If it's running from a git checkout, it's described by its commit and by when the checkout was last
updated, both read from the files in its ``.git`` directory.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import __release_date__, __version__

_GIT_DIR = Path(__file__).resolve().parents[2] / ".git"
"""Git directory of the checkout that octoscanner runs from, if it runs from one."""

_COMMIT_HASH_LENGTH = 7
"""Length of an abbreviated git commit hash."""


@dataclass(frozen=True)
class VersionInfo:
    """Version of the running octoscanner.

    Attributes:
        version (str | None): Version number of octoscanner, or ``None`` for a git checkout.
        release_date (str | None): Release date of the version, or ``None`` for a git checkout or a
            version that isn't released yet.
        commit (str | None): Hash of the git commit of the checkout, or ``None`` for a release.
        updated_at (datetime | None): When the git checkout was last updated, e.g. by a commit or a
            pull, or ``None`` for a release or if it isn't known.

    """

    version: str | None
    release_date: str | None
    commit: str | None
    updated_at: datetime | None

    def describe(self) -> str:
        """Describe the version on a single line.

        Returns:
            str: The git commit and the time of its last update for a git checkout, or the version
                number and its release date otherwise.

        Examples:
            >>> VersionInfo("0.1.0", None, None, None).describe()
            'Octoscanner 0.1.0'

            >>> commit = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
            >>> VersionInfo(None, None, commit, datetime(2026, 12, 23, 10, 30, tzinfo=UTC)).describe()
            'Octoscanner at commit 1a2b3c4, updated on 2026-12-23 10:30 UTC'

        """
        if self.commit:
            description = f"Octoscanner at commit {self.commit[:_COMMIT_HASH_LENGTH]}"
            if self.updated_at:
                description += f", updated on {self.updated_at:%Y-%m-%d %H:%M} UTC"
            return description

        description = f"Octoscanner {self.version}"
        if self.release_date:
            description += f", released on {self.release_date}"
        return description


def get_version_info() -> VersionInfo:
    """Return the version of the running octoscanner.

    Returns:
        VersionInfo: Commit and time of the last update of the git checkout that octoscanner runs
            from, or version number and release date when it doesn't run from one.

    """
    commit = _read_head_commit(_GIT_DIR) if _GIT_DIR.is_dir() else None
    if commit:
        return VersionInfo(
            version=None,
            release_date=None,
            commit=commit,
            updated_at=_read_head_updated_at(_GIT_DIR, commit),
        )
    return VersionInfo(version=__version__, release_date=__release_date__, commit=None, updated_at=None)


def _read_head_commit(git_dir: Path) -> str | None:
    """Read the commit that the ``HEAD`` of a git directory points to.

    Args:
        git_dir (Path): Git directory, e.g. ``.git``.

    Returns:
        str | None: Full commit hash, or ``None`` if it can't be read.

    """
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()

        # A detached HEAD holds the commit itself
        if not head.startswith("ref: "):
            return head or None

        # A branch holds its commit in its own file, or in the packed references
        ref = head.removeprefix("ref: ")
        ref_file = git_dir / ref
        if ref_file.is_file():
            return ref_file.read_text(encoding="utf-8").strip() or None
        packed_refs = git_dir / "packed-refs"
        if packed_refs.is_file():
            for line in packed_refs.read_text(encoding="utf-8").splitlines():
                commit, _, name = line.partition(" ")
                if name == ref:
                    return commit
    except OSError:
        return None
    return None


def _read_head_updated_at(git_dir: Path, commit: str) -> datetime | None:
    """Read when the ``HEAD`` of a git directory was last moved to a commit.

    Args:
        git_dir (Path): Git directory, e.g. ``.git``.
        commit (str): Full commit hash that ``HEAD`` points to.

    Returns:
        datetime | None: Time of the last entry of the ``HEAD`` reflog, in UTC, or ``None`` if the
            reflog is missing or its last entry is about another commit.

    """
    try:
        lines = (git_dir / "logs" / "HEAD").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    if not lines:
        return None

    # A reflog entry is `<old commit> <new commit> <name> <<email>> <timestamp> <timezone>\t<message>`
    try:
        _old_commit, new_commit, *_identity, timestamp, _timezone = lines[-1].partition("\t")[0].split(" ")
    except ValueError:
        return None
    if new_commit != commit or not timestamp.isdigit():
        return None
    return datetime.fromtimestamp(int(timestamp), tz=UTC)
