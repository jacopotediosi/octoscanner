"""Tell whether a newer octoscanner is available."""

from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import asdict, dataclass
from datetime import timedelta

from packaging.version import Version
from platformdirs import user_cache_path

from . import REPOSITORY, REPOSITORY_DEFAULT_BRANCH, __version__
from .version_info import get_version_info

_CACHE_FILE = user_cache_path("octoscanner", appauthor=False) / "update_check.json"
"""File that caches the last update check."""

_CACHE_MAX_AGE = timedelta(days=1)
"""How long a cached answer is used."""

_TIMEOUT = 3
"""Seconds to wait for GitHub."""


@dataclass(frozen=True)
class _CachedCheck:
    """An update check, cached in ``_CACHE_FILE`` as a JSON object with the same fields.

    Attributes:
        running (str): Octoscanner that the check is about, e.g. ``"version 0.1.0"`` or
            ``"commit 1a2b3c4d..."``.
        checked_at (float): When the check was made, as a POSIX timestamp.
        notice (str | None): Notice about a newer octoscanner, or ``None`` if there was nothing newer.

    """

    running: str
    checked_at: float
    notice: str | None


def find_update() -> str | None:
    """Tell whether a newer octoscanner is available.

    Returns:
        str | None: Notice about an available update, or ``None`` when there's nothing newer.

    """
    # Get the running octoscanner
    version_info = get_version_info()
    running = f"commit {version_info.commit}" if version_info.commit else f"version {__version__}"

    # Check if return a cached answer
    cached = _read_cache()
    now = time.time()
    if cached and cached.running == running and now - cached.checked_at < _CACHE_MAX_AGE.total_seconds():
        return cached.notice

    # Check if an update is available
    try:
        notice = _find_new_commits(version_info.commit) if version_info.commit else _find_newer_release()
    except (OSError, ValueError, KeyError, TypeError):
        notice = None

    _write_cache(_CachedCheck(running=running, checked_at=now, notice=notice))
    return notice


def _find_newer_release() -> str | None:
    """Look up whether the latest release on GitHub is newer than the running one.

    Returns:
        str | None: Notice about the latest release, or ``None`` if it isn't newer.

    """
    latest = Version(str(_get_json(f"repos/{REPOSITORY}/releases/latest")["tag_name"]).removeprefix("v"))
    if latest <= Version(__version__):
        return None
    return f"Octoscanner {latest} is available, see https://github.com/{REPOSITORY}/releases"


def _find_new_commits(commit: str) -> str | None:
    """Look up whether the default branch on GitHub has commits that the checkout doesn't have.

    Args:
        commit (str): Hash of the git commit of the checkout.

    Returns:
        str | None: Notice about the new commits, or ``None`` if there are none.

    """
    comparison = _get_json(f"repos/{REPOSITORY}/compare/{commit}...{REPOSITORY_DEFAULT_BRANCH}")
    new_commits = int(comparison["ahead_by"])
    if not new_commits:
        return None
    commits = "commit" if new_commits == 1 else "commits"
    return f"Octoscanner has {new_commits} new {commits} on {REPOSITORY_DEFAULT_BRANCH}, run `git pull` to update"


def _get_json(path: str) -> dict:
    """Get a JSON object from the GitHub API.

    Args:
        path (str): Path of the GitHub API endpoint, e.g. ``"repos/<owner>/<repository>/releases/latest"``.

    Returns:
        dict: The JSON object.

    """
    request = urllib.request.Request(
        f"https://api.github.com/{path}",
        headers={"Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:  # noqa: S310 - GitHub API URL
        return json.load(response)


def _read_cache() -> _CachedCheck | None:
    """Read the cached update check.

    Returns:
        _CachedCheck | None: The cached update check, or ``None`` if there's none or it can't be read.

    """
    try:
        data = json.loads(_CACHE_FILE.read_text(encoding="utf-8"))
        cached = _CachedCheck(running=data["running"], checked_at=float(data["checked_at"]), notice=data["notice"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(cached.running, str) or not isinstance(cached.notice, str | None):
        return None
    return cached


def _write_cache(check: _CachedCheck) -> None:
    """Cache an update check, ignoring failures.

    Args:
        check (_CachedCheck): Update check to cache.

    """
    try:
        _CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        _CACHE_FILE.write_text(json.dumps(asdict(check)), encoding="utf-8")
    except OSError:
        pass
