from __future__ import annotations

import json
import re
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from http import HTTPStatus
from pathlib import Path

from packaging.version import Version

from . import OCTOPRINT_SRC_DIR, PLUGINS_INDEX_URL, PLUGINS_SRC_DIR

_DOWNLOAD_TIMEOUT = 60


def _download(url: str, dest: Path) -> None:
    """Download ``url`` to ``dest``."""
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(),
        urllib.request.UnknownHandler(),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPRedirectHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)

    with opener.open(url, timeout=_DOWNLOAD_TIMEOUT) as response, dest.open("wb") as out:
        shutil.copyfileobj(response, out)


def download_octoprint(ref: str, kind: str, name: str, *, force: bool = False) -> None:
    """Download and extract an OctoPrint source archive from GitHub.

    The archive is fetched from the official OctoPrint GitHub repository,
    unpacked, and moved under ``OCTOPRINT_SRC_DIR/<name>/``.

    Args:
        ref: The git reference to download (tag or branch name,
            e.g. ``"1.11.7"`` for a tag or ``"dev"`` for a branch).
        kind: Either ``"tag"`` or ``"branch"``, selecting which GitHub
            archive URL template to use.
        name: Subfolder of ``OCTOPRINT_SRC_DIR``, will be created if it
            doesn't already exist.
        force: If ``True``, overwrite the existing destination.

    Raises:
        ValueError: If ``name`` is not a plain folder name, or ``ref`` is not
            found on GitHub.
        urllib.error.HTTPError: If the download fails with any other HTTP error.
        RuntimeError: If the downloaded archive has an unexpected structure.

    """
    # Validate name
    if Path(name).name != name or name in {".", ".."}:
        msg = f"Invalid name: {name}"
        raise ValueError(msg)

    # Create OCTOPRINT_SRC_DIR if doesn't exist
    OCTOPRINT_SRC_DIR.mkdir(parents=True, exist_ok=True)

    # Check destination existence
    dest = OCTOPRINT_SRC_DIR / name
    if dest.exists():
        if not force:
            print(f"{name}: already downloaded")
            return
        shutil.rmtree(dest)

    with tempfile.TemporaryDirectory() as tmp_dir_name:
        # Temp paths
        tmp_dir = Path(tmp_dir_name)
        tmp_archive_filename = tmp_dir / "octoprint_src.zip"
        tmp_extract_dir = tmp_dir / "octoprint_src_extracted"

        # Download archive
        print(f"Downloading OctoPrint {ref}...")
        try:
            octoprint_zip_urls = {
                "tag": "https://github.com/OctoPrint/OctoPrint/archive/refs/tags/{}.zip",
                "branch": "https://github.com/OctoPrint/OctoPrint/archive/refs/heads/{}.zip",
            }
            zip_url = octoprint_zip_urls[kind].format(ref)
            _download(zip_url, tmp_archive_filename)
        except urllib.error.HTTPError as exc:
            if exc.code == HTTPStatus.NOT_FOUND:
                msg = f"{kind} '{ref}' not found on GitHub."
                raise ValueError(msg) from exc
            raise

        # Extract archive
        print("Extracting...")
        shutil.unpack_archive(tmp_archive_filename, tmp_extract_dir)

        # Check extracted archive structure
        top_dirs = list(tmp_extract_dir.iterdir())
        if len(top_dirs) != 1 or not top_dirs[0].is_dir():
            msg = "Unexpected archive structure"
            raise RuntimeError(msg)

        # Move extracted folder to dest
        shutil.move(top_dirs[0], dest)

    # Print result
    print(f"OctoPrint {ref} saved to {dest}")


def downloaded_octoprint_versions() -> list[str]:
    """List the OctoPrint versions whose source is downloaded.

    Returns:
        list[str]: OctoPrint versions whose source is downloaded, oldest first.

    Raises:
        FileNotFoundError: If no OctoPrint source is downloaded.

    """
    if not OCTOPRINT_SRC_DIR.is_dir():
        msg = f"Download directory {OCTOPRINT_SRC_DIR} does not exist. Use 'download' command first."
        raise FileNotFoundError(msg)
    dirs = sorted(
        (d for d in OCTOPRINT_SRC_DIR.iterdir() if d.is_dir()),
        key=lambda p: Version(p.name),
    )
    if not dirs:
        msg = f"No version directories found in {OCTOPRINT_SRC_DIR}. Use 'download' command first."
        raise FileNotFoundError(msg)
    return [d.name for d in dirs]


def _author_names(authors: str) -> set[str]:
    """Split the authors of a plugin into names that can be compared.

    Args:
        authors: Comma-separated authors, each with an optional note in
            parentheses.

    Returns:
        set[str]: Case-folded name of each author, without notes.

    Examples:
        >>> sorted(_author_names("Jane Doe (original), JSmith"))
        ['jane doe', 'jsmith']

    """
    return {re.sub(r"\(.*?\)", "", name).strip().casefold() for name in authors.split(",")}


def download_plugins(
    identifiers: list[str],
    author: str | None = None,
    subfolder: str | None = None,
    max_workers: int = 8,
    *,
    force: bool = False,
) -> None:
    """Download and extract one or more OctoPrint plugins from the official OctoPrint plugins repository.

    Args:
        identifiers: Plugin ids from ``plugins.octoprint.org``. The single
            value ``["all"]`` selects every plugin in the index.
        author: Optional name of an author, to download only their plugins
            among the selected ones. Case doesn't matter.
        subfolder: Optional subfolder name under ``PLUGINS_SRC_DIR`` in which
            to store the extracted plugins. Each plugin lands in
            ``PLUGINS_SRC_DIR/[subfolder/]<id>/``.
        max_workers: Maximum number of parallel download workers.
        force: If ``True``, re-download and overwrite existing destinations.

    Raises:
        ValueError: If ``subfolder`` is not a plain folder name, any of
            ``identifiers`` is not in the plugins index, or none of the
            selected plugins is by ``author``.

    """

    def download_plugin(entry: dict, tmp_dir: Path, target_root: Path, *, force: bool) -> None:
        # Validate plugin id
        plugin_id = entry["id"]
        if Path(plugin_id).name != plugin_id or plugin_id in {".", ".."}:
            msg = f"Invalid plugin id: {plugin_id}"
            raise ValueError(msg)

        # Check destination existence
        dest = target_root / plugin_id
        if dest.exists():
            if not force:
                msg = f"Destination already exists: {dest}"
                raise FileExistsError(msg)
            shutil.rmtree(dest)

        # Determine archive url and extension
        archive_url = entry["archive"]
        archive_url_path = Path(urllib.parse.urlparse(archive_url).path.lower())
        archive_ext = ".tar.gz" if archive_url_path.name.endswith(".tar.gz") else archive_url_path.suffix

        # Single-file plugin: just download it to dest/<plugin_id>.py
        if archive_ext == ".py":
            dest.mkdir(parents=True)
            _download(archive_url, dest / f"{plugin_id}.py")

        # Plugin is a supported archive
        elif archive_ext in (".zip", ".tar.gz", ".tgz", ".tar", ".whl"):
            # Create temp paths
            tmp_archive_filename = tmp_dir / f"{plugin_id}{archive_ext}"
            tmp_extract_dir = tmp_dir / f"{plugin_id}_extracted"

            # Download and extract the archive
            _download(archive_url, tmp_archive_filename)
            shutil.unpack_archive(
                tmp_archive_filename,
                tmp_extract_dir,
                format="zip" if archive_ext == ".whl" else None,
            )

            # GitHub archive zips have a single top-level directory; some plugin
            # archives may already extract their sources at top level
            top_dirs = list(tmp_extract_dir.iterdir())
            payload = top_dirs[0] if len(top_dirs) == 1 and top_dirs[0].is_dir() else tmp_extract_dir

            # Move extracted folder to dest
            shutil.move(payload, dest)

        # Plugin extension is unsupported
        else:
            msg = f"Unsupported archive format: {archive_ext}"
            raise ValueError(msg)

    # Validate subfolder name
    if subfolder is not None and (Path(subfolder).name != subfolder or subfolder in {".", ".."}):
        msg = f"Invalid subfolder name: {subfolder}"
        raise ValueError(msg)

    # Create target root
    target_root = PLUGINS_SRC_DIR / subfolder if subfolder else PLUGINS_SRC_DIR
    target_root.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp_dir_name:
        tmp_dir = Path(tmp_dir_name)

        # Download and parse plugins index
        index_path = tmp_dir / "plugins.json"
        print(f"Downloading plugins index from {PLUGINS_INDEX_URL}...")
        _download(PLUGINS_INDEX_URL, index_path)
        with index_path.open("r", encoding="utf-8") as index_file:
            index = json.load(index_file)

        # Resolve requested identifiers against the index
        by_id = {entry["id"]: entry for entry in index if "id" in entry and "archive" in entry}
        if identifiers == ["all"]:
            entries = list(by_id.values())
        else:
            missing = [ident for ident in identifiers if ident not in by_id]
            if missing:
                msg = f"Unknown plugin identifier(s): {', '.join(sorted(missing))}"
                raise ValueError(msg)
            entries = [by_id[ident] for ident in identifiers]

        # Keep only the plugins by the requested author
        if author is not None:
            entries = [entry for entry in entries if _author_names(author) <= _author_names(entry.get("author", ""))]
            if not entries:
                msg = f"No requested plugin is by author: {author}"
                raise ValueError(msg)

        print(f"Resolved {len(entries)} plugin(s) to download to {target_root}")
        print()

        # Download plugins in parallel
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(download_plugin, entry, tmp_dir, target_root, force=force): entry["id"]
                for entry in entries
            }
            total = len(entries)
            done_count = 0
            skipped_count = 0
            failed_count = 0
            for i, future in enumerate(as_completed(futures), start=1):
                plugin_id = futures[future]
                try:
                    future.result()
                    done_count += 1
                    print(f"[{i}/{total}] {plugin_id}: done")
                except FileExistsError:
                    skipped_count += 1
                    print(f"[{i}/{total}] {plugin_id}: already downloaded")
                except Exception as exc:  # noqa: BLE001 - one plugin failure must not stop the batch
                    failed_count += 1
                    print(f"[{i}/{total}] {plugin_id}: failed - {exc}")

    # Print summary
    print()
    print(f"Summary ({total} total): {done_count} downloaded, {skipped_count} already present, {failed_count} failed.")
