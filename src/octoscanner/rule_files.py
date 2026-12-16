"""Locate, read and write rule files."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

import yaml
from typing_extensions import override

from . import RULES_DIR

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True)
class RuleFileMetadata:
    """Generation metadata of a rule file."""

    octoscanner_version: str | None
    generated_at: str | None
    octoprint_versions: list[str]


class _ReadableDumper(yaml.SafeDumper):
    """Human-readable PyYAML dumper."""

    @override
    def ignore_aliases(self, data: object) -> bool:
        """Disable anchors and aliases (e.g., ``&id001`` and ``*id001``)."""
        return True

    @override
    def represent_str(self, data: str) -> yaml.ScalarNode:
        """Represent a string, as a literal block (e.g., ``|`` or ``|-``) when it spans several lines."""
        return self.represent_scalar("tag:yaml.org,2002:str", data, style="|" if "\n" in data else None)


_ReadableDumper.add_representer(str, _ReadableDumper.represent_str)


def read_rule_file(relative_path: str) -> tuple[list[dict], RuleFileMetadata | None]:
    """Read the rules and the generation metadata of a rule file.

    Args:
        relative_path (str): Path of the rule file, relative to the rules directory.

    Returns:
        tuple[list[dict], RuleFileMetadata | None]: Rules of the rule file, and
            generation metadata of the rule file, or ``None`` if the rule file has none.

    Examples:
        >>> rules, metadata = read_rule_file("deprecation/python_symbols.yaml")
        >>> rules
        [{'id': 'DEP-PY-SYM-0001', 'message': '...', ...}, ...]
        >>> metadata
        RuleFileMetadata(octoscanner_version='0.1.0',
                         generated_at='2026-04-30T12:00:00+00:00',
                         octoprint_versions=['1.11.7', '2.0.0 (dev branch)'])

    """
    path = RULES_DIR / relative_path
    if not path.is_file():
        return [], None

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return [], None

    rules = data.get("rules", [])
    block = data.get("_octoscanner")
    if not isinstance(block, dict):
        return rules, None

    metadata = RuleFileMetadata(
        octoscanner_version=block.get("octoscanner_version"),
        generated_at=block.get("generated_at"),
        octoprint_versions=list(block.get("octoprint_versions") or []),
    )
    return rules, metadata


def _format_rule_file(title: str, rules: list[dict], metadata: RuleFileMetadata) -> str:
    """Format the content of a rule file.

    Args:
        title (str): Title of the rule file.
        rules (list[dict]): Rules to include.
        metadata (RuleFileMetadata): Generation metadata to embed.

    Returns:
        str: Content of the rule file.

    Examples:
        >>> content = _format_rule_file(
        ...     "Octoscanner deprecation rules: Python symbols",
        ...     [{"id": "DEP-PY-SYM-0001", "message": "...", "pattern": "..."}],
        ...     RuleFileMetadata(
        ...         octoscanner_version="0.1.0",
        ...         generated_at="2026-04-30T12:00:00+00:00",
        ...         octoprint_versions=["1.11.7", "2.0.0 (dev branch)"],
        ...     ),
        ... )
        >>> print(content, end="")
        # Octoscanner deprecation rules: Python symbols
        <BLANKLINE>
        _octoscanner:
          octoscanner_version: 0.1.0
          generated_at: '2026-04-30T12:00:00+00:00'
          octoprint_versions:
          - 1.11.7
          - 2.0.0 (dev branch)
        <BLANKLINE>
        rules:
        - id: DEP-PY-SYM-0001
          message: '...'
          pattern: '...'

    """
    metadata_block = {
        "_octoscanner": {
            "octoscanner_version": metadata.octoscanner_version,
            "generated_at": metadata.generated_at,
            "octoprint_versions": list(metadata.octoprint_versions),
        },
    }
    metadata_text = yaml.dump(
        metadata_block,
        Dumper=_ReadableDumper,
        default_flow_style=False,
        sort_keys=False,
        allow_unicode=True,
    )

    rules_text = yaml.dump(
        {"rules": rules},
        Dumper=_ReadableDumper,
        default_flow_style=False,
        sort_keys=False,
        allow_unicode=True,
    )

    return f"# {title}\n\n{metadata_text}\n{rules_text}"


def write_rule_file(relative_path: str, title: str, rules: list[dict], metadata: RuleFileMetadata) -> None:
    """Write a rule file to disk.

    Args:
        relative_path (str): Path of the rule file, relative to the rules directory.
        title (str): Title of the rule file.
        rules (list[dict]): Rules to include.
        metadata (RuleFileMetadata): Generation metadata to embed.

    """
    path = RULES_DIR / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_format_rule_file(title, rules, metadata), encoding="utf-8")


def resolve_rule_selectors(selectors: list[str] | None) -> list[Path]:
    """Resolve rule selectors to YAML file or directory paths inside `RULES_DIR`.

    Each selector can be either a subdirectory name (e.g. ``"breaking"``) or a
    relative path to a subdirectory or YAML file under `RULES_DIR` (e.g.
    ``"breaking/python_symbols.yaml"``).

    Args:
        selectors (list[str] | None): List of rule selectors, or ``None`` to select all rules.

    Returns:
        list[Path]: List of resolved paths (files or directories) under `RULES_DIR`.

    Raises:
        FileNotFoundError: If ``RULES_DIR`` doesn't exist.
        ValueError: If a selector doesn't resolve to a valid subfolder or file.

    Examples:
        >>> resolve_rule_selectors(None)  # all rules
        [PosixPath('rules')]

        >>> resolve_rule_selectors(["breaking"])  # rules/breaking/ directory
        [PosixPath('.../rules/breaking')]

        >>> resolve_rule_selectors(["breaking/python_symbols.yaml"])  # single file
        [PosixPath('.../rules/breaking/python_symbols.yaml')]

        >>> resolve_rule_selectors(["breaking", "deprecation/python_symbols.yaml"])  # mixed
        [PosixPath('.../rules/breaking'), PosixPath('.../rules/deprecation/python_symbols.yaml')]

    """
    if not RULES_DIR.is_dir():
        msg = f"Rules directory not found: {RULES_DIR}"
        raise FileNotFoundError(msg)
    if not selectors:
        return [RULES_DIR]

    rule_paths = []
    rules_root = RULES_DIR.resolve()

    for selector in selectors:
        target = (RULES_DIR / selector).resolve()
        if not target.is_relative_to(rules_root):
            msg = f"Rule selector must stay within {RULES_DIR}: {selector}"
            raise ValueError(msg)

        if target.is_dir() or (target.is_file() and target.suffix == ".yaml"):
            rule_paths.append(target)
        else:
            available_dirs = sorted(d.name for d in RULES_DIR.iterdir() if d.is_dir())
            msg = (
                f"Unknown rule selector: {selector}. "
                f"Expected a subdirectory or YAML file under {RULES_DIR} "
                f"(available subdirectories: {', '.join(available_dirs)})."
            )
            raise ValueError(msg)

    return rule_paths


def collect_rule_files_metadata(rule_paths: list[Path]) -> list[tuple[str, RuleFileMetadata | None]]:
    """Read generation metadata from rule YAML files.

    Args:
        rule_paths (list[Path]): Rule YAML files, or directories that
            contain them (searched recursively).

    Returns:
        list[tuple[str, RuleFileMetadata | None]]: One ``(path, metadata)``
            pair per rule file found, sorted by path. ``metadata`` is ``None``
            when the file has no readable metadata.

    """
    results = []

    yaml_files = set()
    for path in rule_paths:
        if path.is_file() and path.suffix == ".yaml":
            yaml_files.add(path.resolve())
        elif path.is_dir():
            yaml_files.update(p.resolve() for p in path.rglob("*.yaml"))

    rules_root = RULES_DIR.resolve()
    for yaml_path in sorted(yaml_files):
        relative_path = str(yaml_path.relative_to(rules_root))

        try:
            _, metadata = read_rule_file(relative_path)
        except (OSError, yaml.YAMLError):
            metadata = None

        results.append((relative_path, metadata))

    return results
