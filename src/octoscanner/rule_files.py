"""Locate, read and write rule files."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

import yaml
from packaging.version import Version
from typing_extensions import override

from . import RULES_DIR

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True)
class RuleFileMetadata:
    """Generation metadata of a generated rule file.

    Attributes:
        octoscanner_version (str | None): Octoscanner version that generated the rule file.
        octoprint_versions (list[str]): OctoPrint versions the rule file was generated from.

    """

    octoscanner_version: str | None
    octoprint_versions: list[str]


@dataclass(frozen=True)
class RulesSummary:
    """Summary of the rules used by a scan.

    Attributes:
        rule_count (int): Number of rules.
        octoprint_versions (list[str]): OctoPrint versions the generated rules were generated from,
            oldest first.

    """

    rule_count: int
    octoprint_versions: list[str]

    def describe(self) -> str:
        """Describe the rules on a single line.

        Returns:
            str: Number of rules, and range of the OctoPrint versions they were generated from.

        Examples:
            >>> RulesSummary(957, ["1.4.0", "2.0.3 (bugfix branch)", "2.1.0 (dev branch)"]).describe()
            '957 rules for OctoPrint 1.4.0 to 2.1.0 (dev branch)'

            >>> RulesSummary(12, []).describe()
            '12 rules'

        """
        if not self.octoprint_versions:
            return f"{self.rule_count} rules"
        return f"{self.rule_count} rules for OctoPrint {self.octoprint_versions[0]} to {self.octoprint_versions[-1]}"


class SharedClause(dict):
    """Semgrep clause that rule files contain once, under a name, for all the rules that have it.

    Attributes:
        name (str): Name of the clause.

    """

    def __init__(self, name: str, clause: dict) -> None:
        """Initialize the shared clause.

        Args:
            name (str): Name of the clause.
            clause (dict): Content of the clause.

        """
        super().__init__(clause)
        self.name = name


class _ReadableDumper(yaml.SafeDumper):
    """Human-readable PyYAML dumper."""

    @override
    def ignore_aliases(self, data: object) -> bool:
        """Use anchors and aliases (e.g., ``&name`` and ``*name``) for the shared clauses only."""
        return not isinstance(data, SharedClause)

    @override
    def serialize(self, node: yaml.MappingNode) -> None:
        """Serialize a document, naming the anchors after its top-level keys (e.g., ``&name`` for ``_name``)."""
        self._anchor_names = {value: key.value.removeprefix("_") for key, value in node.value}
        super().serialize(node)

    @override
    def generate_anchor(self, node: yaml.Node) -> str:
        """Return the anchor of a node."""
        return self._anchor_names[node]

    @override
    def represent_str(self, data: str) -> yaml.ScalarNode:
        """Represent a string, as a literal block (e.g., ``|`` or ``|-``) when it spans several lines."""
        return self.represent_scalar("tag:yaml.org,2002:str", data, style="|" if "\n" in data else None)


_ReadableDumper.add_representer(str, _ReadableDumper.represent_str)
_ReadableDumper.add_representer(SharedClause, _ReadableDumper.represent_dict)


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
        [{'id': 'DEP-PY-SYM-...', 'message': '...', ...}, ...]
        >>> metadata
        RuleFileMetadata(octoscanner_version='0.1.0', octoprint_versions=['1.4.0', ...])

    """
    path = RULES_DIR / relative_path
    if not path.is_file():
        return [], None

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return [], None

    # Get the shared clauses, defined at the top of the file, e.g. `_exclude_tests: &exclude_tests`
    shared_clauses = {
        id(value): SharedClause(key.removeprefix("_"), value) for key, value in data.items() if isinstance(value, dict)
    }

    # Mark the shared clauses in the rules, to still tell them apart from the other clauses
    def mark_shared_clauses(node: object) -> object:
        """Return a part of a rule, with the shared clauses in it as ``SharedClause`` objects."""
        if isinstance(node, dict):
            shared_clause = shared_clauses.get(id(node))
            if shared_clause is not None:
                return shared_clause
            return {key: mark_shared_clauses(value) for key, value in node.items()}
        if isinstance(node, list):
            return [mark_shared_clauses(value) for value in node]
        return node

    rules = [{key: mark_shared_clauses(value) for key, value in rule.items()} for rule in data.get("rules", [])]

    # Get the generation metadata
    block = data.get("_octoscanner")
    if not isinstance(block, dict):
        return rules, None
    metadata = RuleFileMetadata(
        octoscanner_version=block.get("octoscanner_version"),
        octoprint_versions=list(block.get("octoprint_versions") or []),
    )

    return rules, metadata


def _collect_shared_clauses(rules: list[dict]) -> tuple[dict[str, SharedClause], list[dict]]:
    """Collect the shared clauses of some rules.

    Args:
        rules (list[dict]): Semgrep rules.

    Returns:
        tuple[dict[str, SharedClause], list[dict]]: The shared clauses of
            ``rules`` by name, each only once, and ``rules`` with those clauses.
            Different clauses with the same name are numbered.

    Examples:
        >>> old = SharedClause("exclude_tests", {"pattern-not": "a"})
        >>> new = SharedClause("exclude_tests", {"pattern-not": "b"})
        >>> clauses, _ = _collect_shared_clauses(
        ...     [{"patterns": [old]}, {"patterns": [new]}, {"pattern-either": [{"patterns": [new]}]}],
        ... )
        >>> clauses
        {'exclude_tests': {'pattern-not': 'a'}, 'exclude_tests_2': {'pattern-not': 'b'}}

    """
    shared_clauses: dict[str, SharedClause] = {}

    def collect(node: object) -> object:
        """Add the shared clauses in a part of a rule to ``shared_clauses``, and return the part with those."""
        if isinstance(node, SharedClause):
            # Find the first name that is free, or that the same clause already has
            name = node.name
            number = 1
            while shared_clauses.setdefault(name, SharedClause(name, node)) != node:
                number += 1
                name = f"{node.name}_{number}"
            return shared_clauses[name]

        if isinstance(node, dict):
            return {key: collect(value) for key, value in node.items()}
        if isinstance(node, list):
            return [collect(value) for value in node]
        return node

    # Collect the shared clauses of the rules
    collected_rules = [{key: collect(value) for key, value in rule.items()} for rule in rules]

    return shared_clauses, collected_rules


def _format_rule_file(title: str, rules: list[dict], metadata: RuleFileMetadata) -> str:
    """Format the content of a generated rule file.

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
        ...         octoprint_versions=["1.11.7", "2.0.0 (dev branch)"],
        ...     ),
        ... )
        >>> print(content, end="")
        # Octoscanner deprecation rules: Python symbols
        # Generated by octoscanner
        <BLANKLINE>
        _octoscanner:
          octoscanner_version: 0.1.0
          octoprint_versions:
          - 1.11.7
          - 2.0.0 (dev branch)
        <BLANKLINE>
        rules:
        - id: DEP-PY-SYM-0001
          message: '...'
          pattern: '...'

    """
    shared_clauses, rules = _collect_shared_clauses(rules)
    content = {
        "_octoscanner": {
            "octoscanner_version": metadata.octoscanner_version,
            "octoprint_versions": list(metadata.octoprint_versions),
        },
        **{f"_{name}": clause for name, clause in shared_clauses.items()},
        "rules": rules,
    }
    text = yaml.dump(
        content,
        Dumper=_ReadableDumper,
        default_flow_style=False,
        sort_keys=False,
        allow_unicode=True,
    )
    text = re.sub(r"^(?=\w+:)", "\n", text, flags=re.MULTILINE)

    return f"# {title}\n# Generated by octoscanner\n{text}"


def write_rule_file(relative_path: str, title: str, rules: list[dict], metadata: RuleFileMetadata) -> None:
    """Write a generated rule file to disk.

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


def summarize_rules(rule_paths: list[Path]) -> RulesSummary:
    """Summarize the rules of rule YAML files.

    Args:
        rule_paths (list[Path]): Rule YAML files, or directories that
            contain them (searched recursively).

    Returns:
        RulesSummary: Number of rules, and OctoPrint versions the generated rules were generated from.

    Examples:
        >>> summarize_rules([RULES_DIR / "quality"])
        RulesSummary(rule_count=..., octoprint_versions=['1.4.0', ..., '2.1.0 (dev branch)'])

    """
    yaml_files = set()
    for path in rule_paths:
        if path.is_file() and path.suffix == ".yaml":
            yaml_files.add(path.resolve())
        elif path.is_dir():
            yaml_files.update(p.resolve() for p in path.rglob("*.yaml"))

    rule_count = 0
    octoprint_versions = {}
    rules_root = RULES_DIR.resolve()
    for yaml_path in yaml_files:
        rules, metadata = read_rule_file(str(yaml_path.relative_to(rules_root)))
        rule_count += len(rules)
        for entry in metadata.octoprint_versions if metadata else []:
            octoprint_versions.setdefault(entry.split(" ", 1)[0], entry)

    return RulesSummary(
        rule_count=rule_count,
        octoprint_versions=[octoprint_versions[version] for version in sorted(octoprint_versions, key=Version)],
    )
