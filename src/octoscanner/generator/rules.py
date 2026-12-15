"""Rule utilities."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, TypeVar

import yaml
from packaging.version import Version
from typing_extensions import override

from octoscanner import RULES_DIR
from octoscanner.models import RuleFileMetadata

from .models import Deprecation, Removal, RuleFile, SymbolKind
from .python_receivers import member_access_expressions

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

DeprecationOrRemovalType = TypeVar("DeprecationOrRemovalType", Deprecation, Removal)


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------


def _clean_message(message: str) -> str:
    """Clean a message: strip whitespace, ensure trailing punctuation.

    Args:
        message (str): Raw message.

    Returns:
        str: Cleaned message.

    Examples:
        >>> _clean_message("  Deprecated since 1.5.0  ")
        'Deprecated since 1.5.0.'
        >>> _clean_message("Use foo instead!")
        'Use foo instead!'

    """
    msg = message.strip()
    if msg and not msg.endswith((".", "!", "?")):
        msg += "."
    return msg


# ---------------------------------------------------------------------------
# Rule refs
# ---------------------------------------------------------------------------


def build_fqn(name: str, class_name: str | None, module_path: str | None) -> str:
    """Build a fully qualified name from components.

    Args:
        name (str): Symbol name, relative to ``class_name`` and ``module_path``.
        class_name (str | None): Enclosing class name, or ``None`` for symbols
            not defined in a class.
        module_path (str | None): Module path, or ``None``.

    Returns:
        str: Fully qualified name like ``"octoprint.access.User.getApiKey"``.

    Examples:
        >>> build_fqn(name="getApiKey", class_name="User", module_path="octoprint.access")
        'octoprint.access.User.getApiKey'
        >>> build_fqn(name="some_func", class_name=None, module_path="octoprint.util")
        'octoprint.util.some_func'
        >>> build_fqn(name="method", class_name="Class", module_path=None)
        'Class.method'

    """
    if class_name:
        if module_path:
            return f"{module_path}.{class_name}.{name}"
        return f"{class_name}.{name}"
    if module_path:
        return f"{module_path}.{name}"
    return name


def ref_from_rule(rule: dict) -> str:
    """Get the ref stored in a rule's metadata.

    Args:
        rule (dict): A Semgrep rule dict with ``metadata._ref``.

    Returns:
        str: The ref (FQN for Python symbols, dotted path for settings, etc.).

    Examples:
        >>> rule = {"metadata": {"_ref": "User.getApiKey"}}
        >>> ref_from_rule(rule)
        'User.getApiKey'

    """
    return rule["metadata"]["_ref"]


def pattern_sig_from_rule(rule: dict) -> str:
    """Create a hashable signature from a rule's Semgrep pattern structure.

    Two rules with identical pattern structures will have the same signature.

    Args:
        rule (dict): A Semgrep rule dict.

    Returns:
        str: A stable string representation of the rule's pattern structure.

    Examples:
        >>> pattern_sig_from_rule({"pattern": "Foo.bar(...)"})
        '{"pattern": "Foo.bar(...)"}'
        >>> a = pattern_sig_from_rule(
        ...     {"pattern-either": [{"pattern": "A.x"}, {"pattern": "B.x"}]}
        ... )
        >>> b = pattern_sig_from_rule(
        ...     {"pattern-either": [{"pattern": "B.x"}, {"pattern": "A.x"}]}
        ... )
        >>> a == b
        True

    """

    def _canonicalize(node: object) -> object:
        if isinstance(node, dict):
            return {k: _canonicalize(v) for k, v in node.items()}
        if isinstance(node, list):
            canonical_items = [_canonicalize(item) for item in node]
            return sorted(canonical_items, key=lambda x: json.dumps(x, sort_keys=True))
        return node

    block = {k: rule[k] for k in ("pattern", "pattern-either", "patterns") if k in rule}
    return json.dumps(_canonicalize(block), sort_keys=True)


def ref_earliest_since_map(items: Iterable[DeprecationOrRemovalType]) -> dict[str, str | None]:
    """Build a map of ref -> earliest ``since`` version.

    Keeps the earliest ``since`` when several items have the same ref.

    Args:
        items (Iterable[DeprecationOrRemovalType]): Removal or Deprecation items,
            possibly several with the same ref.

    Returns:
        dict[str, str | None]: Dict mapping refs (FQNs) to the earliest
            ``since`` version string, or ``None`` if no version is known.

    Examples:
        >>> deps = [
        ...     Deprecation("foo", SymbolKind.FUNCTION, "msg", "1.8.0", "Cls", "mod", 1),
        ...     Deprecation("foo", SymbolKind.FUNCTION, "msg", "1.6.0", "Cls", "mod", 1),
        ... ]
        >>> refs = ref_earliest_since_map(deps)
        >>> refs["mod.Cls.foo"]
        '1.6.0'

    """
    refs = {}
    for item in items:
        ref = build_fqn(item.name, item.class_name, item.module_path)
        existing = refs.get(ref)
        if existing is None or (item.since is not None and Version(item.since) < Version(existing)):
            refs[ref] = item.since
    return refs


# ---------------------------------------------------------------------------
# Semgrep pattern helpers
# ---------------------------------------------------------------------------


def pattern_either(patterns: list[dict]) -> dict:
    """Combine Semgrep patterns into a pattern block matching any of them.

    Args:
        patterns (list[dict]): Semgrep patterns, at least one.

    Returns:
        dict: Semgrep pattern block matching any of ``patterns``.

    Examples:
        >>> pattern_either([{"pattern": "a.x"}])
        {'pattern': 'a.x'}
        >>> pattern_either([{"pattern": "a.x"}, {"pattern": "b.x"}])
        {'pattern-either': [{'pattern': 'a.x'}, {'pattern': 'b.x'}]}

    """
    return patterns[0] if len(patterns) == 1 else {"pattern-either": patterns}


def python_symbol_patterns(
    name: str,
    kind: SymbolKind,
    class_name: str | None = None,
    module_path: str | None = None,
    receivers: list[str] | None = None,
) -> list[dict]:
    """Generate Semgrep patterns for a Python symbol based on its ``kind``.

    Handles all symbol types:
    - MODULE: import statements (``import X``, ``from parent import X``, ``from X import $Y``)
    - CLASS: class imports (``from module import Class``, ``module.Class``)
    - Class members: receiver access (``receiver.member``, ``$X._attr.prop``)
    - Module-level symbols: access + import (``module.attr``, ``from module import attr``)

    Args:
        name (str): Symbol name (e.g. ``"getApiKey"``, ``"User"``, ``"octoprint.server"``).
        kind (SymbolKind): Symbol kind.
        class_name (str | None): Enclosing class name (for class members).
        module_path (str | None): Module path (e.g. ``"octoprint.access"``).
        receivers (list[str] | None): Receiver variable names for class members.
            Falls back to ``[class_name]`` if not provided.

    Returns:
        list[dict]: List of Semgrep pattern dicts, or empty list if invalid.

    Examples:
        >>> python_symbol_patterns("octoprint.server.api", SymbolKind.MODULE)
        [{'pattern': 'import octoprint.server.api'},
         {'pattern': 'from octoprint.server import api'},
         {'pattern': 'from octoprint.server.api import $X'}]
        >>> python_symbol_patterns("User", SymbolKind.CLASS, module_path="octoprint.access")
        [{'pattern': 'from octoprint.access import User'}, {'pattern': 'octoprint.access.User'}]
        >>> python_symbol_patterns(
        ...     "start",
        ...     SymbolKind.FUNCTION,
        ...     class_name="Printer",
        ...     receivers=["_printer", "printer"],
        ... )
        [{'pattern': '$X._printer.start'}, {'pattern': 'printer.start'}]
        >>> python_symbol_patterns("apikey", SymbolKind.ATTRIBUTE, class_name="User", receivers=["user"])
        [{'pattern': 'user.apikey'}]
        >>> python_symbol_patterns("user_permission", SymbolKind.ATTRIBUTE, module_path="octoprint.server")
        [{'pattern': 'octoprint.server.user_permission'}, {'pattern': 'from octoprint.server import user_permission'}]
        >>> python_symbol_patterns("some_func", SymbolKind.FUNCTION, module_path="octoprint.util")
        [{'pattern': 'octoprint.util.some_func'}, {'pattern': 'from octoprint.util import some_func'}]

    """
    # MODULE: import statements (import X, from parent import X, from X import $Y)
    if kind == SymbolKind.MODULE:
        patterns = [{"pattern": f"import {name}"}]
        if "." in name:
            parent, leaf = name.rsplit(".", 1)
            patterns.append({"pattern": f"from {parent} import {leaf}"})
        patterns.append({"pattern": f"from {name} import $X"})
        return patterns

    # CLASS: class imports (from module import Class, module.Class)
    if kind == SymbolKind.CLASS:
        if not module_path:
            return []
        return [
            {"pattern": f"from {module_path} import {name}"},
            {"pattern": f"{module_path}.{name}"},
        ]

    # Class member: receiver patterns (receiver.member, $X._attr.member)
    if class_name:
        return [{"pattern": expression} for expression in member_access_expressions(name, receivers or [class_name])]

    # Module-level symbol: access + import (module.attr, from module import attr)
    if module_path:
        return [
            {"pattern": f"{module_path}.{name}"},
            {"pattern": f"from {module_path} import {name}"},
        ]

    return []


def positional_arguments_pattern(count: int) -> str:
    """Return a Semgrep argument list matching ``count`` positional arguments.

    Args:
        count (int): Number of positional arguments.

    Returns:
        str: Semgrep argument list matching ``count`` positional arguments.

    Examples:
        >>> positional_arguments_pattern(2)
        '$ARG0, $ARG1'

    """
    return ", ".join(f"$ARG{index}" for index in range(count))


# ---------------------------------------------------------------------------
# Rule builders
# ---------------------------------------------------------------------------


def build_rule(
    rule_id: str,
    ref: str,
    message: str,
    pattern_body: dict,
    metadata: dict,
    severity: str,
    languages: list[str],
    *,
    paths: dict | None = None,
) -> dict:
    """Assemble a complete Semgrep rule dict.

    The ``ref`` argument is stored under ``metadata._ref`` and identifies what
    the rule targets (FQN for Python symbols, dotted path for settings paths,
    etc.).

    Args:
        rule_id (str): Unique rule identifier (e.g. ``"DEP-PY-SYM-0001"``).
        ref (str): Ref identifying what the rule targets. Stored under
            ``metadata._ref``.
        message (str): Human-readable message for the Semgrep finding.
        pattern_body (dict): Pre-built Semgrep pattern block, e.g.
            ``{"pattern": "..."}``, ``{"pattern-either": [...]}``,
            ``{"patterns": [...]}``.
        metadata (dict): Dict of metadata fields.
        severity (str): Semgrep severity.
        languages (list[str]): Semgrep languages (e.g. ``["python"]``).
        paths (dict | None): Semgrep ``paths`` filter, e.g.
            ``{"include": ["*.py"]}``, or ``None`` for no filter.

    Returns:
        dict: A complete Semgrep rule dict.

    Examples:
        >>> build_rule(
        ...     rule_id="DEP-PY-SYM-0001",
        ...     ref="octoprint.util.foo",
        ...     message="Deprecated API.",
        ...     pattern_body={"pattern": "octoprint.util.foo"},
        ...     metadata={"type": "deprecation", "since": "1.8.0"},
        ...     severity="MEDIUM",
        ...     languages=["python"],
        ... )
        {'id': 'DEP-PY-SYM-0001',
         'message': 'Deprecated API.',
         'languages': ['python'],
         'severity': 'MEDIUM',
         'pattern': 'octoprint.util.foo',
         'metadata': {'type': 'deprecation',
                      'since': '1.8.0',
                      '_ref': 'octoprint.util.foo'}}
        >>> build_rule(
        ...     rule_id="BRK-PY-SYM-0007",
        ...     ref="octoprint.access.User.getApiKey",
        ...     message="Removed in 2.0.0.",
        ...     pattern_body={"pattern-either": [
        ...         {"pattern": "User.getApiKey"},
        ...         {"pattern": "$X._user.getApiKey"},
        ...     ]},
        ...     metadata={"type": "breaking", "since": "2.0.0"},
        ...     severity="CRITICAL",
        ...     languages=["python"],
        ... )
        {'id': 'BRK-PY-SYM-0007',
         'message': 'Removed in 2.0.0.',
         'languages': ['python'],
         'severity': 'CRITICAL',
         'pattern-either': [{'pattern': 'User.getApiKey'},
                            {'pattern': '$X._user.getApiKey'}],
         'metadata': {'type': 'breaking',
                      'since': '2.0.0',
                      '_ref': 'octoprint.access.User.getApiKey'}}

    """
    metadata = metadata.copy()
    metadata["_ref"] = ref
    if "suggestion" in metadata:
        metadata["suggestion"] = _clean_message(metadata["suggestion"])

    return {
        "id": rule_id,
        "message": _clean_message(message),
        "languages": languages,
        "severity": severity,
        **pattern_body,
        **({"paths": paths} if paths else {}),
        "metadata": metadata,
    }


def build_python_symbol_rule(
    rule_id: str,
    name: str,
    kind: SymbolKind,
    class_name: str | None,
    module_path: str | None,
    receivers_map: dict[str, list[str]],
    message: str,
    metadata: dict,
    severity: str,
) -> dict | None:
    """Build a Semgrep rule for a Python symbol.

    Returns ``None`` if the symbol cannot produce a valid pattern.

    Args:
        rule_id (str): Unique rule identifier (e.g. ``"DEP-PY-SYM-0001"``).
        name (str): Symbol name (e.g. ``"getApiKey"``) or dotted module path
            for module-level symbols.
        kind (SymbolKind): Symbol kind - see :class:`.SymbolKind`.
        class_name (str | None): Enclosing class name, or ``None`` for symbols
            not defined in a class.
        module_path (str | None): Dotted module path (e.g.
            ``"octoprint.access.users"``), or ``None`` for module-level symbols.
        receivers_map (dict[str, list[str]]): Class name -> expressions
            plugins use to reach the class or its instances.
        message (str): Human-readable message for the Semgrep finding.
        metadata (dict): Dict of metadata fields (``type``, ``since``, etc.).
        severity (str): Semgrep severity.

    Returns:
        dict | None: A Semgrep rule dict, or ``None`` if no valid pattern
            can be built.

    Examples:
        >>> receivers = get_receivers_map({"UserManager": []})
        >>> rule = build_python_symbol_rule(
        ...     rule_id="DEP-PY-SYM-0001",
        ...     name="getApiKey",
        ...     kind=SymbolKind.FUNCTION,
        ...     class_name="UserManager",
        ...     module_path="octoprint.access.users",
        ...     receivers_map=receivers,
        ...     message="Deprecated.",
        ...     metadata={"type": "deprecation", "since": "1.8.0"},
        ...     severity="MEDIUM",
        ... )
        >>> rule
        {'id': 'DEP-PY-SYM-0001',
         'message': 'Deprecated.',
         'languages': ['python'],
         'severity': 'MEDIUM',
         'pattern-either': [{'pattern': 'UserManager.getApiKey'},
                            {'pattern': '$X._user_manager.getApiKey'},
                            {'pattern': 'userManager.getApiKey'}],
         'metadata': {'type': 'deprecation',
                      'since': '1.8.0',
                      '_ref': 'octoprint.access.users.UserManager.getApiKey'}}

    """
    patterns = python_symbol_patterns(name, kind, class_name, module_path, receivers_map.get(class_name))
    if not patterns:
        return None

    return build_rule(
        rule_id=rule_id,
        ref=build_fqn(name, class_name, module_path),
        message=message,
        pattern_body=pattern_either(patterns),
        metadata=metadata,
        severity=severity,
        languages=["python"],
    )


def next_rule_id(existing_rules: list[dict], prefix: str) -> int:
    """Return the next numeric ID for rules with the given prefix.

    Args:
        existing_rules (list[dict]): Existing rules to scan for the highest ID.
        prefix (str): Rule ID prefix (e.g. ``"DEP-PY-SYM"``, ``"BRK-PY-SYM"``).

    Returns:
        int: The next available numeric ID.

    """
    pattern = re.compile(rf"^{re.escape(prefix)}[-_](\d+)$", re.IGNORECASE)
    ids = [int(m.group(1)) for r in existing_rules for m in [pattern.match(r.get("id", ""))] if m]
    return max(ids, default=0) + 1


# ---------------------------------------------------------------------------
# Rules I/O
# ---------------------------------------------------------------------------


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


def load_rule_file(rule_file: RuleFile) -> list[dict]:
    """Load a Semgrep rules file from the rules directory.

    Args:
        rule_file (RuleFile): The rule file to load.

    Returns:
        list[dict]: List of rule dicts, or empty list if file doesn't exist.

    Examples:
        >>> load_rule_file(RuleFile.python_deprecation)
        [{'id': 'DEP-PY-SYM-0001', 'message': '...', ...}, ...]

    """
    path = RULES_DIR / rule_file.value.path
    if not path.is_file():
        return []

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "rules" not in data:
        return []

    return data["rules"]


def read_rule_file_metadata(yaml_path: Path) -> RuleFileMetadata | None:
    """Read generation metadata from a rule YAML file.

    Args:
        yaml_path (Path): Path to a rule YAML file.

    Returns:
        RuleFileMetadata | None: Parsed metadata, or ``None`` if the file
            has no readable metadata.

    Examples:
        >>> read_rule_file_metadata(Path("rules/deprecation/python_symbols.yaml"))
        RuleFileMetadata(octoscanner_version='0.1.0',
                         generated_at='2026-04-30T12:00:00+00:00',
                         octoprint_versions=['1.11.7', '2.0.0 (dev branch)'])

    """
    if not yaml_path.is_file():
        return None

    try:
        data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return None

    if not isinstance(data, dict):
        return None
    block = data.get("_octoscanner")
    if not isinstance(block, dict):
        return None

    return RuleFileMetadata(
        octoscanner_version=block.get("octoscanner_version"),
        generated_at=block.get("generated_at"),
        octoprint_versions=list(block.get("octoprint_versions") or []),
    )


def write_rule_file(
    rule_file: RuleFile,
    rules: list[dict],
    metadata: RuleFileMetadata,
) -> None:
    """Write a rule file to disk.

    Args:
        rule_file (RuleFile): The rule file to write.
        rules (list[dict]): Rules to include.
        metadata (RuleFileMetadata): Generation metadata to embed.

    Examples:
        >>> write_rule_file(
        ...     RuleFile.python_deprecation,
        ...     [{"id": "DEP-PY-SYM-0001", "message": "...", "pattern": "..."}],
        ...     RuleFileMetadata(
        ...         octoscanner_version="0.1.0",
        ...         generated_at="2026-04-30T12:00:00+00:00",
        ...         octoprint_versions=["1.11.7", "2.0.0 (dev branch)"],
        ...     ),
        ... )

    """
    path = RULES_DIR / rule_file.value.path
    path.parent.mkdir(parents=True, exist_ok=True)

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

    path.write_text(f"# {rule_file.value.title}\n\n{metadata_text}\n{rules_text}", encoding="utf-8")
