"""Drop generated rules whose ref is listed in ``ignored_refs.yaml``.

The file lists refs whose rules are known false positives.
"""

from __future__ import annotations

import fnmatch
import functools
from pathlib import Path
from typing import TYPE_CHECKING

import yaml
from rich.console import Group
from typing_extensions import override

from octoscanner.generator.output import StepTable, note, rule_origin_cell, text_column
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.rules.identity import ref_from_rule
from octoscanner.generator.rules.registry import RuleFile

from .models import ReworkedRule, RuleRework

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState


@functools.cache
def _load_ignored_refs() -> dict[str, list[str]]:
    """Load ignored refs from the configuration file `ignored_refs.yaml`.

    Returns:
        dict[str, list[str]]: Mapping of rules path to list of ref patterns.

    """
    patterns_file = Path(__file__).parent.parent / "ignored_refs.yaml"

    if not patterns_file.exists():
        return {}

    with Path(patterns_file).open() as f:
        return yaml.safe_load(f) or {}


def _is_ignored_ref(ref: str, rule_file: RuleFile) -> bool:
    """Check if a ref matches any ignored pattern for the given rule file.

    Patterns are keyed by a path relative to the rules directory: a directory
    key (e.g. ``breaking``) covers every rule file below it, a file key
    (e.g. ``breaking/python_symbols.yaml``) covers that file alone.

    Supports wildcards:
      - ``*`` matches any single path component
      - ``**`` matches any number of path components

    Args:
        ref (str): The ref to check (FQN, dotted settings path, etc.).
        rule_file (RuleFile): Rule file whose ignored patterns ``ref`` is checked against.

    Returns:
        bool: True if the ref matches any ignored pattern.

    """
    rules_path = rule_file.path
    patterns = [
        pattern
        for selector, selector_patterns in _load_ignored_refs().items()
        if rules_path == selector or rules_path.startswith(f"{selector}/")
        for pattern in selector_patterns
    ]

    for pattern in patterns:
        # Convert ** to placeholder, * to single-component match, then ** to multi-component
        glob_pattern = pattern.replace("**", "\x00").replace("*", "[^.]*").replace("\x00", "*")
        if fnmatch.fnmatch(ref, glob_pattern):
            return True

    return False


def _drop_ignored_rules(state: PipelineState, rule_file: RuleFile) -> list[ReworkedRule]:
    """Drop the rules of a rule file whose ref is ignored.

    Args:
        state (PipelineState): Shared pipeline state.
        rule_file (RuleFile): Rule file to drop the ignored rules from.

    Returns:
        list[ReworkedRule]: The dropped rules.

    """
    ignored_rules = state.drop_rules(rule_file, lambda rule: _is_ignored_ref(ref_from_rule(rule), rule_file))
    return [ReworkedRule.from_rule(rule_file, rule, RuleRework.DROPPED) for rule in ignored_rules]


class IgnoredRefsProcessor(PipelineStep):
    """Pipeline processor that drops rules for ignored refs."""

    title = "Ignored refs"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        reworked_rules = [
            reworked_rule for rule_file in RuleFile for reworked_rule in _drop_ignored_rules(state, rule_file)
        ]
        if not reworked_rules:
            return [note("No rule dropped.")]

        table = StepTable(
            "Rules dropped because their ref is in ignored_refs.yaml",
            text_column("Rule file"),
            text_column("Ref", ratio=3),
            text_column("Rule"),
        )
        for reworked_rule in sorted(reworked_rules, key=lambda rule: (rule.rule_file.path, rule.ref)):
            loaded = state.is_loaded_from_file(reworked_rule.rule_file, reworked_rule.rule_id)
            table.add_row(
                reworked_rule.rule_file.path,
                reworked_rule.ref,
                rule_origin_cell(reworked_rule.rule_id, loaded=loaded),
            )

        rule_files_with_reworked_rules = {reworked_rule.rule_file for reworked_rule in reworked_rules}
        if len(rule_files_with_reworked_rules) == len(RuleFile):
            return [table]
        return [Group(table, note("No rule dropped from the other rule files."))]
