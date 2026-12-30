"""Normalization passes for the signature change rules."""

from __future__ import annotations

from typing import TYPE_CHECKING

from packaging.version import Version

from octoscanner.generator.analyzers.python.griffe_utils import griffe_class_name, griffe_module_path
from octoscanner.generator.processors.models import NormalizationPassResult, ReworkedRule, RuleRework
from octoscanner.generator.processors.python.models import PythonSignatureBreakage, PythonSignatureBreakageKind
from octoscanner.generator.processors.python.receivers import get_receivers_map
from octoscanner.generator.rules.identity import pattern_sig_from_rule, ref_from_rule, rules_by_ref, since_from_rule
from octoscanner.generator.rules.registry import RuleFile

from .refs import member_from_ref
from .restatement import restate_signature_breakage
from .rule_builder import make_rule

if TYPE_CHECKING:
    import griffe

    from octoscanner.generator.pipeline_state import PipelineState


def _breakage_from_rule(rule: dict, module: griffe.Module) -> PythonSignatureBreakage | None:
    """Rebuild the breakage a signature change rule reports.

    Args:
        rule (dict): Signature change rule, with its breakage stored in its
            metadata.
        module (griffe.Module): Griffe module to look up the member of
            ``rule`` in.

    Returns:
        PythonSignatureBreakage | None: Breakage that ``rule`` reports, or ``None`` when
            ``module`` doesn't define the member ``rule`` refers to.

    """
    # Look up the member the rule refers to
    member = member_from_ref(module, ref_from_rule(rule))
    if member is None:
        return None

    # Rebuild the breakage from the member and the metadata of the rule
    metadata = rule["metadata"]
    breakage = PythonSignatureBreakage(
        name=member.name,
        kind=PythonSignatureBreakageKind(metadata["_kind"]),
        since=metadata["since"],
        class_name=griffe_class_name(member),
        module_path=griffe_module_path(member),
        parameter=metadata.get("_parameter"),
        position=metadata.get("_position"),
    )

    # Return the breakage only if its member is the one the rule refers to
    return breakage if breakage.ref == ref_from_rule(rule) else None


def _restate_signature_change_rule(rule: dict, state: PipelineState) -> dict | None:
    """Restate a signature change rule for the latest OctoPrint version.

    Versions after the one where a breakage appeared may undo the breakage, or
    change how it affects calls written for earlier versions.

    Args:
        rule (dict): Signature change rule, with its breakage stored in its
            metadata.
        state (PipelineState): Shared pipeline state.

    Returns:
        dict | None: ``rule`` rebuilt, with the same ID, from its breakage
            restated for the latest version, ``rule`` itself when its breakage
            can't be restated, or ``None`` when its breakage may no longer hold.

    """
    # Keep the rule when no version before `since` was analyzed
    since = since_from_rule(rule)
    if since not in state.versions[1:]:
        return rule

    # Rebuild the breakage of the rule
    old_analysis = state.python_analysis_results[state.versions[state.versions.index(since) - 1]]
    breakage = _breakage_from_rule(rule, old_analysis.griffe_module)
    if breakage is None:
        return rule

    # Restate the breakage for the latest version
    latest_analysis = state.latest_python_analysis_result
    restated_breakage = restate_signature_breakage(breakage, old_analysis, latest_analysis)
    if restated_breakage is None:
        return None

    # Rebuild the rule with the receivers used when generating it
    receivers_map = get_receivers_map(state.python_analysis_results[since].class_hierarchy)
    return make_rule(rule["id"], restated_breakage, receivers_map) or rule


def drop_superseded_python_signatures_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop signature change rules superseded by a corresponding removal rule.

    A removal rule already covers every use of a member, so a signature change
    rule for the same member is redundant.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    removal_by_ref = rules_by_ref(state.rules[RuleFile.python_symbols_breaking])

    superseded_rules = state.drop_rules(
        RuleFile.python_signatures_breaking,
        lambda rule: ref_from_rule(rule) in removal_by_ref,
    )

    return NormalizationPassResult(
        "Signature changes of Python members removed in a later version",
        [
            ReworkedRule.from_rule(
                RuleFile.python_signatures_breaking,
                rule,
                RuleRework.DROPPED,
                superseded_by=removal_by_ref[ref_from_rule(rule)]["id"],
            )
            for rule in superseded_rules
        ],
    )


def restate_python_signatures_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Restate signature change rules for the latest OctoPrint version.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it changed by
            restating them or dropped.

    """
    restated_rules, reworked_rules = [], []

    for rule in state.rules[RuleFile.python_signatures_breaking]:
        restated_rule = _restate_signature_change_rule(rule, state)
        if restated_rule is None:
            reworked_rules.append(
                ReworkedRule.from_rule(RuleFile.python_signatures_breaking, rule, RuleRework.DROPPED),
            )
            continue
        if restated_rule != rule:
            reworked_rules.append(
                ReworkedRule.from_rule(RuleFile.python_signatures_breaking, rule, RuleRework.RESTATED),
            )
        restated_rules.append(restated_rule)

    state.rules[RuleFile.python_signatures_breaking] = restated_rules

    return NormalizationPassResult(
        f"Signature changes of Python members restated for {state.latest_version}",
        reworked_rules,
    )


def drop_duplicate_python_signatures_breaking_rules(state: PipelineState) -> NormalizationPassResult:
    """Drop signature change rules matching the same code as another rule.

    Among the rules with the same patterns, the one with the earliest ``since``,
    then the lowest ID, is kept.

    Args:
        state (PipelineState): Shared pipeline state.

    Returns:
        NormalizationPassResult: What the pass does, and the rules it dropped.

    """
    signature_change_rules = state.rules[RuleFile.python_signatures_breaking]

    kept_rule_by_pattern: dict[str, dict] = {}
    for rule in sorted(signature_change_rules, key=lambda r: (Version(since_from_rule(r)), r["id"])):
        kept_rule_by_pattern.setdefault(pattern_sig_from_rule(rule), rule)

    duplicate_rules = state.drop_rules(
        RuleFile.python_signatures_breaking,
        lambda rule: kept_rule_by_pattern[pattern_sig_from_rule(rule)] is not rule,
    )

    return NormalizationPassResult(
        "Signature changes of Python members matching the same code as another rule",
        [
            ReworkedRule.from_rule(
                RuleFile.python_signatures_breaking,
                rule,
                RuleRework.DROPPED,
                superseded_by=kept_rule_by_pattern[pattern_sig_from_rule(rule)]["id"],
            )
            for rule in duplicate_rules
        ],
    )
