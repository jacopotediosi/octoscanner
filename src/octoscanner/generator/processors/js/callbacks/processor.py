"""Generate Semgrep rules for the viewmodel callbacks that OctoPrint stopped calling."""

from __future__ import annotations

import re
from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.analyzers.js.tree_sitter_utils import IDENTIFIER_PATTERN
from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.js.models import JSCallbackRemoval
from octoscanner.generator.processors.js.semgrep_utils import definition_pattern_body
from octoscanner.generator.rules.builder import build_rule
from octoscanner.generator.rules.registry import RuleFile

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.analyzers.js.models import JSAnalysisResult
    from octoscanner.generator.pipeline_state import PipelineState

_QUOTED_NAME_RE = re.compile(rf"""["'`]({IDENTIFIER_PATTERN})["'`]""")
"""Regex matching a name quoted in a message, e.g. ``"onBeforeWizardTabChange"``, capturing the name."""

_DOCS_URL = "https://docs.octoprint.org/en/dev/plugins/viewmodels.html#sec-plugins-viewmodels-callbacks"
"""URL of OctoPrint's documentation of the viewmodel callbacks."""


# ---------------------------------------------------------------------------
# Removal detection
# ---------------------------------------------------------------------------


def is_possibly_called(name: str, analysis: JSAnalysisResult) -> bool:
    """Return whether an OctoPrint version may call a callback on the viewmodels.

    Args:
        name (str): Name of the callback.
        analysis (JSAnalysisResult): JavaScript analysis result of the version.

    Returns:
        bool: Whether ``name`` may appear in the code of the version of ``analysis``.

    """
    return analysis.mentioned_names.is_possibly_mentioned(name)


def find_callback_removals(
    v_new: str,
    old_analysis: JSAnalysisResult,
    new_analysis: JSAnalysisResult,
) -> list[JSCallbackRemoval]:
    """Find the callbacks that an OctoPrint version calls on the viewmodels and a newer one doesn't.

    Args:
        v_new (str): The newer OctoPrint version string.
        old_analysis (JSAnalysisResult): JavaScript analysis result of the older version.
        new_analysis (JSAnalysisResult): JavaScript analysis result of the newer version.

    Returns:
        list[JSCallbackRemoval]: Removals of the callbacks that the older version
            calls and the newer one certainly doesn't, sorted by name.

    """
    names = sorted(name for name in old_analysis.callbacks if not is_possibly_called(name, new_analysis))
    return [JSCallbackRemoval(name, v_new) for name in names]


# ---------------------------------------------------------------------------
# Rule generation
# ---------------------------------------------------------------------------


def make_rule(rule_id: str, removal: JSCallbackRemoval, replacement: str | None) -> dict:
    r"""Create a Semgrep rule for a viewmodel callback that OctoPrint stopped calling.

    Args:
        rule_id (str): Unique rule ID (e.g. ``"BRK-JS-CB-0001"``).
        removal (JSCallbackRemoval): The removal of the callback.
        replacement (str | None): Name of the callback to use instead, if known.

    Returns:
        dict: Semgrep rule dict flagging the plugin code that defines the callback.

    Examples:
        >>> from pprint import pprint
        >>> removal = JSCallbackRemoval("onWizardTabChange", "2.0.0")
        >>> pprint(make_rule("BRK-JS-CB-0001", removal, "onBeforeWizardTabChange"), sort_dicts=False, width=100)
        {'id': 'BRK-JS-CB-0001',
         'message': 'Since OctoPrint 2.0.0, the `onWizardTabChange` callback of viewmodels is no longer '
                    'called.',
         'languages': ['js'],
         'severity': 'CRITICAL',
         'patterns': [{'pattern-either': [{'pattern': '$OBJECT.$NAME = $VALUE'},
                                          {'pattern': '$OBJECT[$NAME] = $VALUE'},
                                          {'pattern': '{..., $NAME: $VALUE, ...}'},
                                          {'pattern': '{..., $NAME(...) {...}, ...}'},
                                          {'pattern': 'class $CLASS { ... $NAME(...) {...} ... }'}]},
                      {'metavariable-regex': {'metavariable': '$NAME',
                                              'regex': '(?x)               # x: ignore spaces and `#` '
                                                       'comments\n'
                                                       '^ ["\']?            # an optional quote, e.g. in '
                                                       '`$OBJECT["onWizardTabChange"]`\n'
                                                       'onWizardTabChange  # the name of the member\n'
                                                       '["\']? $'}},
                      {'focus-metavariable': '$NAME'},
                      {'pattern-regex': '\\bonWizardTabChange\\b'}],
         'metadata': {'type': 'breaking',
                      'since': '2.0.0',
                      'suggestion': 'Use the `onBeforeWizardTabChange` callback instead. See '
                                    'https://docs.octoprint.org/en/dev/plugins/viewmodels.html#sec-plugins-viewmodels-callbacks.',
                      '_ref': 'onWizardTabChange'}}

    """
    name, since = removal.name, removal.since

    if replacement:
        suggestion = f"Use the `{replacement}` callback instead. See {_DOCS_URL}."
    else:
        suggestion = (
            f"Remove the `{name}` callback, or move its code to a callback that OctoPrint still calls. See {_DOCS_URL}."
        )

    return build_rule(
        RuleFile.js_callbacks_breaking,
        rule_id=rule_id,
        ref=name,
        message=f"Since OctoPrint {since}, the `{name}` callback of viewmodels is no longer called.",
        pattern_body=definition_pattern_body(name),
        metadata={
            "since": since,
            "suggestion": suggestion,
        },
        languages=["js"],
    )


class JSCallbacksProcessor(PipelineStep):
    """Pipeline processor that generates rules for the viewmodel callbacks that OctoPrint stopped calling."""

    title = "JS callbacks processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        collector = state.collector(RuleFile.js_callbacks_breaking)
        latest_analysis = state.latest_js_analysis_result

        rows = []
        for v_old, v_new in pairwise(state.versions):
            old_analysis = state.js_analysis_results[v_old]
            removals = find_callback_removals(v_new, old_analysis, state.js_analysis_results[v_new])

            for removal in removals:
                # Skip the callbacks that the latest version calls again
                if is_possibly_called(removal.name, latest_analysis):
                    continue

                # Suggest the callback named in the deprecation message of the removed one, if still called
                message = old_analysis.callbacks[removal.name] or ""
                replacements = [name for name in _QUOTED_NAME_RE.findall(message) if name in latest_analysis.callbacks]
                collector.add(make_rule(collector.next_id, removal, replacements[0] if replacements else None))
            rows.append(RuleGenerationRow(f"{v_old} → {v_new}", len(removals), collector.take_counts()))

        return [
            rule_generation_table(
                step_title(self.title, "removals"),
                collector,
                rows,
                label_header="Versions",
                found_header="Removals found",
                skip_reasons=f"callbacks that {state.latest_version} calls again",
            ),
        ]
