"""Generate Semgrep rules for removed/deprecated OctoPrint settings paths.

Detects settings paths that have been removed between OctoPrint versions and
generates Semgrep rules to catch plugin code accessing them.

Plugins access global OctoPrint settings through several entry points, all
covered below:

- ``PluginSettings`` wrapper with ``global_*`` methods, e.g.
  ``self._settings.global_get(["foo", "bar"])``, matched on any object.
- ``PluginSettings.settings`` attribute exposing the underlying ``Settings``
  instance, e.g. ``self._settings.settings.get(["foo", "bar"])``.
- ``octoprint.settings.settings()`` factory returning the global ``Settings``
  singleton, e.g. ``settings().getBoolean(["foo", "bar"])``.

When a removed path is still covered by a deprecated compatibility overlay,
reads keep working (with a deprecation warning) but writes are silently
dropped. In that case the processor emits two rules instead of one:

- A ``deprecation`` rule on the path's read methods.
- A ``breaking`` rule on the path's write methods.
"""

from __future__ import annotations

import re
from enum import Enum
from itertools import pairwise
from typing import TYPE_CHECKING

from typing_extensions import override

from octoscanner.generator.output import RuleGenerationRow, rule_generation_table, step_title
from octoscanner.generator.pipeline_step import PipelineStep
from octoscanner.generator.processors.python.semgrep_utils import EXCLUDE_CODE_FOR_OLDER_VERSIONS
from octoscanner.generator.rules.builder import build_rule, metavariable_regex, narrow_pattern_body, pattern_either
from octoscanner.generator.rules.registry import RuleFile
from octoscanner.rule_files import SharedClause

if TYPE_CHECKING:
    from rich.console import RenderableType

    from octoscanner.generator.pipeline_state import PipelineState
    from octoscanner.generator.rules.collector import RuleCollector

_PLUGIN_SETTINGS_GLOBAL_READ_METHODS = [
    "global_get",
    "global_get_boolean",
    "global_get_float",
    "global_get_int",
    "global_has",
]
_PLUGIN_SETTINGS_GLOBAL_WRITE_METHODS = [
    "global_remove",
    "global_set",
    "global_set_boolean",
    "global_set_float",
    "global_set_int",
]

_PLUGIN_SETTINGS_RECEIVERS = ["$SETTINGS"]

_SETTINGS_READ_METHODS = [
    "get",
    "getBoolean",
    "getFloat",
    "getInt",
    "get_boolean",
    "get_float",
    "get_int",
    "has",
]
_SETTINGS_WRITE_METHODS = [
    "remove",
    "set",
    "setBoolean",
    "setFloat",
    "setInt",
    "set_boolean",
    "set_float",
    "set_int",
]

_SETTINGS_RECEIVERS = [
    "$SELF._settings.settings",
    "$SETTINGS.settings()",
    "settings()",
]


class SettingsAccess(Enum):
    """Kinds of access to a settings path."""

    READ = "read"
    WRITE = "write"
    ANY = "any"


_ACCESSORS = [
    (
        _PLUGIN_SETTINGS_RECEIVERS,
        {
            SettingsAccess.READ: _PLUGIN_SETTINGS_GLOBAL_READ_METHODS,
            SettingsAccess.WRITE: _PLUGIN_SETTINGS_GLOBAL_WRITE_METHODS,
            SettingsAccess.ANY: _PLUGIN_SETTINGS_GLOBAL_READ_METHODS + _PLUGIN_SETTINGS_GLOBAL_WRITE_METHODS,
        },
    ),
    (
        _SETTINGS_RECEIVERS,
        {
            SettingsAccess.READ: _SETTINGS_READ_METHODS,
            SettingsAccess.WRITE: _SETTINGS_WRITE_METHODS,
            SettingsAccess.ANY: _SETTINGS_READ_METHODS + _SETTINGS_WRITE_METHODS,
        },
    ),
]
"""Receivers that plugins access settings through, each with the methods that make each kind of access."""

_SETTING = '$ANY_SETTINGS.$METHOD([..., "$KEY"], ...)'
"""Semgrep expression of an access to a setting, e.g. ``settings.global_get(["webcam", "flipH"])``."""


def _fallback_patterns(newer: str) -> list[dict]:
    """Generate Semgrep patterns for the code that uses a setting only as a fallback.

    Args:
        newer (str): Semgrep expression of what newer OctoPrint versions have in
            place of the setting, e.g. ``"$CONFIG.$KEY"``.

    Returns:
        list[dict]: Semgrep patterns matching the code that uses a setting as an
            alternative to ``newer``.

    Examples:
        >>> _fallback_patterns("$CONFIG.$KEY")[3]
        {'pattern-inside': '<... $ANY_SETTINGS.$METHOD([..., "$KEY"], ...) ...> or <... $CONFIG.$KEY ...>'}

    """
    setting = f"<... {_SETTING} ...>"
    newer = f"<... {newer} ...>"
    inside_function = {"pattern-inside": "def $FUNCTION(...):\n    ...\n"}

    return [
        # Where the other branch uses the newer one, or the newer one fails or has no value
        {
            "pattern-inside": {
                "patterns": [
                    pattern_either(
                        [
                            {"pattern": f"if $CONDITION:\n    ...\n    {newer}\n    ...\nelse:\n    $...BODY\n"},
                            {"pattern": f"if $CONDITION:\n    $...BODY\nelse:\n    ...\n    {newer}\n    ...\n"},
                            {"pattern": f"try:\n    ...\n    {newer}\n    ...\nexcept ...:\n    $...BODY\n"},
                            {"pattern": f"$VALUE = {newer}\n...\nif $VALUE is None:\n    $...BODY\n"},
                            {"pattern": f"$VALUE = {newer}\n...\nif not $VALUE:\n    $...BODY\n"},
                        ],
                    ),
                    {"focus-metavariable": "$...BODY"},
                ],
            },
        },
        # Where an `if` of the same function uses the newer one and returns
        {
            "pattern-inside": {
                "patterns": [
                    inside_function,
                    pattern_either(
                        [
                            {"pattern": f"if $CONDITION:\n    ...\n    {newer}\n    ...\n    return ...\n$...BODY\n"},
                            {"pattern": f"if $CONDITION:\n    ...\n    return {newer}\n$...BODY\n"},
                        ],
                    ),
                    {"focus-metavariable": "$...BODY"},
                ],
            },
        },
        # Where an `if` uses the setting and returns, and the function goes on with the newer one
        {
            "patterns": [
                {
                    "pattern-inside": {
                        "patterns": [inside_function, {"pattern": "if $CONDITION:\n    ...\n    return ...\n"}],
                    },
                },
                {"pattern-inside": f"if $CONDITION:\n    ...\n...\n{newer}\n"},
            ],
        },
        # Where a single expression uses one or the other
        {"pattern-inside": f"{setting} or {newer}"},
        {"pattern-inside": f"{newer} or {setting}"},
        {"pattern-inside": f"{newer} if $CONDITION else {setting}"},
        {"pattern-inside": f"{setting} if $CONDITION else {newer}"},
    ]


_EXCLUDE_SETTINGS_FALLBACKS = SharedClause(
    "exclude_settings_fallbacks",
    {
        "pattern-not-inside": {
            "pattern-either": [
                # Where the same setting is also accessed in its new place
                {
                    "patterns": [
                        {"pattern": _SETTING},
                        pattern_either(_fallback_patterns('$OBJECT.$GET(["plugins", "$PLUGIN", ..., "$KEY"], ...)')),
                        # The bundled plugins that took over settings of OctoPrint
                        metavariable_regex("$PLUGIN", "^(?:classicwebcam|serial_connector)$"),
                    ],
                },
                # Where OctoPrint doesn't have something that newer versions have
                {
                    "patterns": [
                        {
                            "pattern-either": [
                                {"pattern": "if not hasattr($MODULE, ...):\n    $...BODY\n"},
                                {"pattern": "if hasattr($MODULE, ...):\n    ...\nelse:\n    $...BODY\n"},
                                {"pattern": "if hasattr($MODULE, ...):\n    $...NEWER\n    return ...\n$...BODY\n"},
                            ],
                        },
                        metavariable_regex("$MODULE", r"octoprint\b"),
                        {"focus-metavariable": "$...BODY"},
                    ],
                },
                # Where an import that only newer versions have failed
                {
                    "patterns": [
                        {
                            "pattern-inside": (
                                "try:\n    ...\n    from $MODULE import $NEW_NAME\n    ...\n"
                                "except ...:\n    ...\n    $NEW_NAME = None\n    ...\n"
                                "...\n"
                            ),
                        },
                        metavariable_regex("$MODULE", r"octoprint\b"),
                        {
                            "pattern-either": [
                                {"pattern": "if $NEW_NAME is None:\n    $...BODY\n"},
                                {"pattern": "if not $NEW_NAME:\n    $...BODY\n"},
                                {"pattern": "if $NEW_NAME is not None:\n    ...\nelse:\n    $...BODY\n"},
                                {"pattern": "if $NEW_NAME:\n    ...\nelse:\n    $...BODY\n"},
                                {"pattern": "if $NEW_NAME is not None:\n    $...NEWER\n    return ...\n$...BODY\n"},
                                {"pattern": "if $NEW_NAME:\n    $...NEWER\n    return ...\n$...BODY\n"},
                            ],
                        },
                        {"focus-metavariable": "$...BODY"},
                    ],
                },
            ],
        },
    },
)
"""Semgrep clause leaving out the code that uses removed settings only as a fallback."""

_EXCLUDE_WEBCAM_SETTINGS_FALLBACKS = SharedClause(
    "exclude_webcam_settings_fallbacks",
    {
        "pattern-not-inside": {
            "patterns": [
                {"pattern": _SETTING},
                pattern_either(
                    [*_fallback_patterns("$CONFIG.$KEY"), *_fallback_patterns('getattr($CONFIG, "$KEY", ...)')],
                ),
                # Skip the objects of the plugin, whose attributes it sets itself
                metavariable_regex("$CONFIG", "(?!self$)"),
                {"pattern-not-inside": "def $FUNCTION(...):\n    ...\n    $CONFIG.$KEY = $ANY_VALUE\n    ...\n"},
            ],
        },
    },
)
"""Semgrep clause leaving out the code that uses the global webcam settings only as a fallback."""

_PLUGIN_API_KEY_FALLBACKS = SharedClause(
    "plugin_api_key_fallbacks",
    pattern_either(
        [*_fallback_patterns("$PLUGIN.plugin_apikey"), *_fallback_patterns('getattr($PLUGIN, "plugin_apikey", ...)')],
    ),
)
"""Semgrep clause matching the fallbacks for the API key of a plugin."""

_EXCLUDE_PLUGIN_API_KEY_FALLBACKS = {
    "pattern-not-inside": {
        "pattern-either": [
            {
                "patterns": [
                    {"pattern": _SETTING},
                    {"pattern-inside": "class $CLASS(..., octoprint.plugin.$MIXIN, ...):\n    ...\n"},
                    _PLUGIN_API_KEY_FALLBACKS,
                ],
            },
            # Outside the class of a plugin, `self` never has the API key
            {
                "patterns": [
                    {"pattern": _SETTING},
                    _PLUGIN_API_KEY_FALLBACKS,
                    metavariable_regex("$PLUGIN", "(?!self$)"),
                ],
            },
        ],
    },
}
"""Semgrep clause leaving out the code that uses the global API key only as a fallback."""

_SETTINGS_PATH_RE = re.compile(
    r"""(?x)
    (?<![\w.`])                  # not inside a word, a path or a code span
    [A-Za-z_]\w+                 # first key, longer than one letter to skip abbreviations like "e.g."
    (?:\.(?:[A-Za-z_]\w*|\*))+   # further keys, or a wildcard
    """,
)
"""Dotted settings paths mentioned in a text, e.g. ``plugins.serial_connector.*``."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def quote_settings_paths(text: str) -> str:
    """Put the settings paths mentioned in a text between backticks.

    Args:
        text (str): Text possibly mentioning dotted settings paths.

    Returns:
        str: The text, with each settings path as inline code.

    Examples:
        >>> quote_settings_paths("Use plugins.serial_connector.* or feature.notifySuppressedCommands, e.g. now.")
        'Use `plugins.serial_connector.*` or `feature.notifySuppressedCommands`, e.g. now.'

    """
    return _SETTINGS_PATH_RE.sub(r"`\g<0>`", text)


def compat_message_for(
    path: tuple[str, ...],
    compat_settings_paths: dict[tuple[str, ...], str],
) -> str | None:
    """Return the compat overlay message covering ``path`` (if any).

    Args:
        path (tuple[str, ...]): The settings path to check.
        compat_settings_paths (dict[tuple[str, ...], str]): Mapping from
            covered settings path to its deprecation message.

    Returns:
        str | None: The compat overlay's deprecation message, or ``None`` if
            the path is not covered.

    Examples:
        Exact match:

        >>> compat_message_for(("webcam", "stream"), {("webcam", "stream"): "msg"})
        'msg'

        Wildcard prefix match:

        >>> compat_message_for(("serial", "foo", "bar"), {("serial", "*"): "msg"})
        'msg'

        Descendant coverage (a longer covered path lives under ``path``):

        >>> compat_message_for(("webcam",), {("webcam", "stream"): "msg"})
        'msg'

    """
    # Exact match
    if path in compat_settings_paths:
        return compat_settings_paths[path]
    # Wildcard prefix match
    for i in range(1, len(path) + 1):
        prefix_wildcard = (*path[:i], "*")
        if prefix_wildcard in compat_settings_paths:
            return compat_settings_paths[prefix_wildcard]
    # Descendant coverage
    descendants = sorted(p for p in compat_settings_paths if len(p) > len(path) and p[: len(path)] == path)
    if descendants:
        return compat_settings_paths[descendants[0]]
    return None


# ---------------------------------------------------------------------------
# Find removed settings paths
# ---------------------------------------------------------------------------


def is_settings_path_defined(path: tuple[str, ...], settings_paths: set[tuple[str, ...]]) -> bool:
    """Return whether settings paths include a path, one of its ancestors or one of its descendants.

    Args:
        path (tuple[str, ...]): Settings path to look for.
        settings_paths (set[tuple[str, ...]]): Settings paths to look in.

    Returns:
        bool: Whether ``settings_paths`` include ``path``, an ancestor of ``path``
            or a descendant of ``path``.

    Examples:
        >>> is_settings_path_defined(("serial",), {("serial", "port")})
        True
        >>> is_settings_path_defined(("serial", "log"), {("serial", "port")})
        False

    """
    return any(other[: len(path)] == path or path[: len(other)] == other for other in settings_paths)


def _find_removed_settings_paths(
    old_paths: set[tuple[str, ...]],
    later_paths: set[tuple[str, ...]],
) -> set[tuple[str, ...]]:
    """Find the settings paths of an OctoPrint version that no later version has.

    Removed paths are collapsed to their highest fully-removed ancestor prefix.
    For example, if ``serial.capabilities.autoreport_pos``,
    ``serial.capabilities.autoreport_temp``, etc. are all removed and NO path
    starting with ``serial`` survives in ``later_paths``, emit just ``serial``
    instead of each individual leaf.

    Args:
        old_paths (set[tuple[str, ...]]): All settings paths in the old version.
        later_paths (set[tuple[str, ...]]): All settings paths in the versions
            after the old one.

    Returns:
        set[tuple[str, ...]]: Removed paths, each collapsed to its highest fully removed ancestor.

    Examples:
        >>> old_paths = {("serial", "port"), ("serial", "log"), ("api", "key"), ("api", "enabled")}
        >>> sorted(_find_removed_settings_paths(old_paths, {("api", "key")}))
        [('api', 'enabled'), ('serial',)]

    """

    def is_fully_removed(prefix: tuple[str, ...]) -> bool:
        """Return True if no path in later_paths starts with *prefix*."""
        return not any(p[: len(prefix)] == prefix for p in later_paths)

    result = set()

    for path in old_paths - later_paths:
        # Skip paths that still exist in some form in a later schema
        # (widened to a nested object, or narrowed into a generic container).
        if is_settings_path_defined(path, later_paths):
            continue

        # Shorten to the highest ancestor prefix that is fully removed.
        # If none qualifies, keep the full path.
        shortened = path
        for i in range(1, len(path)):
            prefix = path[:i]
            if is_fully_removed(prefix):
                shortened = prefix
                break
        result.add(shortened)

    return result


# ---------------------------------------------------------------------------
# Rule generation
# ---------------------------------------------------------------------------


def make_rule(
    access: SettingsAccess,
    rule_id: str,
    removed_path: tuple[str, ...],
    since: str,
    compat_message: str | None = None,
) -> dict:
    """Create a Semgrep rule for a settings removal or deprecation.

    Args:
        access (SettingsAccess): Accesses to ``removed_path`` that the rule matches.
            Reads get a deprecation rule, any other access a breaking rule.
        rule_id (str): Unique rule ID (e.g. ``"BRK-PY-STG-0001"``).
        removed_path (tuple[str, ...]): The settings path being targeted.
        since (str): OctoPrint version where the change occurred.
        compat_message (str | None): For deprecation rules, the deprecation message
            of the compat overlay covering ``removed_path``.

    Returns:
        dict: Semgrep rule dict.

    """
    removed_path_str = ".".join(removed_path)
    list_pattern = "[" + ", ".join(f'"{seg}"' for seg in removed_path) + ", ...]"

    pattern_body = {
        "pattern-either": [
            {
                "patterns": [
                    pattern_either([{"pattern": f"{r}.$METHOD({list_pattern}, ...)"} for r in receivers]),
                    metavariable_regex("$METHOD", f"^({'|'.join(methods[access])})$"),
                ],
            }
            for receivers, methods in _ACCESSORS
        ],
    }

    if access is SettingsAccess.READ:
        rule_file = RuleFile.python_settings_deprecation
        compat_text = quote_settings_paths(compat_message or "")
        message = (
            f"The `{removed_path_str}` settings path is deprecated since OctoPrint {since} "
            f"and only kept reachable via a compatibility overlay. {compat_text}".strip()
        )
        suggestion = f"Migrate away from `{removed_path_str}`. {compat_text}".strip()
    else:
        rule_file = RuleFile.python_settings_breaking

        exclusions = [EXCLUDE_CODE_FOR_OLDER_VERSIONS, _EXCLUDE_SETTINGS_FALLBACKS]
        if removed_path == ("api", "key"):
            exclusions.append(_EXCLUDE_PLUGIN_API_KEY_FALLBACKS)
        if removed_path[0] == "webcam" and access is SettingsAccess.ANY:
            exclusions.append(_EXCLUDE_WEBCAM_SETTINGS_FALLBACKS)
        pattern_body = narrow_pattern_body(pattern_body, exclusions)

        if access is SettingsAccess.WRITE:
            message = (
                f"Writes to the `{removed_path_str}` settings path are silently dropped "
                f"by the OctoPrint {since} compatibility overlay. The path was removed in OctoPrint {since}."
            )
        else:
            message = f"The `{removed_path_str}` settings path has been removed in OctoPrint {since}."
        suggestion = (
            f"Remove usage of settings paths under `{removed_path_str}`. If there is no other way to support older "
            "OctoPrint versions, use them only inside "
            f'`if octoprint.util.version.is_octoprint_compatible("<{since}"):`.'
        )

    return build_rule(
        rule_file,
        rule_id=rule_id,
        ref=removed_path_str,
        message=message,
        pattern_body=pattern_body,
        metadata={
            "since": since,
            "suggestion": suggestion,
        },
        languages=["python"],
    )


def _generate_rules(
    removed_paths: set[tuple[str, ...]],
    since: str,
    compat_settings_paths: dict[tuple[str, ...], str],
    breaking_collector: RuleCollector,
    deprecation_collector: RuleCollector,
) -> None:
    """Add rules for removed settings paths to collectors, skipping those matching the same code as a rule there.

    For each removed path:
    - If covered by a compat overlay, emits a deprecation rule on the `get`
      methods plus a breaking rule on the `set` methods.
    - Otherwise, emits a single breaking rule covering all methods.

    Args:
        removed_paths (set[tuple[str, ...]]): Removed settings paths to process.
        since (str): OctoPrint version where the removals occurred.
        compat_settings_paths (dict[tuple[str, ...], str]): Compat overlay
            mapping from covered settings path to its deprecation message.
        breaking_collector (RuleCollector): Collector to add the breaking rules to.
        deprecation_collector (RuleCollector): Collector to add the deprecation rules to.

    """
    for path in sorted(removed_paths):
        compat_message = compat_message_for(path, compat_settings_paths)

        if compat_message is None:
            rule_variants = [(SettingsAccess.ANY, breaking_collector)]
        else:
            rule_variants = [(SettingsAccess.READ, deprecation_collector), (SettingsAccess.WRITE, breaking_collector)]

        for access, collector in rule_variants:
            rule = make_rule(access, collector.next_id, path, since, compat_message)
            collector.add(rule)


class PythonSettingsProcessor(PipelineStep):
    """Pipeline processor that generates rules for removed and deprecated settings."""

    title = "Python settings processor"

    @override
    def run(self, state: PipelineState) -> list[RenderableType]:
        breaking_collector = state.collector(RuleFile.python_settings_breaking)
        deprecation_collector = state.collector(RuleFile.python_settings_deprecation)

        breaking_rows, deprecation_rows = [], []
        for new_index, (v_old, v_new) in enumerate(pairwise(state.versions), start=1):
            old_settings_paths = state.python_analysis_results[v_old].settings_paths
            new_compat_settings_paths = state.python_analysis_results[v_new].compat_settings_paths

            # Collect the settings paths of the new version and of those after it
            later_settings_paths = {
                path
                for version in state.versions[new_index:]
                for path in state.python_analysis_results[version].settings_paths
            }

            # Find the settings paths that disappeared for good
            removed_settings_paths = _find_removed_settings_paths(old_settings_paths, later_settings_paths)

            _generate_rules(
                removed_paths=removed_settings_paths,
                since=v_new,
                compat_settings_paths=new_compat_settings_paths,
                breaking_collector=breaking_collector,
                deprecation_collector=deprecation_collector,
            )

            # Every removed path gets a breaking rule, and those kept by a compat overlay a deprecation rule too
            label = f"{v_old} → {v_new}"
            breaking_counts = breaking_collector.take_counts()
            deprecation_counts = deprecation_collector.take_counts()
            breaking_rows.append(RuleGenerationRow(label, breaking_counts.total, breaking_counts))
            deprecation_rows.append(RuleGenerationRow(label, deprecation_counts.total, deprecation_counts))

        return [
            rule_generation_table(
                step_title(self.title, "removals"),
                breaking_collector,
                breaking_rows,
                label_header="Versions",
                found_header="Removals found",
            ),
            rule_generation_table(
                step_title(self.title, "deprecations"),
                deprecation_collector,
                deprecation_rows,
                label_header="Versions",
                found_header="Deprecations found",
            ),
        ]
