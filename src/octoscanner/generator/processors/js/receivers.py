"""Recognize the expressions that plugins use to reach OctoPrint's viewmodels.

A plugin stores each viewmodel it depends on under a name of its choice, e.g.
``self.settings`` or ``self.settingsViewModel`` for ``settingsViewModel``.
This module builds the regex that recognizes a viewmodel by that name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.js.models import JSRootKind, JSSymbol
from octoscanner.generator.rules.regex import verbose_regex

if TYPE_CHECKING:
    from collections.abc import Iterable

    from octoscanner.generator.pipeline_state import PipelineState

_VIEWMODEL_SUFFIX = "ViewModel"
"""Suffix of the names of the viewmodels, e.g. ``settingsViewModel``."""

_RECEIVER_PREFIX_REGEX = r"_? (?: core | global | all | g | printer | octoprint | oprint )? _?"
"""Regex matching what plugins may write before the name of a viewmodel, e.g. ``core`` in ``coreSettings``."""

_RECEIVER_SUFFIX_REGEX = r"(?: _? (?: view _? model | vm | view | model | state ) )?"
"""Regex matching what plugins may write after the name of a viewmodel, e.g. ``VM`` in ``settingsVM``."""

_OPTIONAL_CHAINING_REGEX = r"(?: \? \.? )?"
"""Regex matching the optional chaining operator that an expression may end with, e.g. in ``settings?.``."""

_CAMEL_CASE_WORD_RE = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")
"""Regex matching a word of a name written in camel case, e.g. ``printer`` and ``State`` in ``printerState``."""


@dataclass(frozen=True)
class ViewmodelReceivers:
    """How to recognize the expressions by which plugins reach a viewmodel.

    Attributes:
        additional_names (tuple[str, ...]): Other names the viewmodel is
            registered by, e.g. ``("gcodeFilesViewModel",)`` for ``filesViewModel``.
        namesakes (tuple[JSSymbol, ...]): Other viewmodels, and members of
            viewmodels, that plugins may write as they write the viewmodel, e.g.
            ``accessViewModel.users`` for ``usersViewModel``.

    """

    additional_names: tuple[str, ...] = ()
    namesakes: tuple[JSSymbol, ...] = ()


def _path_regex(names: Iterable[str]) -> str:
    r"""Return a regex matching a path of member names, e.g. ``\??\.users\??\.x`` for ``.users.x`` or ``?.users?.x``."""
    return "".join(rf"\??\.{re.escape(name)}" for name in names)


def _viewmodel_name_regex(names: Iterable[str]) -> str:
    """Return a regex matching the names of a viewmodel as plugins may write them.

    Args:
        names (Iterable[str]): Names the viewmodel is registered by, e.g.
            ``["printerStateViewModel"]``.

    Returns:
        str: PCRE extended-mode regex matching each of ``names``, e.g.
            ``printerState`` or ``printer_state`` for ``printerStateViewModel``.

    Examples:
        >>> _viewmodel_name_regex(["printerStateViewModel"])
        'printer _? state'
        >>> _viewmodel_name_regex(["filesViewModel", "gcodeFilesViewModel"])
        '(?: files | gcode _? files )'

    """
    short_names = [name.removesuffix(_VIEWMODEL_SUFFIX) for name in names]
    regexes = [
        " _? ".join(re.escape(word.lower()) for word in _CAMEL_CASE_WORD_RE.findall(short_name) or [short_name])
        for short_name in short_names
    ]
    return regexes[0] if len(regexes) == 1 else f"(?: {' | '.join(regexes)} )"


def stored_viewmodel_regex(names: Iterable[str]) -> str:
    """Return a regex matching the names under which plugins may store a viewmodel.

    Args:
        names (Iterable[str]): Names the viewmodel is registered by, e.g.
            ``["settingsViewModel"]``.

    Returns:
        str: PCRE extended-mode regex, to be used ignoring case, matching e.g.
            ``settings``, ``coreSettings`` or ``settingsVM`` for
            ``settingsViewModel``.

    Examples:
        >>> regex = re.compile(stored_viewmodel_regex(["settingsViewModel"]), re.IGNORECASE | re.VERBOSE)
        >>> [name for name in ("settings", "coreSettings", "settingsVM", "mySettings") if regex.fullmatch(name)]
        ['settings', 'coreSettings', 'settingsVM']

    """
    return f"{_RECEIVER_PREFIX_REGEX} {_viewmodel_name_regex(names)} {_RECEIVER_SUFFIX_REGEX}"


def viewmodel_receivers(symbol: JSSymbol, state: PipelineState) -> ViewmodelReceivers:
    """Collect how to recognize the expressions by which plugins reach the viewmodel of a symbol.

    Args:
        symbol (JSSymbol): A viewmodel, or a member of it.
        state (PipelineState): Shared pipeline state.

    Returns:
        ViewmodelReceivers: Receivers of the viewmodel of ``symbol``. Empty if
            ``symbol`` is not part of a viewmodel.

    """
    # Skip if the symbol is not part of a viewmodel
    if symbol.root_kind is not JSRootKind.VIEWMODEL:
        return ViewmodelReceivers()

    viewmodel_name = symbol.root
    analyses = state.js_analysis_results.values()

    # Get the other names of the viewmodel in any version
    additional_names = set()
    for analysis in analyses:
        if viewmodel_name in analysis.viewmodels:
            additional_names.update(analysis.viewmodels[viewmodel_name].additional_names)
    names = (viewmodel_name, *sorted(additional_names))

    # Build the regex of the names that plugins may write for the viewmodel
    written_name_re = re.compile(stored_viewmodel_regex(names), re.IGNORECASE | re.VERBOSE)

    # Get the names of the other viewmodels in any version
    other_names = set()
    for analysis in analyses:
        for name, viewmodel in analysis.viewmodels.items():
            other_names.update((name, *viewmodel.additional_names))
    other_names.difference_update(names)

    # Find the other viewmodels that plugins may write as the viewmodel, e.g. `printerState` for a `stateViewModel`
    namesakes = [
        JSSymbol(JSRootKind.VIEWMODEL, other_name)
        for other_name in other_names
        if written_name_re.fullmatch(other_name.removesuffix(_VIEWMODEL_SUFFIX))
    ]

    # Find the members of viewmodels that plugins may write as the viewmodel, e.g. `access.users` for `users`
    for defined in state.latest_js_analysis_result.symbols.values():
        member = defined.symbol
        if member.root_kind is not JSRootKind.VIEWMODEL or not written_name_re.fullmatch(member.path[-1]):
            continue

        # Skip the members that hold the viewmodel itself
        if defined.alias_of is not None and defined.alias_of.ref == viewmodel_name:
            continue

        namesakes.append(member)

    # Sort the namesakes by dotted name
    namesakes.sort(key=lambda namesake: namesake.ref)

    return ViewmodelReceivers(tuple(sorted(additional_names)), tuple(namesakes))


def viewmodel_receiver_regex(symbol: JSSymbol, receivers: ViewmodelReceivers) -> str:
    r"""Return a regex matching the receivers of a member of a viewmodel.

    Args:
        symbol (JSSymbol): Member of a viewmodel.
        receivers (ViewmodelReceivers): How to recognize the expressions that
            reach the viewmodel of ``symbol``.

    Returns:
        str: PCRE extended-mode regex matching the receivers of ``symbol``, e.g.
            ``self.settings`` for ``settingsViewModel.users``.

    Examples:
        >>> symbol = JSSymbol(JSRootKind.VIEWMODEL, "accessViewModel", ("users", "x"))
        >>> print(viewmodel_receiver_regex(symbol, ViewmodelReceivers()))
        (?isx)                                                               # i: ignore case, s: `.` also ...
        (?! (?: .* \. )? OctoPrint \??\. (?! coreui \??\. viewmodels \b ) )  # not a part of OctoPrint's ...
        ^ (?: .* \. )?                                                       # the object holding the ...
        _? (?: core | global | all | g | printer | octoprint | oprint )? _?  # an optional prefix, e.g. ...
        access                                                               # a name of the viewmodel, ...
        (?: _? (?: view _? model | vm | view | model | state ) )?            # an optional suffix, e.g. ...
        \??\.users                                                           # the path from the viewmodel ...
        (?: \? \.? )? $                                                      # an optional chaining ...

    """
    # Get the path from the viewmodel to the member's object, e.g. `.users` for `accessViewModel.users.x`
    path = _path_regex(symbol.path[:-1])

    # Start with the regex flags
    lines = [("(?isx)", "i: ignore case, s: `.` also matches newlines, x: ignore spaces and `#` comments")]

    # Rule out the parts of OctoPrint's JavaScript client, e.g. `OctoPrint.settings` for `settings`
    client_regex = r"(?! (?: .* \. )? OctoPrint \??\. (?! coreui \??\. viewmodels \b ) )"
    lines.append((client_regex, "not a part of OctoPrint's JavaScript client, except the viewmodels it holds"))

    # Rule out what plugins may write as the viewmodel, e.g. `access.users` for `users`
    if receivers.namesakes:
        end = f"{path} {_OPTIONAL_CHAINING_REGEX} $".strip()
        lines.append((rf"(?! (?: .* \. )? {_RECEIVER_PREFIX_REGEX} (?:", "not something else written alike:"))
        for index, namesake in enumerate(receivers.namesakes):
            name = _viewmodel_name_regex([namesake.root])
            written = f"{name} {_RECEIVER_SUFFIX_REGEX} {_path_regex(namesake.path)}".rstrip()
            lines.append((f"  {'|' if index else ' '} {written}", f"`{namesake.ref}`"))
        lines.append((f") {end} )", None))

    # Match any of the names of the viewmodel, e.g. `self.coreSettingsVM` for `settingsViewModel`
    names = (symbol.root, *receivers.additional_names)
    lines += [
        (r"^ (?: .* \. )?", "the object holding the viewmodel, if any, e.g. `self.`"),
        (_RECEIVER_PREFIX_REGEX, "an optional prefix, e.g. `coreSettings` for `settings`"),
        (_viewmodel_name_regex(names), "a name of the viewmodel, without its suffix"),
        (_RECEIVER_SUFFIX_REGEX, "an optional suffix, e.g. `ViewModel` or `VM`"),
    ]

    # Match the path to the member's object, if any
    if path:
        lines.append((path, "the path from the viewmodel to the member's object"))

    # Match the end of the expression
    lines.append((f"{_OPTIONAL_CHAINING_REGEX} $", "an optional chaining operator, e.g. in `settings?.`"))

    return verbose_regex(lines)
