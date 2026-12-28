"""Extract the callbacks that OctoPrint's JavaScript code calls on the viewmodels."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .deprecations_extractor import DEPRECATION_MESSAGE_RE
from .models import JSMentionedNames
from .tree_sitter_utils import (
    call_arguments,
    callee_path,
    computed_string_prefix,
    is_name,
    node_text,
    string_value,
    walk,
)

if TYPE_CHECKING:
    from tree_sitter import Node

_DISPATCH_FUNCTIONS = {"callViewModel": 1, "callViewModelIf": 1, "callViewModels": 1, "callViewModelsIf": 1}
"""Position of the name of the callback among the arguments of each function that calls a callback on viewmodels."""

_NAME_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
"""Regex matching the strings that can be the name of a member, e.g. ``onStartup``."""


def extract_callbacks(trees: dict[str, Node]) -> dict[str, str | None]:
    """Extract the callbacks that some JavaScript files call on the viewmodels.

    Args:
        trees (dict[str, Node]): Syntax tree of each JavaScript file, by path.

    Returns:
        dict[str, str | None]: Callbacks called by a name spelled out in the
            code, e.g. ``"onStartup"``, each mapped to the deprecation message
            that the code has for it, if any.

    """
    callbacks: dict[str, str | None] = {}

    for tree in trees.values():
        for node in walk(tree):
            # Get the name that a call passes to a function calling callbacks, e.g. `callViewModels(all, "onStartup")`
            function = (callee_path(node) or [""])[-1] if node.type == "call_expression" else ""
            position = _DISPATCH_FUNCTIONS.get(function)
            arguments = call_arguments(node) if position is not None else []
            name = string_value(arguments[position]) if position is not None and position < len(arguments) else None
            if name is None:
                continue

            # Keep the deprecation message that the call has for the callback, if any, e.g. in a warning it logs
            texts = (string_value(text) for argument in arguments for text in walk(argument))
            messages = [text for text in texts if text is not None and DEPRECATION_MESSAGE_RE.search(text)]
            callbacks[name] = messages[0] if messages else callbacks.get(name)

    return callbacks


def extract_mentioned_names(trees: dict[str, Node]) -> JSMentionedNames:
    """Extract the names that appear in some JavaScript files.

    Args:
        trees (dict[str, Node]): Syntax tree of each JavaScript file, by path.

    Returns:
        JSMentionedNames: Names that the files spell out, and texts that the
            names they compute start with.

    """
    spelled_out = set()
    computed_prefixes = set()
    for tree in trees.values():
        for node in walk(tree):
            # Add the name that the node spells out, as an identifier, as a property or as a string
            name = node_text(node) if is_name(node) else string_value(node)
            if name is not None and _NAME_RE.match(name):
                spelled_out.add(name)

            # Add the text that a computed name starts with, e.g. `onEvent` for `"onEvent" + type`
            prefix = computed_string_prefix(node)
            if prefix is not None and _NAME_RE.match(prefix):
                computed_prefixes.add(prefix)

    return JSMentionedNames(frozenset(spelled_out), frozenset(computed_prefixes))
