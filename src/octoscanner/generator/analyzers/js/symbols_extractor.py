"""Extract the symbols that OctoPrint's JavaScript code defines."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .models import JSDefinedSymbol, JSSymbol

if TYPE_CHECKING:
    from .interpreter import SymbolDefinition


def extract_symbols(definitions: list[SymbolDefinition]) -> dict[str, JSDefinedSymbol]:
    """Extract the symbols that an OctoPrint version defines, i.e. those that its code gives a value to.

    Args:
        definitions (list[SymbolDefinition]): Definitions of the symbols, i.e.
            the code giving each of them a value.

    Returns:
        dict[str, JSDefinedSymbol]: Symbols defined, by dotted name.

    Examples:
        >>> from octoscanner.generator.analyzers.js.interpreter import Interpreter
        >>> from octoscanner.generator.analyzers.js.registrations_extractor import extract_registrations
        >>> from octoscanner.generator.analyzers.js.tree_sitter_utils import parse_js
        >>> source = '''
        ...     function FooViewModel(parameters) {
        ...         this.settings = parameters[0];
        ...         this.refresh = function () {};
        ...     }
        ...     OCTOPRINT_VIEWMODELS.push({
        ...         construct: FooViewModel,
        ...         name: "fooViewModel",
        ...         dependencies: ["settingsViewModel"]
        ...     });
        ... '''
        >>> trees = {"foo.js": parse_js(source)}
        >>> symbols = extract_symbols(Interpreter(trees, extract_registrations(trees)).run())
        >>> sorted(symbols)
        ['fooViewModel.refresh', 'fooViewModel.settings']

    """
    symbols = {}

    # Group the definitions by symbol
    definitions_by_symbol: dict[JSSymbol, list[SymbolDefinition]] = {}
    for definition in definitions:
        definitions_by_symbol.setdefault(definition.symbol, []).append(definition)

    # Go through the definitions of each symbol
    for symbol, symbol_definitions in definitions_by_symbol.items():
        # Get the symbol it is an alias of, if any
        values = [definition.value for definition in symbol_definitions]
        targets = {value for value in values if isinstance(value, JSSymbol)}
        alias_of = targets.pop() if len(targets) == 1 and all(isinstance(value, JSSymbol) for value in values) else None

        # Get the file of its first definition
        file_path = symbol_definitions[0].file_path

        # Add the symbol, by its dotted name
        symbols[symbol.ref] = JSDefinedSymbol(symbol, alias_of, file_path)

    return symbols
