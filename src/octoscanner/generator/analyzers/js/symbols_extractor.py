"""Extract the symbols that OctoPrint's JavaScript code defines."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .abstract_values import Closure
from .models import OCTOPRINT_CLIENT, OCTOPRINT_CLIENT_CLASS_SYMBOL, JSDefinedSymbol, JSRootKind, JSSymbol
from .signatures_extractor import function_signature

if TYPE_CHECKING:
    from collections.abc import Container

    from .interpreter import Interpreter, SymbolDefinition
    from .registrations_extractor import Registrations


def is_member_possibly_defined(
    ref: str,
    symbols: Container[str],
    symbols_with_unknown_members: Container[str],
) -> bool:
    """Return whether a member may be defined, given the symbols that are defined.

    Args:
        ref (str): Dotted name of the member, e.g. ``"OctoPrint.printer.initSd"``.
        symbols (Container[str]): Dotted names of the symbols defined.
        symbols_with_unknown_members (Container[str]): Dotted names of the
            symbols that may have members other than the defined ones.

    Returns:
        bool: Whether ``ref`` is among ``symbols``, or belongs to one of
            ``symbols_with_unknown_members``.

    Examples:
        >>> is_member_possibly_defined("a.b.c", {"a.b"}, {"a.b"}), is_member_possibly_defined("a.c", {"a.b"}, {"a.b"})
        (True, False)

    """
    names = ref.split(".")
    owners = (".".join(names[:length]) for length in range(1, len(names)))
    return ref in symbols or any(owner in symbols_with_unknown_members for owner in owners)


def extract_symbols(
    definitions: list[SymbolDefinition],
    interpreter: Interpreter,
    registrations: Registrations,
) -> tuple[dict[str, JSDefinedSymbol], frozenset[str]]:
    """Extract the symbols that an OctoPrint version defines, i.e. those that its code gives a value to.

    Args:
        definitions (list[SymbolDefinition]): Definitions of the symbols, i.e.
            the code giving each of them a value.
        interpreter (Interpreter): Interpreter that ran the JavaScript files.
        registrations (Registrations): Client components and viewmodels that the
            files register.

    Returns:
        tuple[dict[str, JSDefinedSymbol], frozenset[str]]: Symbols defined, by
            dotted name, and dotted names of the symbols that may have members
            other than the defined ones.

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
        >>> registrations = extract_registrations(trees)
        >>> interpreter = Interpreter(trees, registrations)
        >>> symbols, symbols_with_unknown_members = extract_symbols(interpreter.run(), interpreter, registrations)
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

        # Get its signature, if it is a function
        signatures = {function_signature(value.node) for value in values if isinstance(value, Closure)}
        is_function = all(isinstance(value, Closure) for value in values)
        signature = signatures.pop() if is_function and len(signatures) == 1 else None

        # Check if it is an observable that can be written
        writable = {definition.is_writable for definition in symbol_definitions}
        is_writable = writable.pop() if len(writable) == 1 else None

        # Get the file of its first definition
        file_path = symbol_definitions[0].file_path

        # Add the symbol, by its dotted name
        symbols[symbol.ref] = JSDefinedSymbol(symbol, signature, alias_of, is_writable, file_path)

    # Find the symbols that may have other members, among the defined ones and those that plugins start from
    viewmodels = [JSSymbol(JSRootKind.VIEWMODEL, viewmodel.name) for viewmodel in registrations.viewmodels.values()]
    owners = [OCTOPRINT_CLIENT, OCTOPRINT_CLIENT_CLASS_SYMBOL, *viewmodels, *definitions_by_symbol]
    symbols_with_unknown_members = frozenset(owner.ref for owner in owners if interpreter.has_unknown_members(owner))

    # Drop the symbols that are only another name of a member with no definition, as they have no value either
    while True:
        undefined = [
            ref
            for ref, defined in symbols.items()
            if defined.alias_of is not None
            and defined.alias_of.path
            and not is_member_possibly_defined(defined.alias_of.ref, symbols, symbols_with_unknown_members)
        ]
        if not undefined:
            break
        for ref in undefined:
            del symbols[ref]

    return symbols, symbols_with_unknown_members
