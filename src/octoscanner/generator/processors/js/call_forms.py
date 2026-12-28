"""Helpers for the call forms of JavaScript functions."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.js.models import JSCallForm, JSTypedArgument


def typed_argument_phrase(argument: JSTypedArgument) -> str:
    """Describe an argument that a call form requires to have some types.

    Args:
        argument (JSTypedArgument): The argument.

    Returns:
        str: Phrase naming the types and the argument, to complete a sentence
            such as "passing ...".

    Examples:
        >>> from octoscanner.generator.analyzers.js.models import JSArgumentType, JSTypedArgument
        >>> typed_argument_phrase(JSTypedArgument(2, "permissions", (JSArgumentType.BOOLEAN,)))
        'a boolean as argument 3 (`permissions`)'
        >>> types = (JSArgumentType.ARRAY, JSArgumentType.OBJECT, JSArgumentType.STRING)
        >>> typed_argument_phrase(JSTypedArgument(0, None, types))
        'an array, an object or a string as argument 1'

    """
    types = [f"{'an' if type_name[0] in 'aeiou' else 'a'} {type_name}" for type_name in argument.types]
    listed = types[0] if len(types) == 1 else f"{', '.join(types[:-1])} or {types[-1]}"
    name = f" (`{argument.name}`)" if argument.name else ""
    return f"{listed} as argument {argument.position + 1}{name}"


def argument_count_phrase(form: JSCallForm) -> str:
    """Describe the number of arguments that a call form requires.

    Args:
        form (JSCallForm): The call form.

    Returns:
        str: Phrase giving the number of arguments, to complete a sentence such
            as "passing ...".

    Examples:
        >>> from octoscanner.generator.analyzers.js.models import JSCallForm
        >>> argument_count_phrase(JSCallForm(min_arguments=2)), argument_count_phrase(JSCallForm(min_arguments=1))
        ('more than 1 argument', 'arguments')
        >>> argument_count_phrase(JSCallForm(min_arguments=2, max_arguments=2))
        '2 arguments'

    """
    lowest, highest = form.min_arguments, form.max_arguments
    if highest is None:
        return "arguments" if lowest <= 1 else f"more than {lowest - 1} argument{'' if lowest == 2 else 's'}"
    if lowest == highest:
        return f"{highest} argument{'' if highest == 1 else 's'}"
    if lowest == 0:
        return f"at most {highest} argument{'' if highest == 1 else 's'}"
    return f"{lowest} to {highest} arguments"
