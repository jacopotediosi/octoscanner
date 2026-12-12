"""Regex helpers for building Semgrep rules."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence


def verbose_regex(lines: Sequence[tuple[str, str | None]]) -> str:
    """Join regex lines into a PCRE extended-mode regex, with their comments aligned.

    Args:
        lines (Sequence[tuple[str, str | None]]): ``(code, comment)`` pairs, one per
            line; ``comment`` is ``None`` for lines without one.

    Returns:
        str: Multi-line PCRE extended-mode regex made of ``lines``, with the
            comments aligned.

    Examples:
        >>> print(verbose_regex([("(?x)", "x: ignore spaces"), ("a+", "one or more `a`"), ("b", None)]))
        (?x)  # x: ignore spaces
        a+    # one or more `a`
        b

    """
    width = max(len(code) for code, _ in lines) + 2
    return "\n".join(f"{code:<{width}}# {comment}" if comment else code for code, comment in lines)


def integers_up_to_regex(n: int) -> str:
    """Return a regex matching the non-negative integers up to ``n``.

    Args:
        n (int): Largest integer to match.

    Returns:
        str: Regex matching the integers from 0 to ``n``.

    Examples:
        >>> integers_up_to_regex(6)
        '[0-6]'
        >>> integers_up_to_regex(11)
        '(?:[0-9]|10|11)'

    """
    if len(str(n)) == 1:
        return f"[0-{n}]" if n else "0"
    return f"(?:[0-9]|{'|'.join(str(i) for i in range(10, n + 1))})"
