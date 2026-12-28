"""Changes between OctoPrint versions that break plugin JavaScript code."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.js.models import JSSymbol


@dataclass(frozen=True)
class JSRemoval:
    """A symbol removed between two OctoPrint versions.

    Attributes:
        symbol (JSSymbol): Removed symbol.
        since (str): OctoPrint version where the symbol was removed (e.g. ``"2.0.0"``).

    """

    symbol: JSSymbol
    since: str
