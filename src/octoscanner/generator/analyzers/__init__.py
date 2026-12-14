"""Analyzers for extracting information from OctoPrint source code.

Analyzers run first in the generator pipeline, producing analysis results
(e.g., class hierarchy) that processors then use to generate Semgrep rules.
"""

from .base import Analyzer
from .python import PythonAnalyzer

ANALYZERS: list[Analyzer] = [
    PythonAnalyzer(),
]
"""Pipeline analyzers, in the order they must run."""

__all__ = ["ANALYZERS"]
