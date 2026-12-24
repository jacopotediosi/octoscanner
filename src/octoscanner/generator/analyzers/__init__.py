"""Analyzers for extracting information from OctoPrint source code.

Analyzers run first in the generator pipeline, producing analysis results
(e.g., class hierarchy) that processors then use to generate Semgrep rules.
"""

from octoscanner.generator.pipeline_step import PipelineStep

from .js import JSAnalyzer
from .python import PythonAnalyzer

ANALYZERS: list[PipelineStep] = [
    PythonAnalyzer(),
    JSAnalyzer(),
]
"""Pipeline analyzers, in the order they must run."""

__all__ = ["ANALYZERS"]
