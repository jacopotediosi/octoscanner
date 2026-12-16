"""Processors for generating Semgrep rules from analysis results.

Processors run after analyzers in the generator pipeline, transforming
analysis data (e.g., class hierarchy, deprecation markers) into Semgrep
rule definitions.
"""

from octoscanner.generator.pipeline_step import PipelineStep

from .ignored_refs import IgnoredRefsProcessor
from .normalization import NormalizationProcessor
from .python.compatibility.processor import PythonCompatibilityProcessor
from .python.control_properties.processor import PythonControlPropertiesProcessor
from .python.hooks.processor import PythonHooksProcessor
from .python.settings.processor import PythonSettingsProcessor
from .python.signatures.processor import PythonSignaturesProcessor
from .python.symbols.processor import PythonSymbolsBreakingProcessor, PythonSymbolsDeprecationProcessor

PROCESSORS: list[PipelineStep] = [
    PythonSymbolsDeprecationProcessor(),
    PythonSymbolsBreakingProcessor(),
    PythonSignaturesProcessor(),
    PythonSettingsProcessor(),
    PythonCompatibilityProcessor(),
    PythonControlPropertiesProcessor(),
    PythonHooksProcessor(),
    IgnoredRefsProcessor(),
    NormalizationProcessor(),
]
"""Pipeline processors, in the order they must run."""

__all__ = ["PROCESSORS"]
