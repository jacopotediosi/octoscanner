"""Processors for generating Semgrep rules from analysis results.

Processors run after analyzers in the generator pipeline, transforming
analysis data (e.g., class hierarchy, deprecation markers) into Semgrep
rule definitions, then filtering and normalizing the rules as a whole.
"""

from octoscanner.generator.pipeline_step import PipelineStep

from .ignored_refs import IgnoredRefsProcessor
from .js.callbacks.processor import JSCallbacksProcessor
from .js.signatures.processor import JSSignaturesProcessor
from .js.symbols.processor import JSSymbolsBreakingProcessor, JSSymbolsDeprecationProcessor
from .normalization import NormalizationProcessor
from .python.compatibility.processor import PythonCompatibilityProcessor
from .python.control_properties.processor import PythonControlPropertiesProcessor
from .python.hooks.processor import PythonHooksProcessor
from .python.settings.processor import PythonSettingsProcessor
from .python.signatures.processor import PythonSignaturesProcessor
from .python.symbols.processor import PythonSymbolsBreakingProcessor, PythonSymbolsDeprecationProcessor

GENERATION_PROCESSORS: list[PipelineStep] = [
    PythonSymbolsDeprecationProcessor(),
    PythonSymbolsBreakingProcessor(),
    PythonSignaturesProcessor(),
    PythonSettingsProcessor(),
    PythonCompatibilityProcessor(),
    PythonControlPropertiesProcessor(),
    PythonHooksProcessor(),
    JSSymbolsDeprecationProcessor(),
    JSSymbolsBreakingProcessor(),
    JSSignaturesProcessor(),
    JSCallbacksProcessor(),
]
"""Processors that generate the rules, in the order they must run."""

FILTERING_PROCESSORS: list[PipelineStep] = [
    IgnoredRefsProcessor(),
]
"""Processors that filter the rules, in the order they must run."""

NORMALIZATION_PROCESSORS: list[PipelineStep] = [
    NormalizationProcessor(),
]
"""Processors that normalize the rules, in the order they must run."""

__all__ = ["FILTERING_PROCESSORS", "GENERATION_PROCESSORS", "NORMALIZATION_PROCESSORS"]
