"""Processors for generating Semgrep rules from analysis results.

Processors run after analyzers in the generator pipeline, transforming
analysis data (e.g., class hierarchy, deprecation markers) into Semgrep
rule definitions.
"""

from .base import Processor
from .ignored_refs import IgnoredRefsProcessor
from .python_compatibility import PythonCompatibilityProcessor
from .python_control_properties import PythonControlPropertiesProcessor
from .python_deprecation import PythonDeprecationProcessor
from .python_hooks import PythonHooksRemovalProcessor
from .python_normalization import PythonNormalizationProcessor
from .python_removal import PythonRemovalProcessor
from .python_settings import PythonSettingsRemovalProcessor
from .python_signature_change import PythonSignatureChangeProcessor

PROCESSORS: list[Processor] = [
    PythonDeprecationProcessor(),
    PythonRemovalProcessor(),
    PythonSignatureChangeProcessor(),
    PythonSettingsRemovalProcessor(),
    PythonCompatibilityProcessor(),
    PythonControlPropertiesProcessor(),
    PythonHooksRemovalProcessor(),
    IgnoredRefsProcessor(),
    PythonNormalizationProcessor(),
]
"""Pipeline processors, in the order they must run."""

__all__ = ["PROCESSORS"]
