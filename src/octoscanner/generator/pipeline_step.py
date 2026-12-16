"""Base class for the steps of the generator pipeline."""

from __future__ import annotations

import abc
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .pipeline_state import PipelineState


class PipelineStep(abc.ABC):
    """Abstract base class for a pipeline step, e.g. an analyzer or a processor.

    Attributes:
        title (str): Human-readable step title.

    """

    title: str

    @abc.abstractmethod
    def run(self, state: PipelineState) -> list[str]:
        """Run the step and return log lines.

        Args:
            state (PipelineState): Shared pipeline state.

        Returns:
            list[str]: Log lines describing what the step did.

        """
        ...
