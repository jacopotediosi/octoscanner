"""Base class for the steps of the generator pipeline."""

from __future__ import annotations

import abc
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rich.console import RenderableType

    from .pipeline_state import PipelineState


class PipelineStep(abc.ABC):
    """Abstract base class for a pipeline step, e.g. an analyzer or a processor.

    Attributes:
        title (str): Human-readable step title, e.g. ``"Python analyzer"``.

    """

    title: str

    @abc.abstractmethod
    def run(self, state: PipelineState) -> list[RenderableType]:
        """Run the step and describe what it did.

        Args:
            state (PipelineState): Shared pipeline state.

        Returns:
            list[RenderableType]: Tables and texts describing what the step did,
                in the order to print them.

        """
        ...
