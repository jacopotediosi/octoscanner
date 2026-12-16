"""Refs of the members that signature breakages are about."""

from __future__ import annotations

from typing import TYPE_CHECKING

from octoscanner.generator.analyzers.python.griffe_utils import resolve_griffe_object

if TYPE_CHECKING:
    import griffe


def member_from_ref(module: griffe.Module, ref: str) -> griffe.Object | None:
    """Return the member a ref points to in a Griffe module.

    A class stands for its constructor, since code calls a constructor as
    ``ClassName(...)``.

    Args:
        module (griffe.Module): Griffe module to look ``ref`` up in.
        ref (str): FQN of a member, or of a class for its constructor.

    Returns:
        griffe.Object | None: Member at ``ref``, with aliases resolved, or the
            ``__init__`` method of the class at ``ref``, or ``None`` when
            ``module`` has no such member.

    """
    member = resolve_griffe_object(module, ref)
    if member is not None and member.is_class:
        return resolve_griffe_object(member, "__init__")
    return member
