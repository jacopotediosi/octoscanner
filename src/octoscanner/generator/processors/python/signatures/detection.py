"""Find the signature breakages between two OctoPrint versions."""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING

import griffe

from octoscanner.generator.analyzers.python.griffe_utils import (
    griffe_class_name,
    griffe_module_path,
    has_reliable_definition,
)
from octoscanner.generator.processors.python.models import PythonSignatureBreakage, PythonSignatureBreakageKind

from .breakages import call_breakages
from .refs import member_from_ref

if TYPE_CHECKING:
    from octoscanner.generator.analyzers.python.models import PythonAnalysisResult


def _holds_value(attribute: griffe.Attribute) -> bool:
    """Return whether reading an attribute provably gives a value rather than a method.

    Args:
        attribute (griffe.Attribute): Griffe attribute.

    Returns:
        bool: Whether reading ``attribute`` provably gives a value rather than a
            method.

    """
    return "property" in attribute.labels or isinstance(
        attribute.value,
        str | griffe.ExprDict | griffe.ExprList | griffe.ExprSet | griffe.ExprTuple,
    )


def find_signature_breakages(
    v_new: str,
    old_analysis: PythonAnalysisResult,
    new_analysis: PythonAnalysisResult,
) -> list[PythonSignatureBreakage]:
    """Detect the breakages caused by the signature changes between two OctoPrint versions.

    Args:
        v_new (str): The newer OctoPrint version string.
        old_analysis (PythonAnalysisResult): Analysis result of the older OctoPrint version.
        new_analysis (PythonAnalysisResult): Analysis result of the newer OctoPrint version.

    Returns:
        list[PythonSignatureBreakage]: The ways calls and accesses written against the
            older OctoPrint version break against the newer one.

    """
    breakages = []

    # Take the properties of the newer version returning a callable shim
    new_property_shims = new_analysis.callable_property_shims

    # Walk the modules and classes of the older version, starting from its root module
    parents: list[griffe.Object] = [old_analysis.griffe_module]
    while parents:
        parent = parents.pop()
        for old_member in parent.members.values():
            # Rule out aliases, checked where defined, and private members other than the constructor `__init__`
            if isinstance(old_member, griffe.Alias) or (
                old_member.name.startswith("_") and old_member.name != "__init__"
            ):
                continue

            # Walk into modules and classes
            if old_member.is_module or old_member.is_class:
                parents.append(old_member)
                continue

            # Rule out members the newer version lacks, or whose definition may not match the member at run time
            new_member = member_from_ref(new_analysis.griffe_module, old_member.path)
            if new_member is None or not (has_reliable_definition(old_member) and has_reliable_definition(new_member)):
                continue

            # Build the breakage factory for the member
            class_name = griffe_class_name(old_member)
            module_path = griffe_module_path(old_member)
            make_breakage = partial(
                PythonSignatureBreakage,
                name=old_member.name,
                since=v_new,
                class_name=class_name,
                module_path=module_path,
            )

            # Add the breakages of the member, depending on what it is in each version
            match old_member, new_member:
                # Add the call breakages of a member that is still a function
                case griffe.Function(), griffe.Function():
                    breakages.extend(call_breakages(old_member, new_member, make_breakage))

                # Add the breakage of a function that became a property without a callable shim
                case griffe.Function(), _ if (
                    "property" in new_member.labels
                    and (module_path, class_name, old_member.name) not in new_property_shims
                ):
                    breakages.append(make_breakage(kind=PythonSignatureBreakageKind.CALL_FORM_REMOVED))

                # Add the breakage of a property or value attribute that became a function
                case griffe.Attribute(), griffe.Function() if _holds_value(old_member):
                    breakages.append(make_breakage(kind=PythonSignatureBreakageKind.VALUE_FORM_REMOVED))

    # Add the breakages of the properties that stopped returning a callable shim
    breakages.extend(_find_removed_call_forms(v_new, old_analysis.callable_property_shims, new_property_shims))

    # Report breakages
    return breakages


def _find_removed_call_forms(
    v_new: str,
    old_property_shims: set[tuple[str, str, str]],
    new_property_shims: set[tuple[str, str, str]],
) -> list[PythonSignatureBreakage]:
    """Detect properties that stopped being callable between OctoPrint versions, because their callable shim is gone.

    Args:
        v_new (str): The newer OctoPrint version string.
        old_property_shims (set[tuple[str, str, str]]): Properties of the older
            version returning a callable shim, as ``(module_path, class_name, name)``
            triples.
        new_property_shims (set[tuple[str, str, str]]): Properties of the newer
            version returning a callable shim, as ``(module_path, class_name, name)``
            triples.

    Returns:
        list[PythonSignatureBreakage]: One breakage per property whose callable shim is
            gone.

    """
    return [
        PythonSignatureBreakage(
            name=name,
            kind=PythonSignatureBreakageKind.CALL_FORM_REMOVED,
            since=v_new,
            class_name=class_name,
            module_path=module_path,
        )
        for module_path, class_name, name in old_property_shims - new_property_shims
    ]
