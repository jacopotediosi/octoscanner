"""Extract the settings paths that the compatibility overlays of an OctoPrint source tree keep reachable."""

from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from .ast_utils import call_argument, parse_python_file, string_value

if TYPE_CHECKING:
    from pathlib import Path


def extract_compat_settings_paths(source_dir: Path) -> dict[tuple[str, ...], str]:
    """Extract settings paths covered by a deprecated compatibility overlay.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        dict[tuple[str, ...], str]: Mapping from covered settings path to its
            deprecation message. Paths whose last segment is ``"*"`` are wildcard
            prefixes (any descendant is considered covered).

    Raises:
        ValueError: If a compat overlay cannot be resolved. This signals
            that OctoPrint has changed the shape of its compatibility
            overlays and the extractor needs an update.

    Examples:
        >>> compat = extract_compat_settings_paths(Path("octoprint_src/2.0.0"))
        >>> ("serial", "port") in compat
        True

    """
    init_file = source_dir / "src" / "octoprint" / "__init__.py"
    if not init_file.is_file():
        msg = f"OctoPrint __init__.py not found at {init_file}"
        raise ValueError(msg)

    tree = parse_python_file(init_file)

    result = {}

    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef):
            continue

        for call in ast.walk(function):
            if not isinstance(call, ast.Call):
                continue

            if not (isinstance(call.func, ast.Attribute) and call.func.attr == "add_overlay"):
                continue
            if not call.args:
                continue

            deprecated = call_argument(call, None, "deprecated")
            if deprecated is None:
                continue
            deprecation_message = string_value(deprecated)
            if deprecation_message is None:
                msg = (
                    f"Compat overlay at {init_file}:{call.lineno} has a non-literal `deprecated` argument. "
                    "Manual intervention required."
                )
                raise ValueError(msg)

            covered = _walk_compat_overlay_dict(call.args[0], (), function, source_dir)
            normalized_message = " ".join(deprecation_message.split())
            result.update(dict.fromkeys(covered, normalized_message))

    return result


def _walk_compat_overlay_dict(
    node: ast.expr,
    path: tuple[str, ...],
    function: ast.FunctionDef,
    source_dir: Path,
) -> set[tuple[str, ...]]:
    r"""Walk a compat overlay AST expression, returning the set of compat-covered paths.

    Args:
        node (ast.expr): The overlay expression to walk.
        path (tuple[str, ...]): Settings path of ``node``, prefixed to every returned path.
        function (ast.FunctionDef): The enclosing function.
        source_dir (Path): OctoPrint source directory.

    Returns:
        set[tuple[str, ...]]: Set of covered paths. Paths whose last segment
            is ``"*"`` are wildcard prefixes (any descendant is considered covered).

    Raises:
        ValueError: If the compat overlay cannot be resolved.

    Examples:
        >>> tree = ast.parse('def f():\n    settings.add_overlay({"serial": {"port": None}})')
        >>> function = tree.body[0]
        >>> call = function.body[0].value
        >>> _walk_compat_overlay_dict(call.args[0], (), function, Path("."))
        {('serial', 'port')}

    """
    # Expression is a var, resolve its value (union of all assignments + .update() calls)
    if isinstance(node, ast.Name):
        assigned_values = _collect_var_assignments(function, node.id)
        if not assigned_values:
            msg = (
                f"Compat overlay references undefined variable `{node.id}` for path "
                f"{'.'.join(path) or '<root>'}. Manual intervention required."
            )
            raise ValueError(msg)
        result = set()
        for assigned_value in assigned_values:
            result.update(_walk_compat_overlay_dict(assigned_value, path, function, source_dir))
        return result

    # Expression is a dict
    if isinstance(node, ast.Dict):
        # Empty dict - treat as prefix wildcard
        if not node.keys:
            return {(*path, "*")}

        result = set()
        for key_node, value_node in zip(node.keys, node.values, strict=True):
            key = string_value(key_node)
            if key is None:
                msg = (
                    f"Compat overlay has non-string-literal key under "
                    f"{'.'.join(path) or '<root>'}. Manual intervention required."
                )
                raise ValueError(msg)
            sub_path = (*path, key)

            # Nested dict / variable / known dynamic call -> recurse
            if isinstance(value_node, (ast.Dict, ast.Name)) or (
                isinstance(value_node, ast.Call)
                and isinstance(value_node.func, ast.Attribute)
                and value_node.func.attr in ("dict", "model_dump")
            ):
                result.update(_walk_compat_overlay_dict(value_node, sub_path, function, source_dir))
            else:
                # Leaf value (any other expression) -> the path itself is covered
                result.add(sub_path)
        return result

    # Special-case for the `webcam` key, resolve the WebcamCompatibility fields
    if (
        path == ("webcam",)
        and isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("dict", "model_dump")
        and isinstance(node.func.value, ast.Attribute)
        and node.func.value.attr == "compat"
    ):
        return {(*path, field) for field in _webcam_compatibility_fields(source_dir)}

    msg = (
        f"Compat overlay contains unsupported expression `{ast.dump(node)}` under "
        f"{'.'.join(path) or '<root>'}. Manual intervention required."
    )
    raise ValueError(msg)


def _collect_var_assignments(function: ast.FunctionDef, name: str) -> list[ast.expr]:
    r"""Collect every value assigned (or merged via ``.update()``) into ``name`` inside ``function``.

    Args:
        function (ast.FunctionDef): Function to scan.
        name (str): The name of the variable whose values to collect.

    Returns:
        list[ast.expr]: The right-hand-side expressions, in source order.

    Examples:
        >>> tree = ast.parse('def f():\n    overlay = {"a": 1}\n    overlay.update({"b": 2})')
        >>> function = tree.body[0]
        >>> [type(e).__name__ for e in _collect_var_assignments(function, "overlay")]
        ['Dict', 'Dict']

    """
    assigned_values = []
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and target.id == name:
                assigned_values.append(node.value)
        elif (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and node.value.func.attr == "update"
            and isinstance(node.value.func.value, ast.Name)
            and node.value.func.value.id == name
            and node.value.args
        ):
            assigned_values.append(node.value.args[0])
    return assigned_values


def _webcam_compatibility_fields(source_dir: Path) -> list[str]:
    """Return the field names of the ``WebcamCompatibility`` Pydantic model.

    Args:
        source_dir (Path): OctoPrint source directory.

    Returns:
        list[str]: The annotated field names of the ``WebcamCompatibility``
            class, in source order.

    Raises:
        ValueError: If the schema file or the class cannot be found, or the
            class has no annotated fields.

    Examples:
        >>> fields = _webcam_compatibility_fields(Path("octoprint_src/1.11.7"))
        >>> "stream" in fields
        True

    """
    schema_file = source_dir / "src" / "octoprint" / "schema" / "webcam" / "__init__.py"
    if not schema_file.is_file():
        msg = f"Expected `WebcamCompatibility` at {schema_file} but file is missing. Manual intervention required."
        raise ValueError(msg)

    tree = parse_python_file(schema_file)
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "WebcamCompatibility":
            fields = [
                stmt.target.id
                for stmt in node.body
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
            ]
            if not fields:
                msg = f"`WebcamCompatibility` in {schema_file} has no annotated fields. Manual intervention required."
                raise ValueError(msg)
            return fields

    msg = f"`WebcamCompatibility` class not found in {schema_file}. Manual intervention required."
    raise ValueError(msg)
