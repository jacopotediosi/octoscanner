"""Map OctoPrint classes to the expressions plugins may use to access them.

A Semgrep rule for a method like ``PrinterInterface.getApiKey`` needs to
match every way a plugin might reference it. Since Semgrep has no type
inference, it cannot know that ``self._printer`` is a ``PrinterInterface``,
so the rule must list the expressions explicitly, with patterns like::

    self._printer.getApiKey    # injected attribute
    printer.getApiKey          # common local name
    PrinterInterface.getApiKey # direct class reference

This module builds that mapping. For each OctoPrint class it collects
expressions from three sources:

1. ``_CLASS_TO_MIXIN_ATTR`` - maps each class to the ``self._xxx``
   attribute that ``PluginMixin.__init__`` injects
   (e.g. ``PrinterInterface`` -> ``_printer``).
2. ``_EXTRA_RECEIVERS`` - additional expressions plugins commonly use
   beyond the injected attribute (e.g. ``settings()`` for ``Settings``).
3. ``class_hierarchy`` - inheritance links, so a subclass inherits the
   receivers of its parent.
"""

from __future__ import annotations

_CLASS_TO_MIXIN_ATTR = {
    "Printer": "_printer",
    "PrinterInterface": "_printer",
    "PrinterMixin": "_printer",
    "PrinterProfileManager": "_printer_profile_manager",
    "FileManager": "_file_manager",
    "SlicingManager": "_slicing_manager",
    "EventManager": "_event_bus",
    "PluginManager": "_plugin_manager",
    "LifecycleManager": "_plugin_lifecycle_manager",
    "UserManager": "_user_manager",
    "ConnectivityChecker": "_connectivity_checker",
    "AnalysisQueue": "_analysis_queue",
    "SessionManager": "_app_session_manager",
    "PluginSettings": "_settings",
    "PluginInfo": "_plugin_info",
    "GroupManager": "_group_manager",
    "PreemptiveCache": "_preemptive_cache",
    "EnvironmentDetector": "_environment_detector",
    "SystemCommandManager": "_system_commands",
}
"""Maps each OctoPrint class to the ``self._xxx`` attribute that
``PluginMixin.__init__`` injects into plugins. For example, every plugin
receives ``self._printer`` as a ``PrinterInterface`` instance. Multiple
classes may share the same variable (e.g. ``PrinterInterface`` and
``PrinterMixin`` both map to ``_printer``)."""


_EXTRA_RECEIVERS = {
    "User": ["current_user", "user"],
    "SessionUser": ["current_user", "user"],
    "AnonymousUser": ["current_user"],
    "ApiUser": ["current_user"],
    "UserManager": ["userManager"],
    "GroupManager": ["groupManager"],
    "PluginManager": ["pluginManager", "plugin_manager()"],
    "PrinterProfileManager": ["printerProfileManager"],
    "PrinterInterface": ["printer", "_printer._comm._callback"],
    "PrinterMixin": ["_printer._comm._callback"],
    "PluginInfo": ["plugin_info", "plugin"],
    "Settings": ["settings()"],
    "StorageInterface": ["_file_manager._storage(...)", "_file_manager._storage_managers[...]"],
}
"""Additional expressions plugins commonly use beyond the injected
``self._xxx`` attributes - function parameters, local variables, and
OctoPrint's own public functions. For example, ``settings()`` is a function call
that returns a ``Settings`` instance, so Semgrep can match
``settings().get(...)`` as a literal pattern."""


def format_plugin_self_hint(class_name: str | None, member_name: str | None) -> str:
    """Format the plugin-side ``self._xxx.member`` hint for a class member.

    Returns a parenthesized hint like
    ``"(commonly accessed by plugins as `self._printer.fake_ack`)"`` when
    ``class_name`` is a well-known OctoPrint class injected into plugins and
    ``member_name`` is provided; otherwise returns an empty string.

    Args:
        class_name (str | None): Enclosing class name, or ``None`` for symbols
            not defined in a class.
        member_name (str | None): Member name (without class prefix), or ``None``.

    Returns:
        str: The hint fragment, or an empty string.

    Examples:
        >>> format_plugin_self_hint("PrinterInterface", "fake_ack")
        '(commonly accessed by plugins as `self._printer.fake_ack`)'
        >>> format_plugin_self_hint("SomethingUnknown", "foo")
        ''
        >>> format_plugin_self_hint(None, "foo")
        ''
        >>> format_plugin_self_hint("PrinterInterface", None)
        ''

    """
    if not (class_name and member_name):
        return ""
    self_attr = _CLASS_TO_MIXIN_ATTR.get(class_name)
    if not self_attr:
        return ""
    return f"(commonly accessed by plugins as `self.{self_attr}.{member_name}`)"


def get_receivers_map(
    class_hierarchy: dict[str, list[str]],
) -> dict[str, list[str]]:
    """Map each OctoPrint class to every expression a plugin might use to reach it.

    Since Semgrep has no type inference, a rule for a method like
    ``PrinterInterface.getApiKey`` must list every way an OctoPrint plugin can
    reference that object (e.g. ``self._printer``, ``printer``, ``PrinterInterface``).

    This function collects those expressions from ``_CLASS_TO_MIXIN_ATTR`` and
    ``_EXTRA_RECEIVERS``, then propagates them through ``class_hierarchy``
    so that subclasses not listed in the mappings inherit the receivers of
    their parent.

    Args:
        class_hierarchy (dict[str, list[str]]): Maps each class to its
            base classes. Classes not in ``_CLASS_TO_MIXIN_ATTR`` that inherit
            from a mapped class will get the same receivers.

    Returns:
        dict[str, list[str]]: Class name -> expressions a plugin might use to
            reach that class or its instances.

    Examples:
        >>> hierarchy = {"Printer": ["PrinterInterface"]}
        >>> receivers = get_receivers_map(hierarchy)
        >>> receivers["Printer"]
        ['Printer', 'PrinterInterface', 'PrinterMixin', '_printer', 'printer', '_printer._comm._callback']

    """
    # Group classes that share the same injected attribute
    # (e.g. _printer -> [PrinterInterface, PrinterMixin]).
    attr_to_classes = {}
    for class_name, attr in _CLASS_TO_MIXIN_ATTR.items():
        attr_to_classes.setdefault(attr, []).append(class_name)

    # Seed the map: each class gets [co-mapped classes..., attr].
    receivers_map = {}
    for class_name, attr in _CLASS_TO_MIXIN_ATTR.items():
        receivers_map[class_name] = attr_to_classes[attr] + [attr]

    def inherit_from_bases(class_name: str, seen: set[str] | None = None) -> list[str] | None:
        """Find the first ancestor with known receivers and assign them to ``class_name``.

        Walks ``class_hierarchy`` upward recursively until it finds a class already
        in ``receivers_map``, then assigns the same receiver list to ``class_name``.
        Uses ``seen`` to guard against cycles.

        We walk the hierarchy manually instead of using Griffe's mro()
        because Griffe can only resolve bases whose source is loaded -
        OctoPrint classes that inherit from third-party packages
        (e.g. Flask, Tornado) have empty MROs, which affects ~50% of
        the codebase.

        Args:
            class_name: Class name to look up.
            seen: Classes already visited in this call chain (cycle guard).

        Returns:
            The receiver list if an ancestor was found, ``None`` otherwise.

        Examples:
            >>> inherit_from_bases("Printer")  # Printer -> PrinterInterface
            ['PrinterInterface', 'PrinterMixin', '_printer']

        """
        if class_name in receivers_map:
            return receivers_map[class_name]
        if seen is None:
            seen = set()
        if class_name in seen:
            return None
        seen.add(class_name)
        for base_name in class_hierarchy.get(class_name, []):
            inherited = inherit_from_bases(base_name, seen)
            if inherited is not None:
                receivers_map[class_name] = inherited
                return inherited
        return None

    for class_name in class_hierarchy:
        if class_name not in receivers_map:
            inherit_from_bases(class_name)

    # Append extra aliases from _EXTRA_RECEIVERS. Because co-mapped classes
    # share the same list (e.g. PrinterMixin's entry contains
    # "PrinterInterface"), we scan all entries so the aliases for
    # PrinterInterface (like "printer") also reach PrinterMixin's entry.
    for class_name, aliases in _EXTRA_RECEIVERS.items():
        if class_name in receivers_map:
            for entry in receivers_map.values():
                if class_name in entry:
                    entry.extend(a for a in aliases if a not in entry)
        else:
            receivers_map[class_name] = list(aliases)

    return receivers_map


def member_access_expressions(name: str, receivers: list[str]) -> list[str]:
    """Return the Semgrep expressions accessing a class member through each receiver of its class.

    Args:
        name (str): Member name.
        receivers (list[str]): Expressions plugins use to reach the class of
            ``name`` or an instance of it, e.g. ``"Printer"`` or ``"printer"``,
            where a leading underscore marks an attribute of any object, e.g.
            ``"_printer"`` for ``self._printer``.

    Returns:
        list[str]: Semgrep expressions accessing ``name``, one per receiver.

    Examples:
        >>> member_access_expressions("start", ["_printer", "printer"])
        ['$X._printer.start', 'printer.start']

    """
    return [f"$X.{receiver}.{name}" if receiver.startswith("_") else f"{receiver}.{name}" for receiver in receivers]
