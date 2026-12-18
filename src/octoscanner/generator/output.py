"""Console output of the rule generator."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from rich import box
from rich.console import Group
from rich.padding import Padding
from rich.rule import Rule
from rich.table import Column, Table
from rich.text import Text

from .rules.changes import RuleFileChange
from .rules.identity import ref_from_rule
from .rules.registry import RuleFile

if TYPE_CHECKING:
    from collections.abc import Sequence

    from rich.console import Console, RenderableType

    from .rules.collector import RuleCollector, RuleCounts


# ---------------------------------------------------------------------------
# Styling
# ---------------------------------------------------------------------------

_OPENING_LINE_STYLE = "bold"
"""Style of the line opening a run of the generator."""

_PHASE_HEADING_STYLE = "bold cyan"
"""Style of the headings of the phases of the pipeline."""

_PHASE_DIVIDER_STYLE = "cyan"
"""Style of the divider of the headings of the phases."""

_TABLE_TITLE_STYLE = "bold yellow"
"""Style of the titles of the tables."""

_STEP_TITLE_SEPARATOR = " \N{SINGLE RIGHT-POINTING ANGLE QUOTATION MARK} "
"""Separator of the parts of a step title."""

_COLUMN_HEADER_STYLE = "bold grey70"
"""Style of the headers of the columns."""

_TABLE_BORDER_STYLE = "grey35"
"""Style of the borders of the tables."""

_TABLE_CAPTION_STYLE = "italic grey62"
"""Style of the captions of the tables."""

_MISSING_VALUE = "\N{EN DASH}"
"""Value of a table cell that has nothing to show."""

_FADED_STYLE = "grey50"
"""Style of the values that carry no information, e.g. zero counts."""

_LOADED_RULE_STYLE = "bold red"
"""Style of the rules loaded from a rule file, since changing them changes the file."""

_CLOSING_LINE_DONE_STYLE = "bold green"
"""Style of the closing line of a run that left the rule files as they must be."""

_CLOSING_LINE_PENDING_STYLE = "bold yellow"
"""Style of the closing line of a run that left changes to write."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def print_block(console: Console, renderable: RenderableType) -> None:
    """Print a block of the output, separated from the next one.

    Args:
        console (Console): Console to print to.
        renderable (RenderableType): What to print, e.g. a table.

    """
    console.print(renderable)
    console.print()


def _indented(renderable: RenderableType) -> Padding:
    """Indent a renderable like the content of the tables."""
    return Padding(renderable, (0, 0, 0, 1))


def faded(text: str) -> Text:
    """Return a text styled as carrying no information.

    Args:
        text (str): Text to style.

    Returns:
        Text: ``text``, faded.

    """
    return Text(text, style=_FADED_STYLE)


# ---------------------------------------------------------------------------
# Opening line and phase headings
# ---------------------------------------------------------------------------


def opening_line(versions: list[str], *, force: bool, save: bool) -> Text:
    """Return the line opening a run of the generator.

    Args:
        versions (list[str]): Ordered OctoPrint versions being analyzed.
        force (bool): Whether the existing rules are cleared before generating.
        save (bool): Whether the resulting rules are written to disk.

    Returns:
        Text: The line, telling which versions are analyzed and what is written.

    Examples:
        >>> opening_line(["1.4.0", "2.1.0"], force=False, save=False).plain
        'Generating rules from 2 OctoPrint versions (1.4.0 → 2.1.0) · dry run: nothing will be written'

    """
    if len(versions) == 1:
        subject = f"Generating rules from OctoPrint version ({versions[0]})"
    else:
        subject = f"Generating rules from {len(versions)} OctoPrint versions ({versions[0]} → {versions[-1]})"

    if force:
        mode = "existing rules cleared: all rules will be rewritten"
    elif save:
        mode = "changes will be written"
    else:
        mode = "dry run: nothing will be written"

    return Text.assemble(Text(subject, style=_OPENING_LINE_STYLE), " ", faded(f"· {mode}"))


def phase_heading(title: str) -> Rule:
    """Return the heading of a phase of the pipeline.

    Args:
        title (str): Title of the phase, e.g. ``"1. Analysis"``.

    Returns:
        Rule: The heading.

    """
    return Rule(Text(title, style=_PHASE_HEADING_STYLE), align="left", style=_PHASE_DIVIDER_STYLE)


# ---------------------------------------------------------------------------
# Table building blocks
# ---------------------------------------------------------------------------


def step_title(*parts: str) -> str:
    """Join the parts of a step title.

    Args:
        *parts (str): Parts of the title, e.g. the title of a processor and what
            its output is about.

    Returns:
        str: The title.

    """
    return _STEP_TITLE_SEPARATOR.join(parts)


def _longest_word_length(header: str) -> int:
    """Return the length of the longest word of a column header, below which the header would break mid-word."""
    return max(len(word) for word in header.split())


def text_column(header: str, *, ratio: int | None = None, no_wrap: bool = False) -> Column:
    """Create a table column for text.

    Args:
        header (str): Header of the column.
        ratio (int | None): Share of the spare width of the table that the
            column takes, relative to the other columns with a ratio, or
            ``None`` to take none of it while another column has one.
        no_wrap (bool): Whether to keep the values of the column on one line.

    Returns:
        Column: The column.

    """
    return Column(
        header,
        justify="left",
        overflow="fold",
        min_width=_longest_word_length(header),
        ratio=ratio,
        no_wrap=no_wrap,
    )


def count_column(header: str) -> Column:
    """Create a table column for counts.

    Args:
        header (str): Header of the column.

    Returns:
        Column: The column.

    """
    return Column(header, justify="right", overflow="fold", min_width=_longest_word_length(header))


class StepTable:
    """Table with a title and a caption, in the style of the generator output.

    Attributes:
        title (str): Title of the table.
        table (Table): The table, which rows are added to.
        caption (str | None): Caption of the table, if any.

    """

    def __init__(self, title: str, *columns: Column, caption: str | None = None) -> None:
        """Create the table.

        Args:
            title (str): Title of the table.
            *columns (Column): Columns of the table.
            caption (str | None): Caption of the table, if any.

        """
        self.title = title
        self.table = Table(
            *columns,
            box=box.HORIZONTALS,
            border_style=_TABLE_BORDER_STYLE,
            header_style=_COLUMN_HEADER_STYLE,
            pad_edge=False,
            expand=True,
        )
        self.caption = caption

    def add_row(self, *cells: RenderableType) -> None:
        """Add a row to the table.

        Args:
            *cells (RenderableType): Cells of the row, one per column.

        """
        self.table.add_row(*cells)

    def __rich__(self) -> Group:
        """Render the title, the table and the caption.

        Returns:
            Group: The title, the table and, if any, the caption.

        """
        parts: list[RenderableType] = [_indented(Text(self.title, style=_TABLE_TITLE_STYLE)), self.table]
        if self.caption:
            parts.append(_indented(Text(self.caption, style=_TABLE_CAPTION_STYLE)))
        return Group(*parts)


def rules_after_caption(rules_before: int, rules_after: int) -> str:
    """Return the line telling how many rules a rule file has after a processor.

    Args:
        rules_before (int): Number of rules loaded from the rule file.
        rules_after (int): Number of rules of the rule file after the processor.

    Returns:
        str: The line.

    Examples:
        >>> rules_after_caption(35, 38)
        'Rules after this processor: 38, of which 35 loaded from the file and 3 added'

    """
    return (
        f"Rules after this processor: {rules_after}, "
        f"of which {rules_before} loaded from the file and {rules_after - rules_before} added"
    )


def note(text: str) -> Padding:
    """Return a short text styled as a note.

    Args:
        text (str): The text, e.g. ``"No rule dropped."``.

    Returns:
        Padding: ``text``, styled as a note.

    """
    return _indented(faded(text))


def missing_cell() -> Text:
    """Return a table cell that has nothing to show.

    Returns:
        Text: The cell.

    """
    return faded(_MISSING_VALUE)


def count_cell(count: int) -> Text:
    """Return a table cell showing a count, faded when zero.

    Args:
        count (int): Count to show.

    Returns:
        Text: ``count`` as text, faded when zero.

    Examples:
        >>> count_cell(3)
        <text '3' [] ''>
        >>> count_cell(0).style
        'grey50'

    """
    return faded("0") if count == 0 else Text(str(count))


def rule_origin_cell(rule_id: str, *, loaded: bool) -> Text:
    """Return a table cell telling whether a rule was loaded from its rule file or generated in this run.

    Args:
        rule_id (str): ID of the rule.
        loaded (bool): Whether the rule was loaded from its rule file.

    Returns:
        Text: Where the rule comes from.

    Examples:
        >>> rule_origin_cell("BRK-PY-SYM-0001", loaded=True).plain
        'BRK-PY-SYM-0001, loaded from the file'
        >>> rule_origin_cell("BRK-PY-SYM-0002", loaded=False).plain
        'generated in this run'

    """
    if loaded:
        return Text(f"{rule_id}, loaded from the file", style=_LOADED_RULE_STYLE)
    return faded("generated in this run")


# ---------------------------------------------------------------------------
# Rule generation tables
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RuleGenerationRow:
    """What a processor found, and the rules it generated.

    Attributes:
        label (str): OctoPrint version, e.g. ``"1.4.0"``, or pair of versions,
            e.g. ``"1.4.0 → 1.5.0"``.
        found (int): Number of things found, e.g. removed symbols.
        counts (RuleCounts): Counts of the rules offered to the collector for
            what was found.
        detail (str | None): Text describing what was found, if any.

    """

    label: str
    found: int
    counts: RuleCounts
    detail: str | None = None

    @property
    def skipped(self) -> int:
        """Number of things found that no rule was offered for."""
        return self.found - self.counts.total


def rule_generation_table(
    title: str,
    collector: RuleCollector,
    rows: Sequence[RuleGenerationRow],
    *,
    label_header: str,
    found_header: str,
    detail_header: str | None = None,
    skip_reasons: str | None = None,
) -> StepTable:
    """Create the table of the rules a processor generated for a rule file.

    Args:
        title (str): Title of the table.
        collector (RuleCollector): Collector of the generated rules.
        rows (Sequence[RuleGenerationRow]): Rows of the table.
        label_header (str): Header of the column of the labels of the rows.
        found_header (str): Header of the column of the things found, e.g.
            ``"Removals found"``.
        detail_header (str | None): Header of the column of the details of the
            rows, or ``None`` for no such column.
        skip_reasons (str | None): Why some of the things found are skipped, if any.

    Returns:
        StepTable: The table.

    """
    rules_after = len(collector.rules)
    caption = rules_after_caption(rules_after - collector.new_count, rules_after)
    if skip_reasons:
        caption += f"\nSkipped: {skip_reasons}."

    table = StepTable(
        f"{title} → {collector.rule_file.path}",
        text_column(label_header, no_wrap=True),
        *([text_column(detail_header, no_wrap=True)] if detail_header else []),
        count_column(found_header),
        count_column("New rules"),
        count_column("Already saved"),
        count_column("Already generated"),
        count_column("Skipped"),
        caption=caption,
    )
    for row in rows:
        table.add_row(
            row.label,
            *([row.detail or ""] if detail_header else []),
            count_cell(row.found),
            count_cell(row.counts.new),
            count_cell(row.counts.existing),
            count_cell(row.counts.repeated),
            count_cell(row.skipped),
        )
    return table


# ---------------------------------------------------------------------------
# Result tables
# ---------------------------------------------------------------------------


def rule_files_table(
    loaded_rules: dict[RuleFile, list[dict]],
    rules: dict[RuleFile, list[dict]],
    changes: dict[RuleFile, dict[RuleFileChange, list[dict]]],
) -> StepTable:
    """Create the table counting the rules of each rule file before and after a run.

    Args:
        loaded_rules (dict[RuleFile, list[dict]]): Rules of each rule file when the run started.
        rules (dict[RuleFile, list[dict]]): Rules of each rule file when the run ended.
        changes (dict[RuleFile, dict[RuleFileChange, list[dict]]]): Rules of each rule
            file that the run changed, by how it changed them.

    Returns:
        StepTable: The table, with a row for each rule file, sorted by path.

    """
    table = StepTable(
        "Rule files",
        text_column("Rule file"),
        count_column("Before"),
        count_column("Added"),
        count_column("Removed"),
        count_column("Updated"),
        count_column("After"),
    )
    for rule_file in sorted(RuleFile, key=lambda rule_file: rule_file.path):
        table.add_row(
            rule_file.path,
            count_cell(len(loaded_rules[rule_file])),
            count_cell(len(changes[rule_file][RuleFileChange.ADDED])),
            count_cell(len(changes[rule_file][RuleFileChange.REMOVED])),
            count_cell(len(changes[rule_file][RuleFileChange.UPDATED])),
            count_cell(len(rules[rule_file])),
        )
    return table


def changes_tables(changes: dict[RuleFile, dict[RuleFileChange, list[dict]]]) -> list[StepTable]:
    """Create the tables of the rules that a run changed.

    Args:
        changes (dict[RuleFile, dict[RuleFileChange, list[dict]]]): Rules of each rule
            file that the run changed, by how it changed them.

    Returns:
        list[StepTable]: A table for each changed rule file, sorted by path, with
            a row for each changed rule, sorted by ID.

    """
    tables = []
    for rule_file in sorted(RuleFile, key=lambda rule_file: rule_file.path):
        changed_rules = [
            (rule, change) for change, rules_with_change in changes[rule_file].items() for rule in rules_with_change
        ]
        if not changed_rules:
            continue

        table = StepTable(
            step_title("Changes", rule_file.path),
            text_column("Rule", no_wrap=True),
            text_column("Ref", ratio=3),
            text_column("Change", no_wrap=True),
        )
        for rule, change in sorted(changed_rules, key=lambda item: item[0]["id"]):
            table.add_row(rule["id"], ref_from_rule(rule), change.value)
        tables.append(table)
    return tables


# ---------------------------------------------------------------------------
# Closing line
# ---------------------------------------------------------------------------


def closing_line(*, changed: bool, save: bool) -> Padding:
    """Return the line closing a run of the generator.

    Args:
        changed (bool): Whether the run changed the rules.
        save (bool): Whether the resulting rules are written to disk.

    Returns:
        Padding: The line, telling what the run wrote or left to write.

    Examples:
        >>> closing_line(changed=True, save=False).renderable.plain
        'Dry run: nothing written. Use --save to write the rule files.'

    """
    if not changed:
        return _indented(Text("Rules are up to date: nothing to write.", style=_CLOSING_LINE_DONE_STYLE))
    if save:
        return _indented(Text(f"Wrote the {len(RuleFile)} rule files.", style=_CLOSING_LINE_DONE_STYLE))
    return _indented(
        Text("Dry run: nothing written. Use --save to write the rule files.", style=_CLOSING_LINE_PENDING_STYLE),
    )
