"""Terminal output for exiffence. Plain text, stable columns, no hidden state."""

from __future__ import annotations

from typing import List

from .model import Finding, Inspection

ANSI = {
    "reset": "\x1b[0m",
    "bold": "\x1b[1m",
    "dim": "\x1b[2m",
    "red": "\x1b[31m",
    "yellow": "\x1b[33m",
    "green": "\x1b[32m",
}

NAME_WIDTH = 24
VALUE_WIDTH = 48
SEVERITY_WIDTH = 8
CODE_WIDTH = 17
INDENT = "    "

SEVERITY_STYLE = {
    "high": ("red", "bold"),
    "medium": ("yellow",),
    "low": ("yellow",),
    "info": ("dim",),
    "warning": ("yellow",),
}


class Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, text: str, *styles: str) -> str:
        if not self.enabled or not styles:
            return text
        prefix = "".join(ANSI[style] for style in styles)
        return "{}{}{}".format(prefix, text, ANSI["reset"])


def shorten(text: str, limit: int) -> str:
    """Flatten whitespace and cap a value for display; JSON keeps the full string."""
    flat = " ".join(text.split())
    if len(flat) <= limit:
        return flat
    return flat[: limit - 3].rstrip() + "..."


def _pad(text: str, width: int) -> str:
    clipped = shorten(text, width)
    return clipped + " " * max(width - len(clipped), 0)


def _location(finding: Finding) -> str:
    if finding.field:
        return "{}: {}".format(finding.source, finding.field)
    return finding.source


def finding_row(finding: Finding, palette: Palette) -> str:
    severity = palette.paint(
        _pad(finding.severity, SEVERITY_WIDTH), *SEVERITY_STYLE.get(finding.severity, ())
    )
    code = _pad(finding.code, CODE_WIDTH)
    value = _pad(finding.value, VALUE_WIDTH)
    return "{}{} {}  {}  {}".format(INDENT, severity, code, value, _location(finding)).rstrip()


def inspection_report(item: Inspection, palette: Palette) -> str:
    """Render one file's metadata, sensitive findings, notes and verdict."""
    lines: List[str] = []
    headline = "{}: {} {}x{}, {} {}".format(
        item.path,
        item.format.upper(),
        item.width,
        item.height,
        item.size,
        "byte" if item.size == 1 else "bytes",
    )
    lines.append(palette.paint(headline, "bold"))
    if item.fields:
        lines.append("  fields ({}):".format(len(item.fields)))
        for field in item.fields:
            row = "{}{}  {}  {}".format(
                INDENT,
                _pad(field.name, NAME_WIDTH),
                _pad(field.value, VALUE_WIDTH),
                field.source,
            )
            lines.append(row.rstrip())
    else:
        lines.append("  fields: none")

    sensitive = item.sensitive
    if sensitive:
        lines.append(palette.paint("  findings ({}):".format(len(sensitive)), "red"))
        for finding in sensitive:
            lines.append(finding_row(finding, palette))
    else:
        lines.append(palette.paint("  findings: none", "green"))

    notes = item.notes
    if notes:
        lines.append("  notes ({}):".format(len(notes)))
        for finding in notes:
            lines.append(finding_row(finding, palette))
    else:
        lines.append("  notes: none")

    if sensitive:
        lines.append(
            palette.paint(
                "  result: {} sensitive {}; strip before sharing".format(
                    len(sensitive),
                    "finding" if len(sensitive) == 1 else "findings",
                ),
                "red",
                "bold",
            )
        )
    else:
        lines.append(palette.paint("  result: no sensitive findings", "green", "bold"))
    return "\n".join(lines) + "\n"


def count_phrase(amount: int, noun: str) -> str:
    return "{} {}{}".format(amount, noun, "" if amount == 1 else "s")


def strip_line(action: str, name: str, media_format: str, removed: int, removed_bytes: int) -> str:
    """One-line summary for a stripped file. Uses the basename only, never a temp path."""
    unit = "chunk" if media_format == "png" else "segment"
    summary = "{} removed, {} removed".format(
        count_phrase(removed, unit), count_phrase(removed_bytes, "byte")
    )
    if action == "in-place":
        return "stripped {} in place ({})".format(name, summary)
    return "wrote {} ({})".format(name, summary)
