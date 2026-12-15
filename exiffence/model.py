"""Shared data structures and the catalogue of privacy findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

# code -> (human title, default severity, sensitive)
#
# "sensitive" findings make ``inspect`` exit 1 unless --fail-on never is given.
# Informational notes and parse warnings never affect the exit code; they are still
# listed so that a report explains what the stripper would remove or keep.
FINDING_DEFS: Dict[str, Tuple[str, str, bool]] = {
    "gps-location": ("GPS coordinates", "high", True),
    "serial-number": ("Device, lens or document identifier", "high", True),
    "author-or-owner": ("Author, owner or camera identity", "medium", True),
    "location": ("Location name", "medium", True),
    "timestamps": ("Capture or edit timestamp", "medium", True),
    "comments": ("Comment or description", "medium", True),
    "xmp-metadata": ("XMP metadata packet", "medium", True),
    "iptc-metadata": ("IPTC / Photoshop IRB block", "medium", True),
    "png-text": ("PNG text chunk", "medium", True),
    "software": ("Software fingerprint", "info", False),
    "icc-profile": ("ICC color profile (kept on strip)", "info", False),
    "jfif": ("JFIF header (kept on strip)", "info", False),
    "other-app-segment": ("Other APP segment (removed on strip)", "info", False),
    "exif-chunk": ("EXIF chunk (removed on strip)", "info", False),
    "malformed-metadata": ("Malformed metadata ignored", "warning", False),
}


@dataclass
class Field:
    """One decoded metadata value for display."""

    source: str
    name: str
    value: str


@dataclass
class Finding:
    """One privacy-relevant observation, note or warning."""

    code: str
    title: str
    severity: str
    sensitive: bool
    source: str
    field: str
    value: str


@dataclass
class Removed:
    """One segment or chunk dropped by the stripper."""

    kind: str
    size: int
    detail: str = ""

    def as_dict(self) -> Dict[str, str]:
        payload = {"kind": self.kind, "bytes": self.size}
        if self.detail:
            payload["detail"] = self.detail
        return payload


@dataclass
class Inspection:
    """Everything known about one valid JPEG or PNG file."""

    path: str
    format: str
    width: int
    height: int
    size: int
    fields: List[Field] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    @property
    def sensitive(self) -> List[Finding]:
        return [finding for finding in self.findings if finding.sensitive]

    @property
    def notes(self) -> List[Finding]:
        return [finding for finding in self.findings if not finding.sensitive]

    @property
    def findings_count(self) -> int:
        return sum(1 for finding in self.findings if finding.sensitive)

    def as_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "ok": True,
            "format": self.format,
            "width": self.width,
            "height": self.height,
            "size": self.size,
            "fields": [
                {"source": item.source, "name": item.name, "value": item.value}
                for item in self.fields
            ],
            "findings": [
                {
                    "code": item.code,
                    "title": item.title,
                    "severity": item.severity,
                    "sensitive": item.sensitive,
                    "source": item.source,
                    "field": item.field,
                    "value": item.value,
                }
                for item in self.findings
            ],
            "finding_count": self.findings_count,
            "sensitive_count": len(self.sensitive),
            "note_count": len(self.notes),
            "clean": not self.sensitive,
        }


@dataclass
class StripPlan:
    """Result of removing metadata from a validated file."""

    format: str
    data: bytes
    removed: List[Removed] = field(default_factory=list)

    @property
    def removed_bytes(self) -> int:
        return sum(item.size for item in self.removed)


class Collector:
    """Accumulates fields and findings, filling titles and defaults from FINDING_DEFS."""

    def __init__(self) -> None:
        self.fields: List[Field] = []
        self.findings: List[Finding] = []
        self._warnings: List[str] = []

    def add_field(self, source: str, name: str, value: str) -> None:
        self.fields.append(Field(source=source, name=name, value=value))

    def add_finding(self, code: str, source: str, fieldname: str, value: str) -> Finding:
        title, severity, sensitive = FINDING_DEFS[code]
        finding = Finding(
            code=code,
            title=title,
            severity=severity,
            sensitive=sensitive,
            source=source,
            field=fieldname,
            value=value,
        )
        self.findings.append(finding)
        return finding

    def warn(self, source: str, detail: str) -> None:
        """Record a malformed-metadata warning, collapsing identical repeats."""
        key = "{}: {}".format(source, detail)
        if key in self._warnings:
            return
        self._warnings.append(key)
        self.add_finding("malformed-metadata", source, "", detail)
