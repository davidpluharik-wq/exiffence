"""JPEG header walking and metadata stripping.

Only the marker segments between SOI and SOS are ever interpreted or removed.
Everything from the SOS marker to the end of the file -- the SOS header, the
entropy-coded scan with its stuffing and restart markers, and any trailing bytes --
is copied verbatim, so the compressed image is never re-encoded.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple

from .errors import ExiffenceError
from .exif import EXIF_ID, ExifError, clean_text, parse_tiff
from .iptc import PS_HEADER, parse_irb
from .model import Collector, Inspection, Removed, StripPlan
from .xmp import parse_xmp

SOI = b"\xff\xd8"

JFIF_ID = b"JFIF\x00"
JFXX_ID = b"JFXX\x00"
XMP_ID = b"http://ns.adobe.com/xap/1.0/\x00"
XMP_EXT_ID = b"http://ns.adobe.com/xmp/extension/\x00"
ICC_ID = b"ICC_PROFILE\x00"

SOS_MARKER = 0xDA
EOI_MARKER = 0xD9
SOI_MARKER = 0xD8
TEM_MARKER = 0x01
COM_MARKER = 0xFE
APP0_MARKER = 0xE0
APP1_MARKER = 0xE1
APP2_MARKER = 0xE2
APP13_MARKER = 0xED
APP15_MARKER = 0xEF

# SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15 (not DHT C4, JPG C8, DAC CC)
SOF_MARKERS = {
    0xC0,
    0xC1,
    0xC2,
    0xC3,
    0xC5,
    0xC6,
    0xC7,
    0xC9,
    0xCA,
    0xCB,
    0xCD,
    0xCE,
    0xCF,
}

# Classify actions. "keep" actions survive stripping; every other action is removed.
KEEP_ACTIONS = ("jfif", "icc", "structure")


@dataclass
class Segment:
    marker: int
    start: int
    end: int
    payload: bytes
    standalone: bool = False


@dataclass
class JpegStructure:
    segments: List[Segment]
    scan_offset: int
    width: int
    height: int


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "big")


def _marker_name(marker: int) -> str:
    return "FF{:02X}".format(marker)


def parse_structure(data: bytes) -> JpegStructure:
    """Walk the marker segments from SOI up to SOS, validating every length."""
    if len(data) < 2 or data[:2] != SOI:
        raise ExiffenceError("corrupt JPEG: missing SOI marker")
    pos = 2
    segments: List[Segment] = []
    width = 0
    height = 0
    while True:
        if pos >= len(data):
            raise ExiffenceError("corrupt JPEG: missing SOS marker")
        if data[pos] != 0xFF:
            raise ExiffenceError("corrupt JPEG: expected marker at byte {}".format(pos))
        marker_pos = pos
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            raise ExiffenceError("corrupt JPEG: truncated marker at byte {}".format(marker_pos))
        marker = data[pos]
        pos += 1
        if marker == 0x00:
            raise ExiffenceError("corrupt JPEG: stuffed byte outside scan at byte {}".format(pos))
        if marker == TEM_MARKER or 0xD0 <= marker <= 0xD7:
            segments.append(Segment(marker, marker_pos, pos, b"", standalone=True))
            continue
        if marker == EOI_MARKER:
            raise ExiffenceError("corrupt JPEG: EOI before SOS marker")
        if marker == SOI_MARKER:
            raise ExiffenceError("corrupt JPEG: unexpected SOI at byte {}".format(marker_pos))
        if pos + 2 > len(data):
            raise ExiffenceError(
                "corrupt JPEG: truncated length for marker {} at byte {}".format(
                    _marker_name(marker), marker_pos
                )
            )
        length = _u16(data, pos)
        if length < 2:
            raise ExiffenceError(
                "corrupt JPEG: invalid segment length {} for marker {} at byte {}".format(
                    length, _marker_name(marker), marker_pos
                )
            )
        end = pos + length
        if end > len(data):
            raise ExiffenceError(
                "corrupt JPEG: truncated segment {} at byte {}".format(
                    _marker_name(marker), marker_pos
                )
            )
        if marker == SOS_MARKER:
            if length < 8:
                raise ExiffenceError("corrupt JPEG: SOS segment too short")
            if width == 0 or height == 0:
                raise ExiffenceError("corrupt JPEG: no SOF frame header before SOS")
            return JpegStructure(
                segments=segments, scan_offset=marker_pos, width=width, height=height
            )
        payload = data[pos + 2 : end]
        segments.append(Segment(marker, marker_pos, end, payload))
        if marker in SOF_MARKERS:
            if length < 7:
                raise ExiffenceError("corrupt JPEG: SOF segment too short")
            height = _u16(payload, 1)
            width = _u16(payload, 3)
            if width == 0 or height == 0:
                raise ExiffenceError("corrupt JPEG: SOF frame has zero dimension")
        pos = end


def classify(segment: Segment) -> Tuple[str, str]:
    """Return (label, action) for one length-bearing header segment."""
    marker = segment.marker
    payload = segment.payload
    if APP0_MARKER <= marker <= APP15_MARKER:
        if marker == APP0_MARKER:
            if payload.startswith(JFIF_ID):
                return "APP0 JFIF", "jfif"
            if payload.startswith(JFXX_ID):
                return "APP0 JFXX", "jfif"
        elif marker == APP1_MARKER:
            if payload.startswith(EXIF_ID):
                return "APP1 Exif", "exif"
            if payload.startswith(XMP_ID):
                return "APP1 XMP", "xmp"
            if payload.startswith(XMP_EXT_ID):
                return "APP1 extended XMP", "xmp-ext"
        elif marker == APP2_MARKER:
            if payload.startswith(ICC_ID):
                return "APP2 ICC_PROFILE", "icc"
        elif marker == APP13_MARKER:
            if payload.startswith(PS_HEADER):
                return "APP13 Photoshop IRB", "iptc"
        return "APP{}".format(marker - APP0_MARKER), "app-other"
    if marker == COM_MARKER:
        return "COM", "comment"
    return "marker " + _marker_name(marker), "structure"


def decode_comment(raw: bytes) -> str:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return clean_text(text.replace("\x00", " "))


def _jfif_value(payload: bytes) -> str:
    if payload.startswith(JFIF_ID):
        if len(payload) >= 14:
            version = "{}.{:02d}".format(payload[5], payload[6])
            xdensity = _u16(payload, 8)
            ydensity = _u16(payload, 10)
            text = "JFIF {}, {}x{} density".format(version, xdensity, ydensity)
            xthumb = payload[12]
            ythumb = payload[13]
            if xthumb and ythumb:
                text += ", embedded thumbnail {}x{}".format(xthumb, ythumb)
            return text
        return "JFIF header, {} bytes".format(len(payload))
    return "JFXX extension, {} bytes".format(len(payload))


def _icc_value(payload: bytes) -> str:
    if len(payload) >= 14:
        return "{} bytes, chunk {}/{}".format(len(payload) - 14, payload[12], payload[13])
    return "{} bytes".format(len(payload))


def analyze(data: bytes, path: str) -> Inspection:
    """Collect metadata fields and privacy findings from a JPEG file."""
    structure = parse_structure(data)
    collector = Collector()
    for segment in structure.segments:
        if segment.standalone:
            continue
        label, action = classify(segment)
        if action == "jfif":
            collector.add_finding("jfif", label, "header", _jfif_value(segment.payload))
        elif action == "icc":
            collector.add_finding("icc-profile", label, "profile", _icc_value(segment.payload))
        elif action == "exif":
            try:
                parse_tiff(segment.payload[len(EXIF_ID) :], collector)
            except ExifError as exc:
                collector.warn("EXIF", str(exc))
        elif action == "xmp":
            body = segment.payload[len(XMP_ID) :]
            collector.add_finding(
                "xmp-metadata", "XMP", "packet", "XMP packet, {} bytes".format(len(body))
            )
            parse_xmp(body, collector)
        elif action == "xmp-ext":
            body = segment.payload[len(XMP_EXT_ID) :]
            collector.add_finding(
                "xmp-metadata", "XMP", "packet", "extended XMP packet, {} bytes".format(len(body))
            )
        elif action == "iptc":
            collector.add_finding(
                "iptc-metadata",
                "IPTC",
                "block",
                "Photoshop IRB, {} bytes".format(len(segment.payload)),
            )
            parse_irb(segment.payload, collector)
        elif action == "comment":
            value = decode_comment(segment.payload) or "(empty comment)"
            collector.add_field("JPEG COM", "Comment", value)
            collector.add_finding("comments", "JPEG COM", "Comment", value)
        elif action == "app-other":
            collector.add_finding(
                "other-app-segment", label, "segment", "{} bytes".format(len(segment.payload))
            )
    return Inspection(
        path=path,
        format="jpeg",
        width=structure.width,
        height=structure.height,
        size=len(data),
        fields=collector.fields,
        findings=collector.findings,
    )


def strip(data: bytes) -> StripPlan:
    """Remove metadata-bearing header segments, preserving everything else verbatim."""
    structure = parse_structure(data)
    kept = bytearray(SOI)
    removed: List[Removed] = []
    for segment in structure.segments:
        if segment.standalone:
            kept += data[segment.start : segment.end]
            continue
        label, action = classify(segment)
        if action in KEEP_ACTIONS:
            kept += data[segment.start : segment.end]
        else:
            removed.append(Removed(kind=label, size=segment.end - segment.start))
    kept += data[structure.scan_offset :]
    return StripPlan(format="jpeg", data=bytes(kept), removed=removed)
