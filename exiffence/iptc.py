"""Photoshop IRB and IPTC IIM dataset reader for JPEG APP13 segments."""

from __future__ import annotations

from typing import Dict, Optional, Tuple

from .model import Collector

PS_HEADER = b"Photoshop 3.0\x00"
IRB_SIGNATURE = b"8BIM"
MAX_IRB_RESOURCES = 256
MAX_IPTC_DATASETS = 512

IPTC_DATASETS: Dict[Tuple[int, int], Tuple[str, Optional[str]]] = {
    (2, 5): ("ObjectName", "comments"),
    (2, 25): ("Keywords", "comments"),
    (2, 55): ("DateCreated", "timestamps"),
    (2, 60): ("TimeCreated", "timestamps"),
    (2, 80): ("By-line", "author-or-owner"),
    (2, 85): ("By-lineTitle", "author-or-owner"),
    (2, 90): ("City", "location"),
    (2, 95): ("Province-State", "location"),
    (2, 101): ("Country", "location"),
    (2, 105): ("Headline", "comments"),
    (2, 110): ("Credit", "author-or-owner"),
    (2, 115): ("Source", "author-or-owner"),
    (2, 116): ("CopyrightNotice", "author-or-owner"),
    (2, 120): ("Caption-Abstract", "comments"),
}


def _be16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "big")


def _be32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "big")


def decode_iptc_value(raw: bytes) -> str:
    """IPTC is UTF-8 in practice; fall back to Latin-1 and normalise whitespace."""
    stripped = raw.rstrip(b"\x00")
    try:
        text = stripped.decode("utf-8")
    except UnicodeDecodeError:
        text = stripped.decode("latin-1")
    return " ".join(text.replace("\x00", " ").split())


def parse_irb(payload: bytes, collector: Collector) -> None:
    """Walk the Photoshop image resource blocks and decode the IPTC-NAA block."""
    data = payload
    saw_resource = False
    if data.startswith(PS_HEADER):
        data = data[len(PS_HEADER) :]
    pos = 0
    resources = 0
    while pos + 12 <= len(data):
        if data[pos : pos + 4] != IRB_SIGNATURE:
            break
        if resources >= MAX_IRB_RESOURCES:
            collector.warn("IPTC", "Photoshop IRB resource limit reached")
            return
        resources += 1
        saw_resource = True
        resource_id = _be16(data, pos + 4)
        pos += 6
        name_length = data[pos]
        pos += 1 + name_length
        if (1 + name_length) % 2:
            pos += 1
        if pos + 4 > len(data):
            collector.warn("IPTC", "truncated Photoshop IRB resource header")
            return
        size = _be32(data, pos)
        pos += 4
        if pos + size > len(data):
            collector.warn("IPTC", "truncated Photoshop IRB resource 0x{:04X}".format(resource_id))
            return
        resource = data[pos : pos + size]
        pos += size + (size % 2)
        if resource_id == 0x0404:
            _parse_iim(resource, collector)
    if data and not saw_resource:
        collector.warn("IPTC", "APP13 payload is not a Photoshop IRB block")
    elif pos < len(data) and data[pos:].strip(b"\x00"):
        collector.warn("IPTC", "unexpected trailing bytes in Photoshop IRB block")


def _parse_iim(data: bytes, collector: Collector) -> None:
    pos = 0
    datasets = 0
    while pos < len(data):
        if data[pos] != 0x1C:
            following = data.find(b"\x1c", pos + 1)
            if following == -1:
                if data[pos:].strip(b"\x00"):
                    collector.warn("IPTC", "unexpected bytes in IPTC dataset stream")
                return
            pos = following
            continue
        if pos + 5 > len(data):
            collector.warn("IPTC", "truncated IPTC dataset header")
            return
        if datasets >= MAX_IPTC_DATASETS:
            collector.warn("IPTC", "IPTC dataset limit reached")
            return
        datasets += 1
        record = data[pos + 1]
        dataset = data[pos + 2]
        length = _be16(data, pos + 3)
        pos += 5
        if length & 0x8000:
            width = length & 0x7FFF
            if width == 0 or width > 4 or pos + width > len(data):
                collector.warn("IPTC", "invalid extended IPTC dataset length")
                return
            length = int.from_bytes(data[pos : pos + width], "big")
            pos += width
        if pos + length > len(data):
            collector.warn("IPTC", "truncated IPTC dataset value")
            return
        raw = data[pos : pos + length]
        pos += length
        spec = IPTC_DATASETS.get((record, dataset))
        if spec is None:
            continue
        name, code = spec
        value = decode_iptc_value(raw)
        if not value:
            continue
        collector.add_field("IPTC", name, value)
        if code is not None:
            collector.add_finding(code, "IPTC", name, value)
