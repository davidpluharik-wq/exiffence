"""PNG chunk walking and metadata stripping.

Every chunk's CRC is verified before a file is accepted, so a corrupt PNG is
refused rather than silently "repaired". Stripping drops only the recognised
metadata chunks (tEXt, zTXt, iTXt, eXIf, tIME); IHDR, IDAT, IEND, colour chunks
and any bytes after IEND are copied verbatim.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .errors import ExiffenceError
from .exif import EXIF_ID, ExifError, clean_text, parse_tiff
from .model import Collector, Inspection, Removed, StripPlan

SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_TEXT_BYTES = 1048576

# chunk type -> label used in strip summaries
REMOVED_TYPES: Dict[str, str] = {
    "tEXt": "PNG tEXt",
    "zTXt": "PNG zTXt",
    "iTXt": "PNG iTXt",
    "eXIf": "PNG eXIf",
    "tIME": "PNG tIME",
}


@dataclass
class Chunk:
    type: str
    start: int
    end: int
    body: bytes


@dataclass
class PngStructure:
    chunks: List[Chunk]
    trailing: bytes
    width: int
    height: int


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "big")


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "big")


def _valid_type(raw: bytes) -> bool:
    return len(raw) == 4 and all(65 <= byte <= 90 or 97 <= byte <= 122 for byte in raw)


def parse_structure(data: bytes) -> PngStructure:
    """Validate signature, chunk framing, CRCs and the IHDR/IDAT/IEND skeleton."""
    if not data.startswith(SIGNATURE):
        raise ExiffenceError("corrupt PNG: bad signature")
    pos = len(SIGNATURE)
    chunks: List[Chunk] = []
    trailing = b""
    while pos < len(data):
        if pos + 8 > len(data):
            raise ExiffenceError("corrupt PNG: truncated chunk header at byte {}".format(pos))
        length = _u32(data, pos)
        raw_type = data[pos + 4 : pos + 8]
        if length > 0x7FFFFFFF:
            raise ExiffenceError(
                "corrupt PNG: chunk length {} exceeds PNG limit at byte {}".format(length, pos)
            )
        if not _valid_type(raw_type):
            raise ExiffenceError("corrupt PNG: invalid chunk type at byte {}".format(pos))
        ctype = raw_type.decode("ascii")
        end = pos + 12 + length
        if end > len(data):
            raise ExiffenceError("corrupt PNG: truncated {} chunk at byte {}".format(ctype, pos))
        body = data[pos + 8 : pos + 8 + length]
        stored = _u32(data, pos + 8 + length)
        computed = zlib.crc32(raw_type + body) & 0xFFFFFFFF
        if stored != computed:
            raise ExiffenceError(
                "corrupt PNG: CRC mismatch in {} chunk at byte {}".format(ctype, pos)
            )
        chunks.append(Chunk(type=ctype, start=pos, end=end, body=body))
        pos = end
        if ctype == "IEND":
            trailing = data[pos:]
            break
    else:
        raise ExiffenceError("corrupt PNG: missing IEND chunk")

    first = chunks[0]
    if first.type != "IHDR":
        raise ExiffenceError("corrupt PNG: first chunk is {}, expected IHDR".format(first.type))
    if len(first.body) != 13:
        raise ExiffenceError("corrupt PNG: IHDR length is {}, expected 13".format(len(first.body)))
    if sum(1 for chunk in chunks if chunk.type == "IHDR") != 1:
        raise ExiffenceError("corrupt PNG: multiple IHDR chunks")
    width = _u32(first.body, 0)
    height = _u32(first.body, 4)
    if width == 0 or height == 0:
        raise ExiffenceError("corrupt PNG: IHDR has zero dimension")
    if chunks[-1].type != "IEND":
        raise ExiffenceError("corrupt PNG: missing IEND chunk")
    if chunks[-1].body:
        raise ExiffenceError("corrupt PNG: IEND chunk is not empty")
    if not any(chunk.type == "IDAT" for chunk in chunks):
        raise ExiffenceError("corrupt PNG: missing IDAT chunk")
    return PngStructure(chunks=chunks, trailing=trailing, width=width, height=height)


def _decode_text(raw: bytes) -> str:
    """Decode PNG text as UTF-8 when valid, Latin-1 otherwise, and flatten whitespace."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return clean_text(text.replace("\x00", " "))


def _keyword(body: bytes, label: str, collector: Optional[Collector]) -> Tuple[str, bytes]:
    """Split ``keyword\\0rest``; malformed framing becomes a warning, never an error."""
    index = body.find(b"\x00")
    if index < 0:
        if collector is not None:
            collector.warn(label, "missing keyword separator")
        return "", b""
    raw_keyword = body[:index]
    keyword = clean_text(raw_keyword.decode("latin-1"))
    if collector is not None:
        if not raw_keyword or not keyword:
            collector.warn(label, "empty keyword")
        elif len(raw_keyword) > 79:
            collector.warn(label, "keyword longer than 79 bytes")
    return keyword, body[index + 1 :]


def _inflate(raw: bytes, label: str, collector: Collector) -> Optional[str]:
    """Decompress a zlib text payload with an output cap; None means undecodable."""
    decompressor = zlib.decompressobj()
    try:
        out = decompressor.decompress(raw, MAX_TEXT_BYTES + 1)
    except zlib.error:
        collector.warn(label, "compressed text is invalid")
        return None
    if len(out) > MAX_TEXT_BYTES:
        collector.warn(label, "compressed text truncated at {} bytes".format(MAX_TEXT_BYTES))
        out = out[:MAX_TEXT_BYTES]
    elif not decompressor.eof:
        collector.warn(label, "compressed text is truncated")
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return out.decode("latin-1")


def _add_text(collector: Collector, label: str, keyword: str, value: str) -> Tuple[str, str]:
    name = keyword or "(unnamed)"
    collector.add_field(label, name, value)
    collector.add_finding("png-text", label, name, value)
    return name, value


def _inspect_text(chunk: Chunk, collector: Collector) -> None:
    label = "PNG tEXt"
    keyword, rest = _keyword(chunk.body, label, collector)
    value = _decode_text(rest) or "(empty)"
    _add_text(collector, label, keyword, value)


def _inspect_ztxt(chunk: Chunk, collector: Collector) -> None:
    label = "PNG zTXt"
    keyword, rest = _keyword(chunk.body, label, collector)
    if len(rest) < 1:
        collector.warn(label, "missing compression method")
        value = "(unreadable compressed text, 0 bytes)"
    elif rest[0] != 0:
        collector.warn(label, "unsupported compression method {}".format(rest[0]))
        value = "(unsupported compression method {})".format(rest[0])
    else:
        text = _inflate(rest[1:], label, collector)
        if text is None:
            value = "(undecodable compressed text, {} bytes)".format(max(len(rest) - 1, 0))
        else:
            value = clean_text(text.replace("\x00", " ")) or "(empty)"
    _add_text(collector, label, keyword, value)


def _inspect_itxt(chunk: Chunk, collector: Collector) -> None:
    label = "PNG iTXt"
    keyword, rest = _keyword(chunk.body, label, collector)
    value = ""
    if len(rest) < 2:
        collector.warn(label, "truncated iTXt header")
        value = "(malformed iTXt chunk, {} bytes)".format(len(chunk.body))
    else:
        flag = rest[0]
        method = rest[1]
        tail = rest[2:]
        language_end = tail.find(b"\x00")
        if flag not in (0, 1) or language_end < 0:
            collector.warn(label, "malformed iTXt header")
            value = "(malformed iTXt chunk, {} bytes)".format(len(chunk.body))
        else:
            after_language = tail[language_end + 1 :]
            translated_end = after_language.find(b"\x00")
            if translated_end < 0:
                collector.warn(label, "malformed iTXt header")
                value = "(malformed iTXt chunk, {} bytes)".format(len(chunk.body))
            else:
                payload = after_language[translated_end + 1 :]
                if flag == 1:
                    if method != 0:
                        collector.warn(label, "unsupported compression method {}".format(method))
                        value = "(unsupported compression method {})".format(method)
                    else:
                        text = _inflate(payload, label, collector)
                        if text is None:
                            value = "(undecodable compressed text, {} bytes)".format(len(payload))
                        else:
                            value = clean_text(text.replace("\x00", " ")) or "(empty)"
                else:
                    value = _decode_text(payload) or "(empty)"
    _add_text(collector, label, keyword, value)


def _inspect_time(chunk: Chunk, collector: Collector) -> None:
    label = "PNG tIME"
    if len(chunk.body) == 7:
        year = _u16(chunk.body, 0)
        month, day, hour, minute, second = chunk.body[2:7]
        if not (
            1 <= month <= 12 and 1 <= day <= 31 and hour <= 23 and minute <= 59 and second <= 60
        ):
            collector.warn(label, "tIME fields out of range")
        value = "{:04d}-{:02d}-{:02d} {:02d}:{:02d}:{:02d} UTC".format(
            year, month, day, hour, minute, second
        )
    else:
        collector.warn(label, "tIME chunk has wrong length ({} bytes)".format(len(chunk.body)))
        value = "{} bytes".format(len(chunk.body))
    collector.add_field(label, "ModifyTime", value)
    collector.add_finding("timestamps", label, "ModifyTime", value)


def _inspect_exif(chunk: Chunk, collector: Collector) -> None:
    label = "PNG eXIf"
    collector.add_finding("exif-chunk", label, "chunk", "{} bytes".format(len(chunk.body)))
    body = chunk.body
    if body.startswith(EXIF_ID):
        body = body[len(EXIF_ID) :]
    try:
        parse_tiff(body, collector)
    except ExifError as exc:
        collector.warn(label, str(exc))


def analyze(data: bytes, path: str) -> Inspection:
    """Collect metadata fields and privacy findings from a PNG file."""
    structure = parse_structure(data)
    collector = Collector()
    for chunk in structure.chunks:
        if chunk.type == "tEXt":
            _inspect_text(chunk, collector)
        elif chunk.type == "zTXt":
            _inspect_ztxt(chunk, collector)
        elif chunk.type == "iTXt":
            _inspect_itxt(chunk, collector)
        elif chunk.type == "tIME":
            _inspect_time(chunk, collector)
        elif chunk.type == "eXIf":
            _inspect_exif(chunk, collector)
    return Inspection(
        path=path,
        format="png",
        width=structure.width,
        height=structure.height,
        size=len(data),
        fields=collector.fields,
        findings=collector.findings,
    )


def strip(data: bytes) -> StripPlan:
    """Drop recognised metadata chunks; keep every other chunk byte-for-byte."""
    structure = parse_structure(data)
    kept = bytearray(SIGNATURE)
    removed: List[Removed] = []
    for chunk in structure.chunks:
        label = REMOVED_TYPES.get(chunk.type)
        if label is None:
            kept += data[chunk.start : chunk.end]
            continue
        detail = ""
        if chunk.type in ("tEXt", "zTXt", "iTXt"):
            keyword, _rest = _keyword(chunk.body, label, None)
            detail = keyword
        removed.append(Removed(kind=label, size=chunk.end - chunk.start, detail=detail))
    kept += structure.trailing
    return StripPlan(format="png", data=bytes(kept), removed=removed)
