"""Fixture builders for the exiffence test suite.

Everything here is synthetic: a canonical 1x1 JPEG plus metadata segments, a
hand-built 1x1 PNG plus chunks, and a small TIFF writer that can emit either byte
order. Tests should build the smallest file that exercises one rule and then
corrupt that exact byte range.
"""

from __future__ import annotations

import base64
import contextlib
import io
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple, Union

from exiffence.cli import main

Value = Union[str, bytes, Sequence[int], Sequence[Tuple[int, int]]]
Tag = Tuple[int, int, Value]

# ImageMagick: convert -size 1x1 xc:'#3a7ca5' tiny.jpg (285 bytes, baseline, 1x1)
JPEG_BASE64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgICAgMCAgIDAwMDBAYEBAQEBAgGBgUGCQgKCgkICQkKDA8MCgsOCwkJDRENDg8QEBEQCgwSExIQEw8QEBD/"
    "2wBDAQMDAwQDBAgEBAgQCwkLEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wAARCAABAAEDAREAAhEBAxEB/"
    "8QAFAABAAAAAAAAAAAAAAAAAAAABv/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAUAQEAAAAAAAAAAAAAAAAAAAAH/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwDAQACEQMRAD8AGFUPv//Z"
)
JPEG_BASE = base64.b64decode(JPEG_BASE64)
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
EXIF_HEADER = b"Exif\x00\x00"
XMP_HEADER = b"http://ns.adobe.com/xap/1.0/\x00"
XMP_EXT_HEADER = b"http://ns.adobe.com/xmp/extension/\x00"
ICC_HEADER = b"ICC_PROFILE\x00"


# --------------------------------------------------------------------------- files


@contextlib.contextmanager
def temp_dir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="exiffence-test-") as tmp:
        yield Path(tmp)


def write_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class CliResult(NamedTuple):
    code: int
    out: str
    err: str


def run_cli(*argv: str) -> CliResult:
    """Call the CLI in-process and capture stdout/stderr plus the exit code."""
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            code = main(list(argv))
        except SystemExit as exc:  # argparse usage errors and --version
            code = exc.code if isinstance(exc.code, int) else 1
    return CliResult(int(code or 0), stdout.getvalue(), stderr.getvalue())


# --------------------------------------------------------------------------- EXIF


def _encode(typ: int, values: Value, bo: str) -> Tuple[bytes, int]:
    if typ == 2:
        assert isinstance(values, str)
        data = values.encode("utf-8") + b"\x00"
        return data, len(data)
    if typ in (1, 7):
        assert isinstance(values, (bytes, bytearray))
        return bytes(values), len(values)
    if typ == 3:
        items = list(values)  # type: ignore[arg-type]
        return b"".join(struct.pack(bo + "H", int(v)) for v in items), len(items)
    if typ == 4:
        items = list(values)  # type: ignore[arg-type]
        return b"".join(struct.pack(bo + "I", int(v)) for v in items), len(items)
    if typ == 5:
        pairs = list(values)  # type: ignore[arg-type]
        data = b"".join(struct.pack(bo + "II", int(n), int(d)) for n, d in pairs)
        return data, len(pairs)
    if typ == 10:
        pairs = list(values)  # type: ignore[arg-type]
        data = b"".join(struct.pack(bo + "ii", int(n), int(d)) for n, d in pairs)
        return data, len(pairs)
    raise ValueError("unsupported TIFF type {}".format(typ))


def _prepare(entries: Sequence[Tag], bo: str):
    packed = []
    for tag, typ, values in sorted(entries, key=lambda item: item[0]):
        data, count = _encode(typ, values, bo)
        packed.append((tag, typ, count, data))
    return packed


def _layout(packed) -> Tuple[int, int]:
    block = 2 + 12 * len(packed) + 4
    extra = sum(len(data) + len(data) % 2 for _t, _ty, _c, data in packed if len(data) > 4)
    return block, extra


def _serialize(packed, data_start: int, bo: str) -> bytes:
    cursor = data_start
    body = struct.pack(bo + "H", len(packed))
    extra = b""
    for tag, typ, count, data in packed:
        if len(data) <= 4:
            field = data + b"\x00" * (4 - len(data))
        else:
            field = struct.pack(bo + "I", cursor)
            padding = len(data) % 2
            extra += data + b"\x00" * padding
            cursor += len(data) + padding
        body += struct.pack(bo + "HHI", tag, typ, count) + field
    body += struct.pack(bo + "I", 0)
    return body + extra


def build_tiff(
    ifd0: Sequence[Tag],
    exif: Optional[Sequence[Tag]] = None,
    gps: Optional[Sequence[Tag]] = None,
    bo: str = "<",
) -> bytes:
    """Assemble a TIFF block with IFD0 and optional EXIF and GPS sub-IFDs."""
    base = list(ifd0)
    if exif is not None:
        base.append((34665, 4, [0]))
    if gps is not None:
        base.append((34853, 4, [0]))
    packed0 = _prepare(base, bo)
    packed_exif = _prepare(exif or [], bo) if exif is not None else None
    packed_gps = _prepare(gps or [], bo) if gps is not None else None

    block0, extra0 = _layout(packed0)
    exif_offset = 8 + block0 + extra0
    block_exif, extra_exif = _layout(packed_exif) if packed_exif is not None else (0, 0)
    gps_offset = exif_offset + block_exif + extra_exif

    def resolve(packed, pointers: Dict[int, int]):
        resolved = []
        for tag, typ, count, data in packed:
            if tag in pointers and data == b"\x00\x00\x00\x00":
                data, count = _encode(4, [pointers[tag]], bo)
            resolved.append((tag, typ, count, data))
        return resolved

    pointers: Dict[int, int] = {}
    if packed_exif is not None:
        pointers[34665] = exif_offset
    if packed_gps is not None:
        pointers[34853] = gps_offset
    packed0 = resolve(packed0, pointers)

    order = b"II" if bo == "<" else b"MM"
    out = bytearray(order + struct.pack(bo + "HI", 42, 8))
    cursor = 8
    out += _serialize(packed0, cursor + _layout(packed0)[0], bo)
    cursor = 8 + sum(_layout(packed0))
    if packed_exif is not None:
        out += _serialize(packed_exif, cursor + _layout(packed_exif)[0], bo)
        cursor += sum(_layout(packed_exif))
    if packed_gps is not None:
        out += _serialize(packed_gps, cursor + _layout(packed_gps)[0], bo)
        cursor += sum(_layout(packed_gps))
    assert len(out) == cursor
    return bytes(out)


def dms(
    degrees: int, minutes: int, seconds_num: int, seconds_den: int = 10
) -> List[Tuple[int, int]]:
    return [(degrees, 1), (minutes, 1), (seconds_num, seconds_den)]


def gps_tags(
    lat: Optional[Sequence[Tuple[int, int]]] = None,
    lat_ref: str = "N",
    lon: Optional[Sequence[Tuple[int, int]]] = None,
    lon_ref: str = "E",
    altitude: Optional[Tuple[int, int]] = None,
    below_sea: int = 0,
    date: Optional[str] = None,
    time: Optional[Sequence[Tuple[int, int]]] = None,
) -> List[Tag]:
    tags: List[Tag] = []
    if lat is not None:
        tags.append((1, 2, lat_ref))
        tags.append((2, 5, lat))
    if lon is not None:
        tags.append((3, 2, lon_ref))
        tags.append((4, 5, lon))
    if altitude is not None:
        tags.append((5, 1, bytes([below_sea])))
        tags.append((6, 5, [altitude]))
    if time is not None:
        tags.append((7, 5, time))
    if date is not None:
        tags.append((29, 2, date))
    return tags


# --------------------------------------------------------------------------- JPEG


def jpeg_segment(marker: int, payload: bytes) -> bytes:
    return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload


def jpeg_app(marker: int, payload: bytes) -> bytes:
    return jpeg_segment(marker, payload)


def jpeg_with(segments: Sequence[bytes], base: bytes = JPEG_BASE) -> bytes:
    """Insert segments directly after the base JPEG's APP0 JFIF header."""
    app0_length = struct.unpack(">H", base[4:6])[0]
    split = 2 + 2 + app0_length
    return base[:split] + b"".join(segments) + base[split:]


def jpeg_without_jfif(segments: Sequence[bytes] = ()) -> bytes:
    """Drop the base APP0 and inject segments at the start of the header."""
    app0_length = struct.unpack(">H", JPEG_BASE[4:6])[0]
    split = 2 + 2 + app0_length
    return JPEG_BASE[:2] + b"".join(segments) + JPEG_BASE[split:]


def minimal_jpeg(
    scan: bytes = b"\x11\x22\xff\x00\x34\xff\xd0\x56\xff\xd9",
    extra: bytes = b"",
    width: int = 3,
    height: int = 2,
) -> bytes:
    """SOI + extras + SOF0 + SOS + arbitrary scan bytes (no JFIF header)."""
    sof = jpeg_segment(0xC0, struct.pack(">BHHBBBB", 8, height, width, 1, 1, 0x11, 0))
    sos = jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00")
    return b"\xff\xd8" + extra + sof + sos + scan


def exif_segment(bo: str = "<") -> bytes:
    tiff = build_tiff(
        [
            (271, 2, "Acme Camera Co."),
            (272, 2, "Acme X100"),
            (305, 2, "PhotoSuite 9.2"),
            (306, 2, "2026:07:14 20:31:05"),
            (315, 2, "Jane Example"),
            (33432, 2, "Copyright 2026 Jane Example"),
        ],
        exif=[
            (36867, 2, "2026:07:14 20:31:05"),
            (37510, 7, b"ASCII\x00\x00\x00Taken from the north bank"),
            (42033, 2, "AC100-004217"),
            (42036, 2, "Acme 35mm f/1.8"),
            (42037, 2, "L35-99812"),
        ],
        gps=gps_tags(
            lat=dms(50, 5, 149),
            lon=dms(14, 25, 165),
            altitude=(255, 1),
            date="2026:07:14",
            time=[(18, 1), (31, 1), (5, 1)],
        ),
        bo=bo,
    )
    return jpeg_segment(0xE1, EXIF_HEADER + tiff)


def xmp_packet(extra: str = "") -> bytes:
    return (
        '<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about=""'
        ' xmlns:dc="http://purl.org/dc/elements/1.1/"'
        ' xmlns:xmp="http://ns.adobe.com/xap/1.0/"'
        ' xmp:CreateDate="2026-07-14T20:31:05+02:00"'
        ' xmp:CreatorTool="PhotoSuite 9.2">'
        "<dc:creator><rdf:Seq><rdf:li>Jane Example</rdf:li></rdf:Seq></dc:creator>"
        '<dc:description><rdf:Alt><rdf:li xml:lang="x-default">'
        "A quiet river</rdf:li></rdf:Alt></dc:description>"
        + extra
        + "</rdf:Description></rdf:RDF></x:xmpmeta>"
        '<?xpacket end="w"?>'
    ).encode("utf-8")


def xmp_segment(extra: str = "") -> bytes:
    return jpeg_segment(0xE1, XMP_HEADER + xmp_packet(extra))


def iptc_from_datasets(datasets: Sequence[Tuple[int, int, bytes]]) -> bytes:
    """Wrap IPTC IIM datasets in a Photoshop 3.0 IRB APP13 payload."""
    body = b""
    for record, dataset, value in datasets:
        body += bytes([0x1C, record, dataset]) + struct.pack(">H", len(value)) + value
    resource = b"8BIM" + struct.pack(">H", 0x0404) + b"\x00\x00" + struct.pack(">I", len(body))
    resource += body + (b"\x00" if len(body) % 2 else b"")
    return b"Photoshop 3.0\x00" + resource


def iptc_segment(datasets: Sequence[Tuple[int, int, bytes]]) -> bytes:
    return jpeg_segment(0xED, iptc_from_datasets(datasets))


def icc_segment(profile: bytes = b"fake-icc-profile", sequence: int = 1, total: int = 1) -> bytes:
    return jpeg_segment(0xE2, ICC_HEADER + bytes([sequence, total]) + profile)


def com_segment(text: Union[str, bytes]) -> bytes:
    payload = text.encode("utf-8") if isinstance(text, str) else text
    return jpeg_segment(0xFE, payload)


# --------------------------------------------------------------------------- PNG


def png_chunk(chunk_type: Union[str, bytes], body: bytes, crc: Optional[int] = None) -> bytes:
    raw_type = chunk_type.encode("ascii") if isinstance(chunk_type, str) else chunk_type
    real_crc = zlib.crc32(raw_type + body) & 0xFFFFFFFF
    return (
        struct.pack(">I", len(body))
        + raw_type
        + body
        + struct.pack(">I", real_crc if crc is None else crc)
    )


def ihdr_chunk(width: int = 2, height: int = 3, bit_depth: int = 8, color: int = 2) -> bytes:
    return png_chunk("IHDR", struct.pack(">IIBBBBB", width, height, bit_depth, color, 0, 0, 0))


def idat_chunk(pixels: Optional[bytes] = None, width: int = 2, height: int = 3) -> bytes:
    if pixels is None:
        raw = b""
        for _row in range(height):
            raw += b"\x00" + bytes([1, 2, 3]) * width
    else:
        raw = pixels
    return png_chunk("IDAT", zlib.compress(raw, 9))


def build_png(
    chunks: Sequence[bytes] = (),
    width: int = 2,
    height: int = 3,
    trailing: bytes = b"",
) -> bytes:
    """IHDR + given chunks + IDAT + IEND + optional trailing bytes."""
    return (
        PNG_SIGNATURE
        + ihdr_chunk(width, height)
        + b"".join(chunks)
        + idat_chunk(width=width, height=height)
        + png_chunk("IEND", b"")
        + trailing
    )


def text_chunk(keyword: str, text: Union[str, bytes], encoding: str = "latin-1") -> bytes:
    value = text.encode(encoding) if isinstance(text, str) else text
    return png_chunk("tEXt", keyword.encode("latin-1") + b"\x00" + value)


def ztxt_chunk(keyword: str, text: Union[str, bytes], method: int = 0) -> bytes:
    value = text.encode("utf-8") if isinstance(text, str) else text
    return png_chunk(
        "zTXt", keyword.encode("latin-1") + b"\x00" + bytes([method]) + zlib.compress(value, 9)
    )


def itxt_chunk(
    keyword: str,
    text: Union[str, bytes],
    compressed: bool = False,
    language: str = "en",
    translated: str = "",
    flag: Optional[int] = None,
    method: int = 0,
) -> bytes:
    value = text.encode("utf-8") if isinstance(text, str) else text
    if compressed or flag == 1:
        value = zlib.compress(value, 9)
    frame = bytes([(1 if compressed else 0) if flag is None else flag, method])
    body = (
        keyword.encode("latin-1")
        + b"\x00"
        + frame
        + language.encode("ascii")
        + b"\x00"
        + translated.encode("utf-8")
        + b"\x00"
        + value
    )
    return png_chunk("iTXt", body)


def time_chunk(
    year: int = 2026,
    month: int = 7,
    day: int = 14,
    hour: int = 18,
    minute: int = 31,
    second: int = 5,
) -> bytes:
    return png_chunk("tIME", struct.pack(">HBBBBB", year, month, day, hour, minute, second))


def png_exif_chunk(bo: str = "<") -> bytes:
    tiff = build_tiff(
        [
            (271, 2, "Acme Camera Co."),
            (305, 2, "PhotoSuite 9.2"),
            (306, 2, "2026:07:14 18:31:05"),
        ],
        gps=gps_tags(lat=dms(50, 5, 149), lon=dms(14, 25, 165)),
        bo=bo,
    )
    return png_chunk("eXIf", tiff)
