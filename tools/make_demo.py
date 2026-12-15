#!/usr/bin/env python3
"""Generate examples/photo.jpg and examples/diagram.png for the README examples.

Run from the project root:

    python tools/make_demo.py
    python tools/make_demo.py --check    # fail if the committed files differ

The image data comes from two embedded 1x1 canonical files: a baseline JPEG produced
by ImageMagick and a hand-built RGB PNG. Both are tiny on purpose. The privacy
metadata around them is synthetic (names, camera, serial numbers, coordinates and
timestamps are invented) and the ICC profile is a placeholder kept to prove that
colour chunks survive stripping. No external files are read.
"""

from __future__ import annotations

import argparse
import base64
import struct
import zlib
from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple, Union

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "examples"

# ImageMagick: convert -size 1x1 xc:'#3a7ca5' tiny.jpg (285 bytes, baseline, 1x1)
JPEG_BASE64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgICAgMCAgIDAwMDBAYEBAQEBAgGBgUGCQgKCgkICQkKDA8MCgsOCwkJDRENDg8QEBEQCgwSExIQEw8QEBD/"
    "2wBDAQMDAwQDBAgEBAgQCwkLEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wAARCAABAAEDAREAAhEBAxEB/"
    "8QAFAABAAAAAAAAAAAAAAAAAAAABv/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAUAQEAAAAAAAAAAAAAAAAAAAAH/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwDAQACEQMRAD8AGFUPv//Z"
)

JPEG_SOI = b"\xff\xd8"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

Value = Union[str, bytes, Sequence[int], Sequence[Tuple[int, int]]]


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
    raise ValueError("unsupported TIFF type {}".format(typ))


def _prepare(entries: Sequence[Tuple[int, int, Value]], bo: str):
    packed = []
    for tag, typ, values in sorted(entries, key=lambda item: item[0]):
        data, count = _encode(typ, values, bo)
        packed.append((tag, typ, count, data))
    return packed


def _layout(packed) -> Tuple[int, int]:
    block = 2 + 12 * len(packed) + 4
    extra = sum(len(data) + len(data) % 2 for _tag, _typ, _cnt, data in packed if len(data) > 4)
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
    ifd0: Sequence[Tuple[int, int, Value]],
    exif: Optional[Sequence[Tuple[int, int, Value]]] = None,
    gps: Optional[Sequence[Tuple[int, int, Value]]] = None,
    bo: str = "<",
) -> bytes:
    """Assemble a little- or big-endian TIFF block with up to three IFDs."""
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


def photo_tiff() -> bytes:
    ifd0 = [
        (271, 2, "Acme Camera Co."),
        (272, 2, "Acme X100"),
        (274, 3, [1]),
        (305, 2, "PhotoSuite 9.2"),
        (306, 2, "2026:07:14 20:31:05"),
        (315, 2, "Jane Example"),
        (33432, 2, "Copyright 2026 Jane Example"),
    ]
    exif = [
        (36867, 2, "2026:07:14 20:31:05"),
        (37510, 7, b"ASCII\x00\x00\x00Taken from the north bank"),
        (42033, 2, "AC100-004217"),
        (42036, 2, "Acme 35mm f/1.8"),
        (42037, 2, "L35-99812"),
    ]
    gps = [
        (1, 2, "N"),
        (2, 5, [(50, 1), (5, 1), (149, 10)]),
        (3, 2, "E"),
        (4, 5, [(14, 1), (25, 1), (165, 10)]),
        (5, 1, bytes([0])),
        (6, 5, [(255, 1)]),
        (7, 5, [(18, 1), (31, 1), (5, 1)]),
        (29, 2, "2026:07:14"),
    ]
    return build_tiff(ifd0, exif=exif, gps=gps)


# --------------------------------------------------------------------------- JPEG


def jpeg_segment(marker: int, payload: bytes) -> bytes:
    if not 2 <= len(payload) + 2 <= 0xFFFF:
        raise ValueError("segment payload does not fit a JPEG length field")
    return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload


PHOTO_XMP = (
    '<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>\n'
    '<x:xmpmeta xmlns:x="adobe:ns:meta/">\n'
    ' <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">\n'
    '  <rdf:Description rdf:about=""\n'
    '    xmlns:dc="http://purl.org/dc/elements/1.1/"\n'
    '    xmlns:xmp="http://ns.adobe.com/xap/1.0/"\n'
    '    xmp:CreateDate="2026-07-14T20:31:05+02:00"\n'
    '    xmp:CreatorTool="PhotoSuite 9.2">\n'
    "   <dc:creator><rdf:Seq><rdf:li>Jane Example</rdf:li></rdf:Seq></dc:creator>\n"
    '   <dc:rights><rdf:Alt><rdf:li xml:lang="x-default">'
    "Copyright 2026 Jane Example</rdf:li></rdf:Alt></dc:rights>\n"
    "  </rdf:Description>\n"
    " </rdf:RDF>\n"
    "</x:xmpmeta>\n"
    '<?xpacket end="w"?>'
).encode("utf-8")


def photoshop_irb_with_iptc() -> bytes:
    """Build a Photoshop 3.0 IRB block carrying an IPTC-NAA (0x0404) resource."""
    datasets = b""
    for record, dataset, text in (
        (2, 80, "Jane Example"),
        (2, 90, "Prague"),
    ):
        raw = text.encode("utf-8")
        datasets += bytes([0x1C, record, dataset]) + struct.pack(">H", len(raw)) + raw
    resource = b"8BIM" + struct.pack(">H", 0x0404) + b"\x00\x00" + struct.pack(">I", len(datasets))
    resource += datasets
    if len(datasets) % 2:
        resource += b"\x00"
    return b"Photoshop 3.0\x00" + resource


def build_photo() -> bytes:
    """Canonical 1x1 JPEG plus synthetic EXIF, XMP, ICC, IPTC, APP3 and COM."""
    base = base64.b64decode(JPEG_BASE64)
    assert base[:2] == JPEG_SOI
    # Keep the original APP0 JFIF header, then add metadata segments before the tables.
    app0_length = struct.unpack(">H", base[4:6])[0]
    split = 2 + 2 + app0_length
    icc_profile = b"EXIFFENCE-DEMO-ICC-PROFILE" + b"\x00" * 18  # 44 synthetic bytes
    segments = b"".join(
        [
            jpeg_segment(0xE1, b"Exif\x00\x00" + photo_tiff()),
            jpeg_segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + PHOTO_XMP),
            jpeg_segment(0xE2, b"ICC_PROFILE\x00" + bytes([1, 1]) + icc_profile),
            jpeg_segment(0xED, photoshop_irb_with_iptc()),
            jpeg_segment(0xE3, b"EXIFFENCE-V1"),
            jpeg_segment(0xFE, b"Resized for the family album"),
        ]
    )
    return base[:split] + segments + base[split:]


# --------------------------------------------------------------------------- PNG


def png_chunk(chunk_type: bytes, body: bytes) -> bytes:
    if len(chunk_type) != 4:
        raise ValueError("PNG chunk type must be four bytes")
    crc = zlib.crc32(chunk_type + body) & 0xFFFFFFFF
    return struct.pack(">I", len(body)) + chunk_type + body + struct.pack(">I", crc)


def diagram_exif() -> bytes:
    return build_tiff([(305, 2, "PhotoSuite 9.2"), (306, 2, "2026:07:14 18:31:05")])


def build_diagram() -> bytes:
    """1x1 RGB PNG with tEXt, zTXt, iTXt, eXIf and tIME metadata."""
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x3a\x7c\xa5", 9)
    text = (
        png_chunk(b"tEXt", b"Author\x00Jane Example")
        + png_chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(b"Draft for the public post", 9))
        + png_chunk(
            b"iTXt",
            b"Description\x00\x00\x00en\x00\x00" + b"Block diagram of the upload flow",
        )
        + png_chunk(b"eXIf", diagram_exif())
        + png_chunk(b"tIME", struct.pack(">HBBBBB", 2026, 7, 14, 18, 31, 5))
    )
    phys = png_chunk(b"pHYs", struct.pack(">IIB", 2835, 2835, 1))
    return (
        PNG_SIGNATURE
        + png_chunk(b"IHDR", ihdr)
        + text
        + phys
        + png_chunk(b"IDAT", idat)
        + png_chunk(b"IEND", b"")
    )


def generated() -> Dict[str, bytes]:
    return {"photo.jpg": build_photo(), "diagram.png": build_diagram()}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the exiffence example images.")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="output directory")
    parser.add_argument("--check", action="store_true", help="verify instead of writing")
    args = parser.parse_args(argv)
    out = Path(args.out)
    files = generated()
    if args.check:
        problems = 0
        if not out.is_dir():
            print("{} does not exist; run tools/make_demo.py".format(out))
            return 1
        expected_names = set(files)
        actual_names = {
            path.name
            for path in sorted(out.iterdir())
            if path.is_file() and path.suffix.lower() in (".jpg", ".png")
        }
        for name in sorted(expected_names - actual_names):
            print("missing    {}".format(name))
            problems += 1
        for name in sorted(actual_names - expected_names):
            print("unexpected {}".format(name))
            problems += 1
        for name in sorted(expected_names & actual_names):
            if (out / name).read_bytes() != files[name]:
                print("changed    {}".format(name))
                problems += 1
        if problems:
            print("{} is out of date; run tools/make_demo.py".format(out))
            return 1
        print("{} is up to date ({} files)".format(out, len(files)))
        return 0
    out.mkdir(parents=True, exist_ok=True)
    for name, data in sorted(files.items()):
        (out / name).write_bytes(data)
    print("wrote {} ({} files)".format(out, len(files)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
