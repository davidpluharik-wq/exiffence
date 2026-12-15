"""Minimal, defensive EXIF (TIFF) reader.

Only the tags that reveal something about the owner, device, time or place are
decoded. Every offset is bounds-checked, IFD chains are loop-checked and entry
counts are capped, so a hostile or truncated APP1 segment turns into a warning
instead of a crash or a hang.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

from .model import Collector

EXIF_ID = b"Exif\x00\x00"

MAX_IFD_ENTRIES = 512
MAX_VALUE_BYTES = 65536
MAX_IFDS = 4

IFD0_TAGS: Dict[int, Tuple[str, Optional[str]]] = {
    270: ("ImageDescription", "comments"),
    271: ("Make", "author-or-owner"),
    272: ("Model", "author-or-owner"),
    274: ("Orientation", None),
    305: ("Software", "software"),
    306: ("DateTime", "timestamps"),
    315: ("Artist", "author-or-owner"),
    33432: ("Copyright", "author-or-owner"),
}

EXIF_TAGS: Dict[int, Tuple[str, Optional[str]]] = {
    36867: ("DateTimeOriginal", "timestamps"),
    36868: ("DateTimeDigitized", "timestamps"),
    36880: ("OffsetTime", None),
    36881: ("OffsetTimeOriginal", None),
    36882: ("OffsetTimeDigitized", None),
    37510: ("UserComment", "comments"),
    42016: ("ImageUniqueID", "serial-number"),
    42033: ("BodySerialNumber", "serial-number"),
    42035: ("LensMake", "author-or-owner"),
    42036: ("LensModel", "author-or-owner"),
    42037: ("LensSerialNumber", "serial-number"),
}

TAG_EXIF_IFD = 34665
TAG_GPS_IFD = 34853

GPS_LAT_REF = 1
GPS_LAT = 2
GPS_LON_REF = 3
GPS_LON = 4
GPS_ALT_REF = 5
GPS_ALT = 6
GPS_TIME = 7
GPS_DATE = 29

# TIFF type -> byte width. Type 13 (IFD pointer) is four bytes like LONG.
TYPE_SIZES: Dict[int, int] = {
    1: 1,
    2: 1,
    3: 2,
    4: 4,
    5: 8,
    6: 1,
    7: 1,
    8: 2,
    9: 4,
    10: 8,
    11: 4,
    12: 8,
    13: 4,
}


class ExifError(Exception):
    """The EXIF block is structurally invalid."""


def clean_text(text: str) -> str:
    """Collapse whitespace and drop control characters so values fit one line."""
    return " ".join(text.replace("\ufeff", "").split())


def decode_bytes(raw: bytes) -> str:
    """Decode arbitrary metadata bytes: UTF-8 when valid, Latin-1 otherwise."""
    raw = raw.split(b"\x00", 1)[0] if b"\x00" in raw else raw
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return clean_text(text)


def _u16(data: bytes, offset: int, bo: str) -> int:
    return int(struct.unpack_from(bo + "H", data, offset)[0])


def _u32(data: bytes, offset: int, bo: str) -> int:
    return int(struct.unpack_from(bo + "I", data, offset)[0])


def _i32(data: bytes, offset: int, bo: str) -> int:
    return int(struct.unpack_from(bo + "i", data, offset)[0])


Entry = Tuple[int, int, int, bytes]


def _read_ifd(tiff: bytes, offset: int, bo: str, visited: set, depth: int) -> List[Entry]:
    if depth > MAX_IFDS:
        raise ExifError("IFD nesting deeper than {} levels".format(MAX_IFDS))
    if offset in visited:
        raise ExifError("IFD loop at offset {}".format(offset))
    visited.add(offset)
    if offset < 8 or offset + 2 > len(tiff):
        raise ExifError("IFD offset {} out of bounds".format(offset))
    count = _u16(tiff, offset, bo)
    if count > MAX_IFD_ENTRIES:
        raise ExifError("IFD at offset {} has too many entries ({})".format(offset, count))
    end = offset + 2 + count * 12
    if end > len(tiff):
        raise ExifError("truncated IFD at offset {}".format(offset))
    entries: List[Entry] = []
    for index in range(count):
        base = offset + 2 + index * 12
        tag = _u16(tiff, base, bo)
        typ = _u16(tiff, base + 2, bo)
        cnt = _u32(tiff, base + 4, bo)
        field4 = tiff[base + 8 : base + 12]
        entries.append((tag, typ, cnt, field4))
    return entries


def _raw_value(tiff: bytes, bo: str, typ: int, cnt: int, field4: bytes) -> Optional[bytes]:
    size = TYPE_SIZES.get(typ)
    if size is None:
        return None
    total = size * cnt
    if total == 0:
        return b""
    if total > MAX_VALUE_BYTES:
        return None
    if total <= 4:
        return field4[:total]
    # The byte order of the offset follows the TIFF header, not the field itself.
    offset = _u32(field4, 0, bo)
    if offset < 8 or offset + total > len(tiff):
        return None
    return tiff[offset : offset + total]


def _ascii(raw: bytes) -> str:
    return decode_bytes(raw)


def _numbers(raw: bytes, bo: str, typ: int) -> List[float]:
    """Decode SHORT/LONG/RATIONAL/SRATIONAL/float arrays to numbers where possible."""
    values: List[float] = []
    if typ in (1, 6, 7):
        return [float(value) for value in raw]
    if typ == 3:
        for index in range(0, len(raw) - 1, 2):
            values.append(float(_u16(raw, index, bo)))
    elif typ == 8:
        for index in range(0, len(raw) - 1, 2):
            values.append(float(struct.unpack_from(bo + "h", raw, index)[0]))
    elif typ in (4, 13):
        for index in range(0, len(raw) - 3, 4):
            values.append(float(_u32(raw, index, bo)))
    elif typ == 9:
        for index in range(0, len(raw) - 3, 4):
            values.append(float(_i32(raw, index, bo)))
    elif typ == 5:
        for index in range(0, len(raw) - 7, 8):
            num = _u32(raw, index, bo)
            den = _u32(raw, index + 4, bo)
            values.append(float(num) / float(den) if den else float("nan"))
    elif typ == 10:
        for index in range(0, len(raw) - 7, 8):
            num = _i32(raw, index, bo)
            den = _i32(raw, index + 4, bo)
            values.append(float(num) / float(den) if den else float("nan"))
    elif typ == 11:
        for index in range(0, len(raw) - 3, 4):
            values.append(float(struct.unpack_from(bo + "f", raw, index)[0]))
    elif typ == 12:
        for index in range(0, len(raw) - 7, 8):
            values.append(float(struct.unpack_from(bo + "d", raw, index)[0]))
    return values


def _format_value(raw: bytes, bo: str, typ: int) -> str:
    if typ in (2, 1, 7):
        return _ascii(raw)
    numbers = _numbers(raw, bo, typ)
    if not numbers:
        return _ascii(raw)
    if typ in (5, 10):
        return ", ".join("{:g}".format(value) for value in numbers)
    return ", ".join("{:g}".format(value) for value in numbers)


def _decode_user_comment(raw: bytes) -> str:
    """UserComment starts with an 8-byte character code, but many writers omit it."""
    if len(raw) >= 8:
        prefix = raw[:8]
        body = raw[8:]
        if prefix == b"ASCII\x00\x00\x00":
            return decode_bytes(body)
        if prefix == b"UNICODE\x00":
            try:
                if body[:2] in (b"\xff\xfe", b"\xfe\xff"):
                    text = body.decode("utf-16")
                else:
                    text = body.decode("utf-16-be")
            except UnicodeDecodeError:
                text = body.decode("utf-16-be", "replace")
            return clean_text(text.replace("\x00", " "))
        if prefix[:3] == b"JIS":
            return clean_text(body.decode("shift_jis", "replace").replace("\x00", " "))
        if prefix == b"\x00" * 8:
            return decode_bytes(body)
    return decode_bytes(raw)


def _rational_pair(raw: Optional[bytes], bo: str, signed: bool = False) -> Optional[float]:
    if raw is None or len(raw) < 8:
        return None
    if signed:
        den = _i32(raw, 4, bo)
        num = _i32(raw, 0, bo)
    else:
        den = _u32(raw, 4, bo)
        num = _u32(raw, 0, bo)
    if den == 0:
        return None
    return num / float(den)


def _dms(values: List[float]) -> Optional[float]:
    if len(values) < 3:
        return None
    if any(value != value for value in values[:3]):  # NaN from a zero denominator
        return None
    return values[0] + values[1] / 60.0 + values[2] / 3600.0


def _trim_float(value: float, places: int) -> str:
    text = "{:.{}f}".format(value, places)
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def parse_tiff(tiff: bytes, collector: Collector) -> None:
    """Decode the EXIF tags of a TIFF block into ``collector``.

    Raises ExifError when the block cannot be parsed at all; individual bad
    values are reported as malformed-metadata warnings and skipped.
    """
    if len(tiff) < 8:
        raise ExifError("short TIFF header ({} bytes)".format(len(tiff)))
    order = tiff[:2]
    if order == b"II":
        bo = "<"
    elif order == b"MM":
        bo = ">"
    else:
        raise ExifError("bad byte order marker {!r}".format(order))
    magic = _u16(tiff, 2, bo)
    if magic != 42:
        raise ExifError("bad TIFF magic {} (expected 42)".format(magic))
    first = _u32(tiff, 4, bo)
    visited: set = set()
    ifd0 = _read_ifd(tiff, first, bo, visited, 0)

    exif_pointer: Optional[int] = None
    gps_pointer: Optional[int] = None

    for tag, typ, cnt, field4 in ifd0:
        if tag == TAG_EXIF_IFD or tag == TAG_GPS_IFD:
            raw = _raw_value(tiff, bo, typ, cnt, field4)
            if raw is None or len(raw) < 4:
                collector.warn("EXIF", "tag {} pointer is unreadable".format(tag))
                continue
            pointer = int.from_bytes(raw[:4], "little" if bo == "<" else "big")
            if pointer == 0:
                continue
            if tag == TAG_EXIF_IFD:
                exif_pointer = pointer
            else:
                gps_pointer = pointer
            continue
        spec = IFD0_TAGS.get(tag)
        if spec is None:
            continue
        name, code = spec
        raw = _raw_value(tiff, bo, typ, cnt, field4)
        if raw is None:
            collector.warn("EXIF", "{} (tag {}) value out of bounds".format(name, tag))
            continue
        if tag == 274 and typ in (1, 3, 4):
            numbers = _numbers(raw, bo, typ)
            value = ", ".join("{:g}".format(number) for number in numbers)
        else:
            value = _format_value(raw, bo, typ)
        if not value:
            collector.warn("EXIF", "{} (tag {}) is empty".format(name, tag))
            continue
        collector.add_field("EXIF", name, value)
        if code is not None:
            collector.add_finding(code, "EXIF", name, value)

    if exif_pointer is not None:
        try:
            _parse_exif_ifd(tiff, bo, exif_pointer, visited, collector)
        except ExifError as exc:
            collector.warn("EXIF", "Exif IFD: {}".format(exc))
    if gps_pointer is not None:
        try:
            _parse_gps_ifd(tiff, bo, gps_pointer, visited, collector)
        except ExifError as exc:
            collector.warn("EXIF", "GPS IFD: {}".format(exc))


def _parse_exif_ifd(tiff: bytes, bo: str, offset: int, visited: set, collector: Collector) -> None:
    entries = _read_ifd(tiff, offset, bo, visited, 1)
    for tag, typ, cnt, field4 in entries:
        spec = EXIF_TAGS.get(tag)
        if spec is None:
            continue
        name, code = spec
        raw = _raw_value(tiff, bo, typ, cnt, field4)
        if raw is None:
            collector.warn("EXIF", "{} (tag {}) value out of bounds".format(name, tag))
            continue
        if tag == 37510:
            value = _decode_user_comment(raw)
        else:
            value = _format_value(raw, bo, typ)
        if not value:
            collector.warn("EXIF", "{} (tag {}) is empty".format(name, tag))
            continue
        collector.add_field("EXIF", name, value)
        if code is not None:
            collector.add_finding(code, "EXIF", name, value)


def _parse_gps_ifd(tiff: bytes, bo: str, offset: int, visited: set, collector: Collector) -> None:
    entries = _read_ifd(tiff, offset, bo, visited, 1)
    by_tag: Dict[int, Tuple[int, int, bytes]] = {}
    for tag, typ, cnt, field4 in entries:
        by_tag[tag] = (typ, cnt, field4)

    def value_of(tag: int) -> Optional[bytes]:
        entry = by_tag.get(tag)
        if entry is None:
            return None
        typ, cnt, field4 = entry
        raw = _raw_value(tiff, bo, typ, cnt, field4)
        if raw is None:
            collector.warn("EXIF", "GPS tag {} value out of bounds".format(tag))
        return raw

    def text_of(tag: int) -> str:
        entry = by_tag.get(tag)
        if entry is None:
            return ""
        raw = value_of(tag)
        if raw is None:
            return ""
        return _format_value(raw, bo, entry[0])

    lat_ref = text_of(GPS_LAT_REF).upper()[:1]
    lon_ref = text_of(GPS_LON_REF).upper()[:1]

    lat: Optional[float] = None
    lon: Optional[float] = None
    for tag, ref, label, limit in (
        (GPS_LAT, lat_ref, "latitude", 90.0),
        (GPS_LON, lon_ref, "longitude", 180.0),
    ):
        entry = by_tag.get(tag)
        if entry is None:
            continue
        typ, cnt, field4 = entry
        raw = _raw_value(tiff, bo, typ, cnt, field4)
        if raw is None:
            continue
        numbers = _numbers(raw, bo, typ)
        decimal = _dms(numbers)
        if decimal is None:
            collector.warn("EXIF", "GPS {} is not three rationals".format(label))
            continue
        if not 0.0 <= decimal <= limit:
            collector.warn("EXIF", "GPS {} out of range".format(label))
            continue
        if decimal != 0.0 and ref in ("S", "W"):
            decimal = -decimal
        if tag == GPS_LAT:
            lat = decimal
        else:
            lon = decimal

    altitude: Optional[float] = None
    alt_entry = by_tag.get(GPS_ALT)
    if alt_entry is not None:
        typ, cnt, field4 = alt_entry
        raw = _raw_value(tiff, bo, typ, cnt, field4)
        altitude_value = _rational_pair(raw, bo, signed=(typ == 10))
        if altitude_value is None:
            collector.warn("EXIF", "GPS altitude is unreadable")
        else:
            ref_raw = value_of(GPS_ALT_REF)
            below = bool(ref_raw) and ref_raw[0] == 1
            # GPSAltitude is unsigned and the ref supplies the sign; a writer that stored a
            # negative SRATIONAL already carries the sign, so only flip positive values.
            altitude = -altitude_value if below and altitude_value > 0 else altitude_value

    if lat is not None and lon is not None:
        lat_text = "{:.6f} {}".format(lat, "S" if lat < 0 else "N")
        lon_text = "{:.6f} {}".format(lon, "W" if lon < 0 else "E")
        collector.add_field("EXIF", "GPSLatitude", lat_text)
        collector.add_field("EXIF", "GPSLongitude", lon_text)
        parts = ["{:.6f}".format(lat), "{:.6f}".format(lon)]
        if altitude is not None:
            collector.add_field("EXIF", "GPSAltitude", "{} m".format(_trim_float(altitude, 2)))
            parts.append("{} m".format(_trim_float(altitude, 2)))
        collector.add_finding("gps-location", "EXIF", "GPSLatitude/GPSLongitude", ", ".join(parts))
    elif lat is not None:
        collector.add_field("EXIF", "GPSLatitude", "{:.6f} {}".format(lat, "S" if lat < 0 else "N"))
        collector.add_finding("gps-location", "EXIF", "GPSLatitude", "{:.6f}".format(lat))
    elif lon is not None:
        collector.add_field(
            "EXIF", "GPSLongitude", "{:.6f} {}".format(lon, "W" if lon < 0 else "E")
        )
        collector.add_finding("gps-location", "EXIF", "GPSLongitude", "{:.6f}".format(lon))
    elif altitude is not None:
        collector.add_field("EXIF", "GPSAltitude", "{} m".format(_trim_float(altitude, 2)))
        collector.add_finding(
            "gps-location", "EXIF", "GPSAltitude", "{} m".format(_trim_float(altitude, 2))
        )

    date = text_of(GPS_DATE)
    time_raw = value_of(GPS_TIME)
    time_text = ""
    if time_raw is not None:
        entry = by_tag[GPS_TIME]
        numbers = _numbers(time_raw, bo, entry[0])
        if len(numbers) >= 3 and all(value == value for value in numbers[:3]):
            time_text = "{:02d}:{:02d}:{:02d} UTC".format(
                int(numbers[0]), int(numbers[1]), int(numbers[2])
            )
        else:
            collector.warn("EXIF", "GPS time is not three rationals")
    if date:
        collector.add_field("EXIF", "GPSDateStamp", date)
    if time_text:
        collector.add_field("EXIF", "GPSTimeStamp", time_text)
    stamp = " ".join(part for part in (date, time_text) if part)
    if stamp:
        name = (
            "GPSDateStamp" if date and time_text else ("GPSDateStamp" if date else "GPSTimeStamp")
        )
        collector.add_finding("timestamps", "EXIF", name, stamp)
