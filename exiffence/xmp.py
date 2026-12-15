"""Extract known privacy-relevant properties from an XMP packet.

The packet is XML, but a full XML parser would add little: XMP property names are
fixed, qualified names and writers disagree about whether a property is an attribute
on ``rdf:Description`` or a child element holding an ``rdf:Bag``/``rdf:Seq``. The
patterns below accept both shapes and never raise on malformed markup.
"""

from __future__ import annotations

import html
import re
from typing import List, Pattern, Tuple

from .model import Collector

# (qualified name, display name, finding code)
XMP_PROPERTIES: List[Tuple[str, str, str]] = [
    ("exif:GPSLatitude", "GPSLatitude", "gps-location"),
    ("exif:GPSLongitude", "GPSLongitude", "gps-location"),
    ("exif:GPSAltitude", "GPSAltitude", "gps-location"),
    ("exif:DateTimeOriginal", "DateTimeOriginal", "timestamps"),
    ("exifEX:BodySerialNumber", "BodySerialNumber", "serial-number"),
    ("exifEX:LensSerialNumber", "LensSerialNumber", "serial-number"),
    ("exifEX:LensModel", "LensModel", "author-or-owner"),
    ("aux:SerialNumber", "SerialNumber", "serial-number"),
    ("aux:Lens", "Lens", "author-or-owner"),
    ("xmpMM:DocumentID", "DocumentID", "serial-number"),
    ("xmpMM:InstanceID", "InstanceID", "serial-number"),
    ("xmpMM:OriginalDocumentID", "OriginalDocumentID", "serial-number"),
    ("dc:creator", "Creator", "author-or-owner"),
    ("dc:rights", "Rights", "author-or-owner"),
    ("dc:publisher", "Publisher", "author-or-owner"),
    ("dc:title", "Title", "comments"),
    ("dc:description", "Description", "comments"),
    ("dc:subject", "Subject", "comments"),
    ("xmpRights:Owner", "Owner", "author-or-owner"),
    ("photoshop:AuthorsPosition", "AuthorsPosition", "author-or-owner"),
    ("photoshop:Credit", "Credit", "author-or-owner"),
    ("photoshop:Source", "Source", "author-or-owner"),
    ("photoshop:DateCreated", "DateCreated", "timestamps"),
    ("photoshop:Headline", "Headline", "comments"),
    ("photoshop:Instructions", "Instructions", "comments"),
    ("photoshop:City", "City", "location"),
    ("photoshop:State", "State", "location"),
    ("photoshop:Country", "Country", "location"),
    ("Iptc4xmpCore:Location", "Location", "location"),
    ("tiff:Make", "Make", "author-or-owner"),
    ("tiff:Model", "Model", "author-or-owner"),
    ("tiff:Software", "Software", "software"),
    ("xmp:CreatorTool", "CreatorTool", "software"),
    ("xmp:CreateDate", "CreateDate", "timestamps"),
    ("xmp:ModifyDate", "ModifyDate", "timestamps"),
    ("xmp:MetadataDate", "MetadataDate", "timestamps"),
]

_LI = re.compile(r"<rdf:li\b[^>]*>(.*?)</rdf:li>", re.DOTALL)
_TAG = re.compile(r"<[^>]+>")
_NAME_CHAR = r"A-Za-z0-9_:-"


def _patterns(qualified: str) -> Tuple[Pattern[str], Pattern[str]]:
    name = re.escape(qualified)
    attribute = re.compile(
        r"(?<![" + _NAME_CHAR + r"])" + name + r"\s*=\s*(?:\"([^\"]*)\"|'([^']*)')"
    )
    element = re.compile(
        r"<" + name + r"(?:\s[^>]*)?>(.*?)</" + name + r"\s*>",
        re.DOTALL,
    )
    return attribute, element


def _text(fragment: str) -> str:
    text = html.unescape(_TAG.sub(" ", fragment))
    return " ".join(text.replace("\x00", " ").split())


def _values(xml: str, qualified: str) -> List[str]:
    attribute, element = _patterns(qualified)
    found: List[str] = []
    for match in attribute.finditer(xml):
        raw = match.group(1) if match.group(1) is not None else match.group(2)
        value = " ".join(html.unescape(raw or "").replace("\x00", " ").split())
        if value:
            found.append(value)
    for match in element.finditer(xml):
        inner = match.group(1)
        items = _LI.findall(inner)
        if not items:
            items = [inner]
        for item in items:
            value = _text(item)
            if value:
                found.append(value)
    unique: List[str] = []
    for value in found:
        if value not in unique:
            unique.append(value)
    return unique


def decode_packet(packet: bytes) -> str:
    try:
        return packet.decode("utf-8")
    except UnicodeDecodeError:
        return packet.decode("latin-1")


def parse_xmp(packet: bytes, collector: Collector) -> None:
    """Decode known XMP properties into fields and findings."""
    xml = decode_packet(packet)
    for qualified, name, code in XMP_PROPERTIES:
        values = _values(xml, qualified)
        if not values:
            continue
        value = "; ".join(values)
        collector.add_field("XMP", name, value)
        collector.add_finding(code, "XMP", name, value)
