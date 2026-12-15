"""JPEG header walking, metadata findings and scan-preserving stripping."""

from __future__ import annotations

import struct
import unittest

from exiffence.errors import ExiffenceError
from exiffence.jpeg import analyze, classify, parse_structure, strip
from exiffence.xmp import XMP_PROPERTIES

from .support import (
    EXIF_HEADER,
    JPEG_BASE,
    XMP_EXT_HEADER,
    XMP_HEADER,
    com_segment,
    exif_segment,
    icc_segment,
    iptc_from_datasets,
    iptc_segment,
    jpeg_app,
    jpeg_segment,
    jpeg_with,
    jpeg_without_jfif,
    minimal_jpeg,
    xmp_packet,
    xmp_segment,
)


def names(collection):
    return {item.name: item.value for item in collection}


def kinds(plan):
    return [item.kind for item in plan.removed]


def codes(inspection):
    return [item.code for item in inspection.findings]


def notes(inspection):
    return [item for item in inspection.findings if not item.sensitive]


def warnings(inspection):
    return [item for item in inspection.findings if item.code == "malformed-metadata"]


class JpegStructureTests(unittest.TestCase):
    def test_base_jpeg_reports_jfif_and_dimensions(self):
        structure = parse_structure(JPEG_BASE)
        self.assertEqual((structure.width, structure.height), (1, 1))
        self.assertEqual(JPEG_BASE[structure.scan_offset : structure.scan_offset + 2], b"\xff\xda")
        first = structure.segments[0]
        self.assertEqual(classify(first), ("APP0 JFIF", "jfif"))
        self.assertEqual(
            [segment.marker for segment in structure.segments],
            [0xE0, 0xDB, 0xDB, 0xC0, 0xC4, 0xC4, 0xC4, 0xC4],
        )

    def test_minimal_jpeg_without_jfif(self):
        structure = parse_structure(minimal_jpeg())
        self.assertEqual((structure.width, structure.height), (3, 2))
        inspection = analyze(minimal_jpeg(), "x.jpg")
        self.assertEqual(inspection.format, "jpeg")
        self.assertEqual((inspection.width, inspection.height), (3, 2))
        self.assertEqual(inspection.findings, [])
        self.assertEqual(inspection.fields, [])

    def test_fill_bytes_before_a_marker_belong_to_that_segment(self):
        data = b"\xff\xd8\xff\xff" + com_segment("hi") + minimal_jpeg()[2:]
        structure = parse_structure(data)
        com = structure.segments[0]
        self.assertEqual(com.marker, 0xFE)
        self.assertEqual(com.start, 2)
        plan = strip(data)
        self.assertEqual(plan.data, minimal_jpeg())
        self.assertEqual(kinds(plan), ["COM"])

    def test_standalone_tem_and_restart_markers_before_sos_are_kept(self):
        data = minimal_jpeg(extra=b"\xff\x01\xff\xd0\xff\xd7")
        structure = parse_structure(data)
        standalone = [segment.marker for segment in structure.segments if segment.standalone]
        self.assertEqual(standalone, [0x01, 0xD0, 0xD7])
        plan = strip(data)
        self.assertEqual(plan.data, data)
        self.assertEqual(plan.removed, [])
        self.assertEqual(analyze(data, "x.jpg").findings, [])

    def test_scan_bytes_are_preserved_exactly(self):
        scan = (
            b"\x11\x22\xff\x00\x33\xff\xd0\x44\xff\xff\x00\xff\xd9"
            + jpeg_segment(0xE1, EXIF_HEADER + b"not really metadata")
            + b"\xff\xfe\x00\x02trailing"
        )
        data = minimal_jpeg(scan=scan, extra=com_segment("strip me"))
        before = parse_structure(data)
        plan = strip(data)
        after = parse_structure(plan.data)
        scan_tail = data[before.scan_offset :]
        self.assertEqual(plan.data[after.scan_offset :], scan_tail)
        self.assertTrue(scan_tail.endswith(scan))
        self.assertEqual(kinds(plan), ["COM"])
        self.assertEqual(plan.removed_bytes, len(com_segment("strip me")))
        self.assertEqual(len(plan.data), len(data) - plan.removed_bytes)

    def test_scan_without_eoi_is_kept_verbatim(self):
        data = minimal_jpeg(scan=b"\x01\x02\x03\xff\x00", extra=com_segment("x"))
        plan = strip(data)
        self.assertEqual(plan.data, minimal_jpeg(scan=b"\x01\x02\x03\xff\x00"))

    def test_every_kept_segment_appears_verbatim_in_output(self):
        data = jpeg_with([exif_segment(), com_segment("note"), icc_segment(b"profile")])
        plan = strip(data)
        for marker_name in (b"JFIF\x00", b"ICC_PROFILE\x00"):
            self.assertIn(marker_name, plan.data)
        self.assertNotIn(b"Resized", plan.data)
        self.assertTrue(plan.data.startswith(JPEG_BASE[:20]))
        self.assertEqual(plan.data[-20:], JPEG_BASE[-20:])


class JpegStripTests(unittest.TestCase):
    def test_base_jpeg_with_only_jfif_is_unchanged(self):
        plan = strip(JPEG_BASE)
        self.assertEqual(plan.data, JPEG_BASE)
        self.assertEqual(plan.removed, [])
        self.assertEqual(kinds(plan), [])
        self.assertEqual(plan.removed_bytes, 0)
        inspection = analyze(JPEG_BASE, "base.jpg")
        self.assertTrue(inspection.sensitive == [])
        self.assertEqual([item.code for item in notes(inspection)], ["jfif"])

    def test_strip_removes_all_metadata_segments_and_keeps_jfif_and_icc(self):
        payloads = [
            exif_segment(),
            xmp_segment(),
            icc_segment(b"profile-bytes"),
            iptc_segment([(2, 80, b"Jane Example")]),
            jpeg_app(0xE3, b"unknown-vendor"),
            com_segment("Resized for the family album"),
        ]
        data = jpeg_with(payloads)
        structure = parse_structure(data)
        plan = strip(data)
        self.assertEqual(
            kinds(plan),
            ["APP1 Exif", "APP1 XMP", "APP13 Photoshop IRB", "APP3", "COM"],
        )
        self.assertEqual(
            plan.removed_bytes,
            sum(item.size for item in plan.removed),
        )
        self.assertEqual(len(plan.data), len(data) - plan.removed_bytes)
        self.assertEqual(
            plan.data[parse_structure(plan.data).scan_offset :], data[structure.scan_offset :]
        )
        actions = [classify(segment)[1] for segment in parse_structure(plan.data).segments]
        self.assertEqual(actions.count("jfif"), 1)
        self.assertEqual(actions.count("icc"), 1)
        self.assertEqual(set(actions), {"jfif", "icc", "structure"})
        cleaned = analyze(plan.data, "clean.jpg")
        self.assertEqual(cleaned.sensitive, [])
        self.assertEqual(cleaned.fields, [])
        self.assertEqual([item.code for item in notes(cleaned)], ["jfif", "icc-profile"])
        for item in cleaned.findings:
            self.assertIsInstance(item.value, str)

    def test_strip_is_idempotent(self):
        data = jpeg_with([exif_segment(), com_segment("note")])
        once = strip(data)
        twice = strip(once.data)
        self.assertEqual(twice.data, once.data)
        self.assertEqual(twice.removed, [])

    def test_non_icc_app2_and_non_jfif_app0_are_removed(self):
        data = jpeg_with(
            [
                jpeg_app(0xE2, b"MPF\x00junk"),
                jpeg_app(0xE0, b"JTXT\x00junk"),
                icc_segment(b"keep-me"),
                jpeg_app(0xE1, b"Vendor\x00secret"),
            ]
        )
        inspection = analyze(data, "x.jpg")
        other = [item for item in inspection.findings if item.code == "other-app-segment"]
        self.assertEqual([item.source for item in other], ["APP2", "APP0", "APP1"])
        self.assertEqual([item.value for item in other], ["8 bytes", "9 bytes", "13 bytes"])
        self.assertTrue(all(not item.sensitive for item in other))
        plan = strip(data)
        self.assertEqual(kinds(plan), ["APP2", "APP0", "APP1"])
        remaining = [classify(segment) for segment in parse_structure(plan.data).segments]
        self.assertNotIn(("APP2", "app-other"), remaining)
        self.assertIn(("APP2 ICC_PROFILE", "icc"), remaining)

    def test_app0_other_without_any_jfif(self):
        data = jpeg_without_jfif([jpeg_app(0xE0, b"OTHR\x00abc"), icc_segment(b"icc")])
        plan = strip(data)
        self.assertEqual(kinds(plan), ["APP0"])
        cleaned = analyze(plan.data, "x.jpg")
        self.assertEqual([item.code for item in notes(cleaned)], ["icc-profile"])
        self.assertEqual(cleaned.fields, [])

    def test_jfxx_app0_is_kept_and_reported(self):
        data = jpeg_with([jpeg_app(0xE0, b"JFXX\x00\x10"), com_segment("note")])
        inspection = analyze(data, "x.jpg")
        jfxx = [item for item in inspection.findings if item.code == "jfif"]
        self.assertEqual([item.source for item in jfxx], ["APP0 JFIF", "APP0 JFXX"])
        self.assertEqual(jfxx[1].value, "JFXX extension, 6 bytes")
        plan = strip(data)
        self.assertEqual(kinds(plan), ["COM"])

    def test_app13_without_photoshop_header_is_removed_as_other(self):
        data = jpeg_with([jpeg_app(0xED, b"SomeOtherApp13Payload")])
        inspection = analyze(data, "x.jpg")
        self.assertEqual(codes(inspection), ["jfif", "other-app-segment"])
        other = [item for item in inspection.notes if item.code == "other-app-segment"]
        self.assertEqual(other[0].source, "APP13")
        self.assertEqual(kinds(strip(data)), ["APP13"])

    def test_strip_output_is_valid_jpeg_for_base_structure(self):
        data = jpeg_with([exif_segment(), com_segment("x")])
        plan = strip(data)
        self.assertEqual(plan.data[:2], b"\xff\xd8")
        structure = parse_structure(plan.data)
        self.assertEqual(len(structure.segments), 8)
        self.assertEqual((structure.width, structure.height), (1, 1))


class JpegInspectTests(unittest.TestCase):
    def test_exif_fields_and_findings(self):
        data = jpeg_with([exif_segment()])
        inspection = analyze(data, "photo.jpg")
        found = names(inspection.fields)
        self.assertEqual(found["Make"], "Acme Camera Co.")
        self.assertEqual(found["GPSLatitude"], "50.087472 N")
        self.assertIn("gps-location", codes(inspection))
        self.assertTrue(inspection.sensitive)
        gps = [item for item in inspection.findings if item.code == "gps-location"]
        self.assertEqual(gps[0].value, "50.087472, 14.421250, 255 m")
        self.assertEqual(gps[0].field, "GPSLatitude/GPSLongitude")
        # JFIF, Software and other infos never count as sensitive.
        self.assertEqual([item.code for item in notes(inspection)], ["jfif", "software"])

    def test_big_endian_exif_segment(self):
        inspection = analyze(jpeg_with([exif_segment(bo=">")]), "photo.jpg")
        self.assertEqual(names(inspection.fields)["GPSLongitude"], "14.421250 E")
        gps = [item for item in inspection.findings if item.code == "gps-location"]
        self.assertEqual(gps[0].value, "50.087472, 14.421250, 255 m")

    def test_xmp_properties_are_decoded(self):
        extra = (
            "<dc:subject><rdf:Bag><rdf:li>red</rdf:li><rdf:li>blue</rdf:li></rdf:Bag></dc:subject>"
            "<exif:GPSLatitude>50,5.149N</exif:GPSLatitude>"
            "<photoshop:City>Prague</photoshop:City>"
        )
        data = jpeg_with([xmp_segment(extra=extra)])
        inspection = analyze(data, "x.jpg")
        found = names(inspection.fields)
        self.assertEqual(found["Creator"], "Jane Example")
        self.assertEqual(found["Description"], "A quiet river")
        self.assertEqual(found["Subject"], "red; blue")
        self.assertEqual(found["GPSLatitude"], "50,5.149N")
        self.assertEqual(found["City"], "Prague")
        self.assertEqual(found["CreateDate"], "2026-07-14T20:31:05+02:00")
        self.assertEqual(found["CreatorTool"], "PhotoSuite 9.2")
        packet = [item for item in inspection.findings if item.code == "xmp-metadata"]
        self.assertEqual(packet[0].value, "XMP packet, {} bytes".format(len(xmp_packet(extra))))
        self.assertTrue(packet[0].sensitive)
        self.assertIn("gps-location", codes(inspection))
        self.assertIn("software", [item.code for item in notes(inspection)])
        self.assertTrue(all(item.source == "XMP" for item in inspection.fields))

    def test_xmp_attribute_and_element_forms_are_both_found(self):
        packet = (
            b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
            b'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            b'<rdf:Description xmlns:tiff="http://ns.adobe.com/tiff/1.0/" '
            b'xmlns:dc="http://purl.org/dc/elements/1.1/" '
            b'tiff:Make="AttrMake">'
            b"<tiff:Model>ElemModel</tiff:Model>"
            b"<dc:creator><rdf:Seq><rdf:li>First &amp; Last</rdf:li></rdf:Seq></dc:creator>"
            b"</rdf:Description></rdf:RDF></x:xmpmeta>"
        )
        data = jpeg_with([jpeg_segment(0xE1, XMP_HEADER + packet)])
        found = names(analyze(data, "x.jpg").fields)
        self.assertEqual(found["Make"], "AttrMake")
        self.assertEqual(found["Model"], "ElemModel")
        self.assertEqual(found["Creator"], "First & Last")

    def test_every_known_xmp_property_produces_a_field(self):
        # One synthetic value per property proves the catalogue is wired up end to end.
        parts = []
        expected = {}
        for index, (qualified, display, _code) in enumerate(XMP_PROPERTIES):
            value = "value{}".format(index)
            parts.append("<{0}>{1}</{0}>".format(qualified, value))
            expected[display] = value
        packet = (
            b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            b"<rdf:Description>" + "".join(parts).encode("utf-8") + b"</rdf:Description></rdf:RDF>"
        )
        data = jpeg_with([jpeg_segment(0xE1, XMP_HEADER + packet)])
        found = names(analyze(data, "x.jpg").fields)
        for display, value in expected.items():
            self.assertEqual(found.get(display), value, display)

    def test_extended_xmp_is_presence_only(self):
        data = jpeg_with([jpeg_segment(0xE1, XMP_EXT_HEADER + b"extension-bytes")])
        inspection = analyze(data, "x.jpg")
        self.assertEqual(inspection.fields, [])
        self.assertEqual([item.code for item in inspection.sensitive], ["xmp-metadata"])
        self.assertEqual(inspection.sensitive[0].value, "extended XMP packet, 15 bytes")
        plan = strip(data)
        self.assertEqual(kinds(plan), ["APP1 extended XMP"])

    def test_utf8_invalid_xmp_does_not_crash(self):
        packet = b"<x:xmpmeta><tiff:Make>caf\xe9</tiff:Make></x:xmpmeta>"
        data = jpeg_with([jpeg_segment(0xE1, XMP_HEADER + packet + b"\xff")])
        inspection = analyze(data, "x.jpg")
        self.assertEqual(names(inspection.fields)["Make"], "café")

    def test_broken_exif_tiff_warns_and_does_not_crash(self):
        data = jpeg_with([jpeg_segment(0xE1, EXIF_HEADER + b"II*\x00")])
        inspection = analyze(data, "x.jpg")
        self.assertEqual(inspection.sensitive, [])
        self.assertEqual([item.code for item in warnings(inspection)], ["malformed-metadata"])
        self.assertEqual(warnings(inspection)[0].source, "EXIF")
        self.assertEqual(kinds(strip(data)), ["APP1 Exif"])

    def test_exif_with_no_tiff_data_warns(self):
        data = jpeg_with([jpeg_segment(0xE1, EXIF_HEADER)])
        inspection = analyze(data, "x.jpg")
        self.assertIn("short TIFF header", warnings(inspection)[0].value)

    def test_iptc_datasets_become_fields_and_findings(self):
        datasets = [
            (2, 80, "Jane Example".encode("utf-8")),
            (2, 90, "Prague".encode("utf-8")),
            (2, 116, "Copyright 2026 Jane Example".encode("latin-1")),
            (2, 25, "sunset".encode("utf-8")),
            (2, 55, b"20260714"),
            (2, 250, b"ignored dataset"),
            (1, 90, b"\x1b%G"),
        ]
        data = jpeg_with([iptc_segment(datasets)])
        inspection = analyze(data, "x.jpg")
        found = names(inspection.fields)
        self.assertEqual(found["By-line"], "Jane Example")
        self.assertEqual(found["City"], "Prague")
        self.assertEqual(found["CopyrightNotice"], "Copyright 2026 Jane Example")
        self.assertEqual(found["Keywords"], "sunset")
        self.assertEqual(found["DateCreated"], "20260714")
        self.assertEqual(len(inspection.fields), 5)
        self.assertTrue(all(item.source == "IPTC" for item in inspection.fields))
        presence = [item for item in inspection.findings if item.code == "iptc-metadata"]
        self.assertEqual(
            presence[0].value, "Photoshop IRB, {} bytes".format(len(iptc_from_datasets(datasets)))
        )
        self.assertEqual(codes(inspection).count("timestamps"), 1)
        self.assertIn("location", codes(inspection))
        self.assertEqual(kinds(strip(data)), ["APP13 Photoshop IRB"])

    def test_iptc_extended_length_dataset(self):
        text = b"X" * 40
        dataset = (
            bytes([0x1C, 2, 120]) + struct.pack(">H", 0x8002) + struct.pack(">H", len(text)) + text
        )
        payload = (
            b"Photoshop 3.0\x00"
            + b"8BIM"
            + struct.pack(">H", 0x0404)
            + b"\x00\x00"
            + struct.pack(">I", len(dataset))
            + dataset
        )
        data = jpeg_with([jpeg_segment(0xED, payload)])
        inspection = analyze(data, "x.jpg")
        self.assertEqual(names(inspection.fields)["Caption-Abstract"], "X" * 40)

    def test_broken_iptc_warns_but_keeps_presence_finding(self):
        data = jpeg_with([jpeg_segment(0xED, b"Photoshop 3.0\x00not-an-irb")])
        inspection = analyze(data, "x.jpg")
        self.assertIn("iptc-metadata", codes(inspection))
        presence = [item for item in inspection.findings if item.code == "iptc-metadata"]
        self.assertEqual(presence[0].value, "Photoshop IRB, 24 bytes")
        self.assertTrue(any("IPTC" in item.source for item in warnings(inspection)))
        self.assertEqual(kinds(strip(data)), ["APP13 Photoshop IRB"])

    def test_truncated_irb_resource_warns(self):
        payload = (
            b"Photoshop 3.0\x00"
            + b"8BIM"
            + struct.pack(">H", 0x0404)
            + b"\x00\x00"
            + struct.pack(">I", 9999)
            + b"short"
        )
        inspection = analyze(jpeg_with([jpeg_segment(0xED, payload)]), "x.jpg")
        self.assertTrue(any("truncated" in item.value for item in warnings(inspection)))
        self.assertIn("iptc-metadata", codes(inspection))

    def test_irb_with_utf8_iptc_value(self):
        payload = iptc_from_datasets([(2, 80, "Žofie".encode("utf-8"))])
        inspection = analyze(jpeg_with([jpeg_segment(0xED, payload)]), "x.jpg")
        self.assertEqual(names(inspection.fields)["By-line"], "Žofie")

    def test_comments_are_decoded_as_utf8_or_latin1(self):
        data = jpeg_with(
            [
                com_segment("Příliš žluťoučký kůň".encode("utf-8")),
                com_segment(b"caf\xe9 au lait"),
                com_segment(b""),
                com_segment(b"null\x00inside"),
            ]
        )
        inspection = analyze(data, "x.jpg")
        values = [item.value for item in inspection.fields]
        self.assertEqual(
            values, ["Příliš žluťoučký kůň", "café au lait", "(empty comment)", "null inside"]
        )
        comment_findings = [item for item in inspection.findings if item.code == "comments"]
        self.assertEqual([item.field for item in comment_findings], ["Comment"] * 4)
        self.assertEqual([item.source for item in comment_findings], ["JPEG COM"] * 4)
        self.assertEqual(kinds(strip(data)), ["COM"] * 4)

    def test_comments_mixed_with_exif_keep_segment_order(self):
        data = jpeg_with([com_segment("first"), exif_segment(), com_segment("second")])
        inspection = analyze(data, "x.jpg")
        self.assertEqual(
            [item.value for item in inspection.fields if item.source == "JPEG COM"],
            ["first", "second"],
        )
        self.assertEqual(kinds(strip(data)), ["COM", "APP1 Exif", "COM"])


class JpegCorruptTests(unittest.TestCase):
    def assertCorrupt(self, data: bytes, fragment: str):
        with self.assertRaises(ExiffenceError) as caught:
            parse_structure(data)
        self.assertTrue(str(caught.exception).startswith("corrupt JPEG:"), str(caught.exception))
        self.assertIn(fragment, str(caught.exception))

    def test_missing_soi(self):
        self.assertCorrupt(b"", "missing SOI")
        self.assertCorrupt(b"\xff", "missing SOI")

    def test_eoi_before_sos(self):
        self.assertCorrupt(b"\xff\xd8\xff\xd9", "EOI before SOS")

    def test_unexpected_marker_byte(self):
        self.assertCorrupt(b"\xff\xd8\x00\x00", "expected marker")

    def test_truncated_marker(self):
        self.assertCorrupt(b"\xff\xd8\xff", "truncated marker")

    def test_stuffed_byte_outside_scan(self):
        self.assertCorrupt(b"\xff\xd8\xff\x00\x00", "stuffed byte outside scan")

    def test_unexpected_soi(self):
        self.assertCorrupt(b"\xff\xd8\xff\xd8\x00\x00", "unexpected SOI")

    def test_truncated_length(self):
        self.assertCorrupt(b"\xff\xd8\xff\xe1\x00", "truncated length")

    def test_invalid_segment_length(self):
        self.assertCorrupt(b"\xff\xd8\xff\xe1\x00\x01", "invalid segment length")

    def test_truncated_segment(self):
        self.assertCorrupt(b"\xff\xd8\xff\xe1\x00\x20abc", "truncated segment FFE1")

    def test_missing_sos(self):
        data = b"\xff\xd8" + jpeg_segment(0xFE, b"x")
        self.assertCorrupt(data, "missing SOS")

    def test_no_sof_before_sos(self):
        sos = jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00")
        self.assertCorrupt(b"\xff\xd8" + sos + b"\x00", "no SOF frame header")

    def test_sos_too_short(self):
        sof = jpeg_segment(0xC0, struct.pack(">BHHBBBB", 8, 2, 3, 1, 1, 0x11, 0))
        sos = jpeg_segment(0xDA, b"\x01\x01\x00\x00")
        self.assertCorrupt(b"\xff\xd8" + sof + sos, "SOS segment too short")

    def test_sof_too_short(self):
        sof = jpeg_segment(0xC0, b"\x08\x00")
        sos = jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00")
        self.assertCorrupt(b"\xff\xd8" + sof + sos, "SOF segment too short")

    def test_zero_height_frame(self):
        sof = jpeg_segment(0xC0, struct.pack(">BHHBBBB", 8, 0, 3, 1, 1, 0x11, 0))
        sos = jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00")
        self.assertCorrupt(b"\xff\xd8" + sof + sos, "zero dimension")

    def test_zero_width_frame(self):
        sof = jpeg_segment(0xC0, struct.pack(">BHHBBBB", 8, 2, 0, 1, 1, 0x11, 0))
        sos = jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00")
        self.assertCorrupt(b"\xff\xd8" + sof + sos, "zero dimension")

    def test_strip_refuses_corrupt_file(self):
        with self.assertRaises(ExiffenceError):
            strip(b"\xff\xd8\xff\xe1\x00\x20abc")

    def test_progressive_sof_is_accepted(self):
        # SOF2 (progressive) payload: precision, height, width, 1 component, sampling.
        sof = jpeg_segment(0xC2, struct.pack(">BHHBBBB", 8, 120, 160, 1, 1, 0x11, 0))
        sos = jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00")
        data = b"\xff\xd8" + sof + sos + b"\x12\x34"
        structure = parse_structure(data)
        self.assertEqual((structure.width, structure.height), (160, 120))

    def test_unsupported_icc_short_payload_is_reported(self):
        # An APP2 payload shorter than the ICC identifier is just another APP segment.
        data = jpeg_with([jpeg_app(0xE2, b"ICC")])
        inspection = analyze(data, "x.jpg")
        self.assertEqual([item.code for item in inspection.findings], ["jfif", "other-app-segment"])
        self.assertFalse(any(item.sensitive for item in inspection.findings))


if __name__ == "__main__":
    unittest.main()
