"""EXIF/TIFF decoding: endianness, GPS math, text decoding and hostile inputs."""

from __future__ import annotations

import struct
import unittest

from exiffence.exif import ExifError, parse_tiff
from exiffence.model import Collector

from .support import build_tiff, dms, gps_tags


def parse(tiff: bytes) -> Collector:
    collector = Collector()
    parse_tiff(tiff, collector)
    return collector


def fields(collector: Collector):
    return {item.name: item.value for item in collector.fields}


def codes(collector: Collector):
    return [item.code for item in collector.findings if item.code != "malformed-metadata"]


def warnings(collector: Collector):
    return [item.value for item in collector.findings if item.code == "malformed-metadata"]


def ifd0_tags():
    return [
        (270, 2, "Image description here"),
        (271, 2, "Acme Camera Co."),
        (272, 2, "Acme X100"),
        (274, 3, [1]),
        (305, 2, "PhotoSuite 9.2"),
        (306, 2, "2026:07:14 20:31:05"),
        (315, 2, "Jane Example"),
        (33432, 2, "Copyright 2026 Jane Example"),
    ]


class ExifBasicTests(unittest.TestCase):
    def test_little_endian_reads_owner_and_device_tags(self):
        collector = parse(build_tiff(ifd0_tags()))
        self.assertEqual(fields(collector)["Make"], "Acme Camera Co.")
        self.assertEqual(fields(collector)["Model"], "Acme X100")
        self.assertEqual(fields(collector)["ImageDescription"], "Image description here")
        self.assertEqual(fields(collector)["Artist"], "Jane Example")
        self.assertEqual(fields(collector)["Copyright"], "Copyright 2026 Jane Example")
        self.assertEqual(fields(collector)["Software"], "PhotoSuite 9.2")
        self.assertEqual(fields(collector)["DateTime"], "2026:07:14 20:31:05")
        self.assertEqual(fields(collector)["Orientation"], "1")
        self.assertEqual(
            codes(collector),
            [
                "comments",
                "author-or-owner",
                "author-or-owner",
                "software",
                "timestamps",
                "author-or-owner",
                "author-or-owner",
            ],
        )
        self.assertEqual(warnings(collector), [])

    def test_big_endian_matches_little_endian(self):
        little = parse(build_tiff(ifd0_tags(), bo="<"))
        big = parse(build_tiff(ifd0_tags(), bo=">"))
        self.assertEqual(fields(little), fields(big))
        self.assertEqual(
            [item.code for item in little.findings], [item.code for item in big.findings]
        )

    def test_big_endian_gps(self):
        tags = gps_tags(lat=dms(50, 5, 149), lon=dms(14, 25, 165), altitude=(255, 1))
        collector = parse(build_tiff([(271, 2, "Acme")], gps=tags, bo=">"))
        gps = [item for item in collector.findings if item.code == "gps-location"]
        self.assertEqual(len(gps), 1)
        self.assertEqual(gps[0].value, "50.087472, 14.421250, 255 m")

    def test_orientation_is_a_field_without_a_finding(self):
        collector = parse(build_tiff([(274, 3, [6])]))
        self.assertEqual(fields(collector), {"Orientation": "6"})
        self.assertEqual(collector.findings, [])

    def test_exif_ifd_timestamps_comment_and_serials(self):
        tags = [
            (36867, 2, "2026:07:14 20:31:05"),
            (36868, 2, "2026:07:14 20:31:07"),
            (36880, 2, "+02:00"),
            (37510, 7, b"ASCII\x00\x00\x00Taken from the north bank"),
            (42016, 2, "0123456789abcdef"),
            (42033, 2, "AC100-004217"),
            (42035, 2, "Acme"),
            (42036, 2, "Acme 35mm f/1.8"),
            (42037, 2, "L35-99812"),
        ]
        collector = parse(build_tiff([(271, 2, "Acme")], exif=tags))
        found = fields(collector)
        self.assertEqual(found["DateTimeOriginal"], "2026:07:14 20:31:05")
        self.assertEqual(found["DateTimeDigitized"], "2026:07:14 20:31:07")
        self.assertEqual(found["OffsetTime"], "+02:00")
        self.assertEqual(found["UserComment"], "Taken from the north bank")
        self.assertEqual(found["BodySerialNumber"], "AC100-004217")
        self.assertEqual(found["LensModel"], "Acme 35mm f/1.8")
        self.assertEqual(found["LensSerialNumber"], "L35-99812")
        self.assertEqual(found["ImageUniqueID"], "0123456789abcdef")
        self.assertEqual(codes(collector).count("serial-number"), 3)
        self.assertEqual(codes(collector).count("timestamps"), 2)
        self.assertIn("comments", codes(collector))

    def test_unknown_tags_are_ignored(self):
        collector = parse(build_tiff([(271, 2, "Acme"), (40000, 2, "hidden"), (50000, 3, [7])]))
        self.assertEqual(fields(collector), {"Make": "Acme"})
        self.assertEqual(codes(collector), ["author-or-owner"])

    def test_long_ascii_value_lives_out_of_line(self):
        text = "A" * 80
        collector = parse(build_tiff([(315, 2, text)]))
        self.assertEqual(fields(collector)["Artist"], text)

    def test_multi_value_short_and_long_tags(self):
        # A numeric tag stored outside the four-byte field, formatted as a list.
        collector = parse(build_tiff([(274, 3, [1, 2, 3])]))
        self.assertEqual(fields(collector)["Orientation"], "1, 2, 3")


class ExifTextTests(unittest.TestCase):
    def decode_comment(self, raw: bytes) -> str:
        collector = parse(build_tiff([(271, 2, "Acme")], exif=[(37510, 7, raw)]))
        return fields(collector).get("UserComment", "")

    def test_unicode_user_comment_without_bom(self):
        text = "Žluťoučký kůň"
        value = self.decode_comment(b"UNICODE\x00" + text.encode("utf-16-be"))
        self.assertEqual(value, text)

    def test_unicode_user_comment_with_bom(self):
        text = "Überblick"
        raw = b"UNICODE\x00" + b"\xff\xfe" + text.encode("utf-16-le")
        self.assertEqual(self.decode_comment(raw), text)

    def test_user_comment_plain_utf8_without_prefix(self):
        value = self.decode_comment("Příliš žluťoučký".encode("utf-8"))
        self.assertEqual(value, "Příliš žluťoučký")

    def test_user_comment_with_null_character_code(self):
        value = self.decode_comment(b"\x00" * 8 + b"  plain comment \x00\x00")
        self.assertEqual(value, "plain comment")

    def test_ascii_field_falls_back_to_latin1(self):
        # Invalid UTF-8 in an ASCII tag must not crash; Latin-1 is the safety net.
        tiff = bytearray(build_tiff([(271, 2, "X" * 12)]))
        index = tiff.find(b"X" * 12)
        tiff[index : index + 12] = b"caf\xe9" + b" " * 8
        parsed = parse(bytes(tiff))
        self.assertEqual(fields(parsed)["Make"], "café")
        self.assertTrue(all(not item.value.endswith("\x00") for item in parsed.fields))

    def test_whitespace_is_collapsed_in_values(self):
        collector = parse(build_tiff([(270, 2, "  line one\n\tline two  ")]))
        self.assertEqual(fields(collector)["ImageDescription"], "line one line two")


class ExifGpsTests(unittest.TestCase):
    def test_north_east_coordinates_and_altitude(self):
        tags = gps_tags(
            lat=dms(50, 5, 149),
            lon=dms(14, 25, 165),
            altitude=(255, 1),
            date="2026:07:14",
            time=[(18, 1), (31, 1), (5, 1)],
        )
        collector = parse(build_tiff([(271, 2, "Acme")], gps=tags))
        found = fields(collector)
        self.assertEqual(found["GPSLatitude"], "50.087472 N")
        self.assertEqual(found["GPSLongitude"], "14.421250 E")
        self.assertEqual(found["GPSAltitude"], "255 m")
        gps = [item for item in collector.findings if item.code == "gps-location"]
        self.assertEqual(len(gps), 1)
        self.assertEqual(gps[0].value, "50.087472, 14.421250, 255 m")
        self.assertEqual(gps[0].severity, "high")
        self.assertTrue(gps[0].sensitive)
        stamps = [item for item in collector.findings if item.code == "timestamps"]
        self.assertEqual([item.value for item in stamps], ["2026:07:14 18:31:05 UTC"])
        self.assertEqual(found["GPSTimeStamp"], "18:31:05 UTC")

    def test_south_west_negative_and_below_sea_level(self):
        tags = gps_tags(
            lat=dms(10, 30, 0),
            lat_ref="S",
            lon=dms(20, 15, 0),
            lon_ref="W",
            altitude=(125, 10),
            below_sea=1,
        )
        collector = parse(build_tiff([], gps=tags))
        found = fields(collector)
        self.assertEqual(found["GPSLatitude"], "-10.500000 S")
        self.assertEqual(found["GPSLongitude"], "-20.250000 W")
        self.assertEqual(found["GPSAltitude"], "-12.5 m")
        gps = [item for item in collector.findings if item.code == "gps-location"]
        self.assertEqual(gps[0].value, "-10.500000, -20.250000, -12.5 m")

    def test_zero_coordinate_with_south_ref_is_not_negative_zero(self):
        tags = gps_tags(lat=dms(0, 0, 0), lat_ref="S", lon=dms(0, 0, 0), lon_ref="W")
        collector = parse(build_tiff([], gps=tags))
        gps = [item for item in collector.findings if item.code == "gps-location"]
        self.assertEqual(gps[0].value, "0.000000, 0.000000")

    def test_missing_ref_defaults_to_positive(self):
        # Only latitude tags: ref absent, so the hemisphere stays positive.
        tags = [(2, 5, dms(12, 0, 0))]
        collector = parse(build_tiff([], gps=tags))
        gps = [item for item in collector.findings if item.code == "gps-location"]
        self.assertEqual(gps[0].value, "12.000000")
        self.assertEqual(fields(collector)["GPSLatitude"], "12.000000 N")

    def test_altitude_only_as_signed_rational(self):
        tags = [(5, 1, bytes([1])), (6, 10, [(-5, 2)])]
        # GPSAltitudeRef says "below sea level"; a signed value must not flip twice.
        collector = parse(build_tiff([], gps=tags))
        gps = [item for item in collector.findings if item.code == "gps-location"]
        self.assertEqual(gps[0].value, "-2.5 m")
        self.assertEqual(fields(collector)["GPSAltitude"], "-2.5 m")

    def test_altitude_only_positive_short_rational(self):
        tags = [(6, 5, [(1500, 1)])]
        collector = parse(build_tiff([], gps=tags))
        gps = [item for item in collector.findings if item.code == "gps-location"]
        self.assertEqual(gps[0].value, "1500 m")

    def test_out_of_range_latitude_is_ignored_with_warning(self):
        tags = gps_tags(lat=dms(95, 0, 0), lon=dms(14, 0, 0))
        collector = parse(build_tiff([], gps=tags))
        self.assertTrue(any("out of range" in text for text in warnings(collector)))
        # The rejected latitude is dropped, but the valid longitude still produces a finding.
        gps = [item for item in collector.findings if item.code == "gps-location"]
        self.assertEqual([item.value for item in gps], ["14.000000"])
        self.assertEqual(fields(collector)["GPSLongitude"], "14.000000 E")
        self.assertNotIn("GPSLatitude", fields(collector))

    def test_zero_denominator_is_reported_as_malformed(self):
        tags = [(1, 2, "N"), (2, 5, [(50, 1), (0, 0), (0, 0)])]
        collector = parse(build_tiff([], gps=tags))
        self.assertEqual([item for item in collector.findings if item.code == "gps-location"], [])
        self.assertTrue(any("three rationals" in text for text in warnings(collector)))

    def test_short_coordinate_arrays_warn(self):
        tags = [(2, 5, [(50, 1)])]
        collector = parse(build_tiff([], gps=tags))
        self.assertEqual([item for item in collector.findings if item.code == "gps-location"], [])
        self.assertTrue(any("three rationals" in text for text in warnings(collector)))

    def test_unreadable_altitude_warns(self):
        tags = [(6, 5, [(255, 0)])]
        collector = parse(build_tiff([], gps=tags))
        self.assertTrue(any("altitude" in text for text in warnings(collector)))
        self.assertEqual([item for item in collector.findings if item.code == "gps-location"], [])

    def test_gps_date_only_is_a_timestamp(self):
        tags = gps_tags(date="2026:07:14")
        collector = parse(build_tiff([], gps=tags))
        stamps = [item for item in collector.findings if item.code == "timestamps"]
        self.assertEqual(stamps[0].value, "2026:07:14")
        self.assertEqual(stamps[0].field, "GPSDateStamp")

    def test_bad_gps_time_warns(self):
        tags = [(7, 5, [(18, 1)])]
        collector = parse(build_tiff([], gps=tags))
        stamps = [item for item in collector.findings if item.code == "timestamps"]
        self.assertEqual(stamps, [])
        self.assertTrue(any("GPS time" in text for text in warnings(collector)))


class ExifMalformedTests(unittest.TestCase):
    def test_short_header_raises(self):
        with self.assertRaises(ExifError):
            parse(b"II*\x00")

    def test_bad_byte_order_raises(self):
        with self.assertRaises(ExifError) as caught:
            parse(b"XX\x00\x2a\x00\x00\x00\x08")
        self.assertIn("byte order", str(caught.exception))

    def test_bad_magic_raises(self):
        with self.assertRaises(ExifError) as caught:
            parse(b"II\x01\x00\x00\x00\x00\x08")
        self.assertIn("magic", str(caught.exception))

    def test_first_ifd_out_of_bounds_raises(self):
        with self.assertRaises(ExifError):
            parse(b"II*\x00\xff\xff\xff\xff")

    def test_first_ifd_offset_inside_header_is_rejected(self):
        with self.assertRaises(ExifError):
            parse(b"II*\x00\x04\x00\x00\x00" + b"\x00" * 16)

    def test_truncated_ifd_raises(self):
        tiff = b"II*\x00\x08\x00\x00\x00" + struct.pack("<H", 4) + b"\x00" * 12
        with self.assertRaises(ExifError) as caught:
            parse(tiff)
        self.assertIn("truncated", str(caught.exception))

    def test_too_many_ifd_entries_raises(self):
        tiff = b"II*\x00\x08\x00\x00\x00" + struct.pack("<H", 513)
        with self.assertRaises(ExifError) as caught:
            parse(tiff)
        self.assertIn("too many entries", str(caught.exception))

    def test_exif_pointer_loop_is_warned_not_followed(self):
        loops = bytearray(build_tiff([(271, 2, "Acme")], exif=[(36867, 2, "2026:07:14 20:31:05")]))
        # Point the Exif IFD pointer (tag 0x8769) back at IFD0 (offset 8).
        marker = b"\x69\x87\x04\x00\x01\x00\x00\x00"
        index = loops.find(marker)
        self.assertNotEqual(index, -1)
        loops[index + 8 : index + 12] = struct.pack("<I", 8)
        collector = parse(bytes(loops))
        self.assertEqual(fields(collector)["Make"], "Acme")
        self.assertNotIn("DateTimeOriginal", fields(collector))
        self.assertTrue(any("loop" in text for text in warnings(collector)))

    def test_gps_pointer_loop_is_warned_not_followed(self):
        looped = bytearray(build_tiff([(271, 2, "Acme")], gps=gps_tags(lat=dms(1, 0, 0))))
        marker = b"\x25\x88\x04\x00\x01\x00\x00\x00"  # tag 34853, LONG, count 1
        index = looped.find(marker)
        self.assertNotEqual(index, -1)
        looped[index + 8 : index + 12] = struct.pack("<I", 8)
        collector = parse(bytes(looped))
        self.assertEqual(fields(collector)["Make"], "Acme")
        self.assertTrue(any("GPS IFD" in text and "loop" in text for text in warnings(collector)))

    def test_bad_exif_pointer_keeps_ifd0_fields(self):
        bad = bytearray(build_tiff([(271, 2, "Acme")], exif=[(36867, 2, "2026:07:14 20:31:05")]))
        index = bad.find(b"\x69\x87\x04\x00\x01\x00\x00\x00")
        bad[index + 8 : index + 12] = struct.pack("<I", 60000)
        collector = parse(bytes(bad))
        self.assertEqual(fields(collector)["Make"], "Acme")
        self.assertTrue(any("Exif IFD" in text for text in warnings(collector)))

    def test_out_of_bounds_tag_value_warns_and_continues(self):
        broken = bytearray(
            build_tiff([(271, 2, "Acme Camera Co."), (272, 2, "Acme X100 Long Name")])
        )
        # Model (0x0110) is the second sorted tag; point its value outside the block.
        index = broken.find(b"\x10\x01\x02\x00")
        self.assertNotEqual(index, -1)
        broken[index + 8 : index + 12] = struct.pack("<I", 60000)
        collector = parse(bytes(broken))
        self.assertEqual(fields(collector).get("Make"), "Acme Camera Co.")
        self.assertNotIn("Model", fields(collector))
        self.assertTrue(
            any("Model" in text and "out of bounds" in text for text in warnings(collector))
        )

    def test_missing_exif_subifd_pointer_is_not_a_finding(self):
        tags = build_tiff([(271, 2, "Acme")])
        collector = parse(tags)
        self.assertEqual(warnings(collector), [])


if __name__ == "__main__":
    unittest.main()
