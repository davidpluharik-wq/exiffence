"""PNG chunk validation, text chunk decoding and CRC-checked stripping."""

from __future__ import annotations

import struct
import unittest
import zlib

from exiffence.errors import ExiffenceError
from exiffence.image import inspect_bytes, strip_bytes
from exiffence.png import analyze, parse_structure, strip

from .support import (
    PNG_SIGNATURE,
    build_png,
    itxt_chunk,
    png_chunk,
    png_exif_chunk,
    text_chunk,
    time_chunk,
    ztxt_chunk,
)


def fields_by_name(inspection):
    return {item.name: item.value for item in inspection.fields}


def codes(inspection):
    return [item.code for item in inspection.findings]


def sensitive_codes(inspection):
    return [item.code for item in inspection.findings if item.sensitive]


def kinds(plan):
    return [item.kind for item in plan.removed]


class PngStructureTests(unittest.TestCase):
    def test_minimal_png_is_clean(self):
        data = build_png()
        inspection = analyze(data, "clean.png")
        self.assertEqual(inspection.format, "png")
        self.assertEqual((inspection.width, inspection.height), (2, 3))
        self.assertEqual(inspection.findings, [])
        self.assertEqual(inspection.fields, [])

    def test_dimensions_come_from_ihdr(self):
        data = build_png(width=1600, height=900)
        inspection = analyze(data, "wide.png")
        self.assertEqual((inspection.width, inspection.height), (1600, 900))

    def test_strip_of_clean_png_is_identity(self):
        data = build_png([png_chunk("pHYs", struct.pack(">IIB", 2835, 2835, 1))])
        plan = strip(data)
        self.assertEqual(plan.data, data)
        self.assertEqual(plan.removed, [])
        self.assertEqual(plan.removed_bytes, 0)

    def test_strip_keeps_idat_exactly(self):
        idat = zlib.compress(b"\x00\x01\x02\x03\x04\x05\x06", 9)
        data = (
            PNG_SIGNATURE
            + png_chunk("IHDR", struct.pack(">IIBBBBB", 2, 1, 8, 2, 0, 0, 0))
            + text_chunk("Author", "Jane Example")
            + png_chunk("IDAT", idat)
            + png_chunk("IEND", b"")
        )
        plan = strip(data)
        after = parse_structure(plan.data)
        idats = [chunk for chunk in after.chunks if chunk.type == "IDAT"]
        self.assertEqual(len(idats), 1)
        self.assertEqual(idats[0].body, idat)
        self.assertEqual([chunk.type for chunk in after.chunks], ["IHDR", "IDAT", "IEND"])
        self.assertEqual(kinds(plan), ["PNG tEXt"])
        self.assertEqual(plan.removed_bytes, len(data) - len(plan.data))

    def test_strip_keeps_ancillary_colour_chunks(self):
        phys = png_chunk("pHYs", struct.pack(">IIB", 2835, 2835, 1))
        gama = png_chunk("gAMA", struct.pack(">I", 45455))
        custom = png_chunk("prVt", b"private ancillary")
        data = build_png(
            [phys, text_chunk("Author", "Jane Example"), gama, custom, itxt_chunk("Comment", "hi")]
        )
        plan = strip(data)
        after = parse_structure(plan.data)
        types = [chunk.type for chunk in after.chunks]
        self.assertEqual(types, ["IHDR", "pHYs", "gAMA", "prVt", "IDAT", "IEND"])
        self.assertEqual(kinds(plan), ["PNG tEXt", "PNG iTXt"])
        # Kept chunks are byte-identical to the input chunks.
        before = parse_structure(data)
        before_raw = {chunk.type: data[chunk.start : chunk.end] for chunk in before.chunks}
        for chunk in after.chunks:
            self.assertEqual(plan.data[chunk.start : chunk.end], before_raw[chunk.type])

    def test_trailing_bytes_after_iend_are_preserved(self):
        data = build_png([text_chunk("Author", "Jane Example")], trailing=b"TRAILER\xff\x00")
        structure = parse_structure(data)
        self.assertEqual(structure.trailing, b"TRAILER\xff\x00")
        plan = strip(data)
        self.assertTrue(plan.data.endswith(b"TRAILER\xff\x00"))
        self.assertEqual(len(plan.data), len(data) - plan.removed_bytes)
        self.assertEqual(kinds(plan), ["PNG tEXt"])

    def test_multiple_idat_chunks_are_preserved_in_order(self):
        data = (
            PNG_SIGNATURE
            + png_chunk("IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + png_chunk("IDAT", b"first")
            + text_chunk("Author", "Jane Example")
            + png_chunk("IDAT", b"second")
            + png_chunk("IEND", b"")
        )
        plan = strip(data)
        after = parse_structure(plan.data)
        self.assertEqual(
            [chunk.body for chunk in after.chunks if chunk.type == "IDAT"], [b"first", b"second"]
        )

    def test_strip_is_idempotent(self):
        data = build_png([text_chunk("Author", "A"), time_chunk(), png_exif_chunk()])
        once = strip(data)
        twice = strip(once.data)
        self.assertEqual(twice.data, once.data)
        self.assertEqual(twice.removed, [])

    def test_crc32_validation_runs_on_ancillary_chunks(self):
        bad = png_chunk("pHYs", b"\x00" * 9, crc=0x12345678)
        data = (
            PNG_SIGNATURE
            + png_chunk("IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + bad
            + png_chunk("IDAT", b"x")
            + png_chunk("IEND", b"")
        )
        with self.assertRaises(ExiffenceError) as caught:
            strip(data)
        self.assertIn("CRC mismatch in pHYs chunk", str(caught.exception))


class PngTextTests(unittest.TestCase):
    def test_text_chunk_fields_and_findings(self):
        data = build_png([text_chunk("Author", "Jane Example"), text_chunk("Comment", "Draft")])
        inspection = analyze(data, "x.png")
        found = fields_by_name(inspection)
        self.assertEqual(found, {"Author": "Jane Example", "Comment": "Draft"})
        self.assertEqual(sensitive_codes(inspection), ["png-text", "png-text"])
        self.assertEqual([item.source for item in inspection.findings], ["PNG tEXt", "PNG tEXt"])
        self.assertEqual([item.field for item in inspection.findings], ["Author", "Comment"])
        self.assertEqual(inspection.width, 2)

    def test_text_utf8_when_valid_and_latin1_otherwise(self):
        data = build_png(
            [
                text_chunk("Title", "Žluťoučký kůň", encoding="utf-8"),
                text_chunk("Comment", b"caf\xe9 au lait"),
                text_chunk("Empty", ""),
            ]
        )
        found = fields_by_name(analyze(data, "x.png"))
        self.assertEqual(found["Title"], "Žluťoučký kůň")
        self.assertEqual(found["Comment"], "café au lait")
        self.assertEqual(found["Empty"], "(empty)")

    def test_text_chunk_without_separator_is_warned(self):
        data = build_png([png_chunk("tEXt", b"Author Jane Example")])
        inspection = analyze(data, "x.png")
        self.assertEqual(fields_by_name(inspection), {"(unnamed)": "(empty)"})
        self.assertIn("png-text", sensitive_codes(inspection))
        self.assertTrue(any(item.code == "malformed-metadata" for item in inspection.findings))
        self.assertEqual(kinds(strip(data)), ["PNG tEXt"])

    def test_text_keyword_length_outside_spec_is_warned(self):
        long_keyword = "k" * 80
        data = build_png([text_chunk(long_keyword, "value")])
        inspection = analyze(data, "x.png")
        self.assertEqual(fields_by_name(inspection), {long_keyword: "value"})
        self.assertTrue(any("longer than 79 bytes" in item.value for item in inspection.findings))
        empty = build_png([png_chunk("tEXt", b"\x00value")])
        empty_inspection = analyze(empty, "x.png")
        self.assertEqual(fields_by_name(empty_inspection), {"(unnamed)": "value"})
        self.assertTrue(any("empty keyword" in item.value for item in empty_inspection.findings))

    def test_ztxt_is_decompressed(self):
        data = build_png([ztxt_chunk("Comment", "Draft for the public post")])
        inspection = analyze(data, "x.png")
        self.assertEqual(fields_by_name(inspection), {"Comment": "Draft for the public post"})
        self.assertEqual(sensitive_codes(inspection), ["png-text"])
        self.assertEqual(inspection.findings[0].source, "PNG zTXt")
        plan = strip(data)
        self.assertEqual(kinds(plan), ["PNG zTXt"])
        self.assertEqual(plan.removed[0].detail, "Comment")

    def test_ztxt_invalid_zlib_is_warned_but_still_removed(self):
        body = b"Comment\x00\x00" + b"this is not zlib data"
        data = build_png([png_chunk("zTXt", body)])
        inspection = analyze(data, "x.png")
        found = fields_by_name(inspection)
        self.assertIn("undecodable compressed text", found["Comment"])
        self.assertIn("png-text", sensitive_codes(inspection))
        self.assertTrue(
            any("compressed text is invalid" in item.value for item in inspection.findings)
        )
        self.assertEqual(kinds(strip(data)), ["PNG zTXt"])

    def test_ztxt_unsupported_compression_method(self):
        data = build_png([ztxt_chunk("Comment", "hello", method=1)])
        inspection = analyze(data, "x.png")
        self.assertEqual(
            fields_by_name(inspection)["Comment"], "(unsupported compression method 1)"
        )
        self.assertTrue(
            any("unsupported compression method 1" in item.value for item in inspection.findings)
        )

    def test_ztxt_missing_method_byte(self):
        data = build_png([png_chunk("zTXt", b"Comment\x00")])
        inspection = analyze(data, "x.png")
        self.assertEqual(
            fields_by_name(inspection)["Comment"], "(unreadable compressed text, 0 bytes)"
        )
        self.assertTrue(
            any("missing compression method" in item.value for item in inspection.findings)
        )

    def test_ztxt_truncated_stream_is_warned(self):
        compressed = zlib.compress(b"A" * 500, 9)
        body = b"Long\x00\x00" + compressed[: len(compressed) // 2]
        inspection = analyze(build_png([png_chunk("zTXt", body)]), "x.png")
        self.assertTrue(any("truncated" in item.value for item in inspection.findings))

    def test_ztxt_decompression_is_capped(self):
        # 1 MiB + a few bytes of zeros: output must be capped and warned about, not balloon.
        big = b"A" * (1024 * 1024 + 50)
        compressed = zlib.compress(big, 9)
        self.assertLess(len(compressed), 4000)
        body = b"Bomb\x00\x00" + compressed
        inspection = analyze(build_png([png_chunk("zTXt", body)]), "x.png")
        self.assertTrue(any("truncated at" in item.value for item in inspection.findings))
        self.assertEqual(len(fields_by_name(inspection)["Bomb"]), 1024 * 1024)

    def test_itxt_uncompressed_utf8(self):
        data = build_png(
            [
                itxt_chunk(
                    "Description", "Block diagram – upload flow", language="en", translated="Popis"
                )
            ]
        )
        inspection = analyze(data, "x.png")
        self.assertEqual(fields_by_name(inspection), {"Description": "Block diagram – upload flow"})
        finding = inspection.findings[0]
        self.assertEqual(
            (finding.code, finding.source, finding.field), ("png-text", "PNG iTXt", "Description")
        )
        self.assertTrue(finding.sensitive)

    def test_itxt_compressed(self):
        data = build_png([itxt_chunk("Comment", "compressed text here", compressed=True)])
        inspection = analyze(data, "x.png")
        self.assertEqual(fields_by_name(inspection), {"Comment": "compressed text here"})

    def test_itxt_unsupported_compression_method(self):
        data = build_png([itxt_chunk("Comment", "hello", flag=1, method=2)])
        inspection = analyze(data, "x.png")
        self.assertEqual(
            fields_by_name(inspection)["Comment"], "(unsupported compression method 2)"
        )
        self.assertTrue(
            any("unsupported compression method 2" in item.value for item in inspection.findings)
        )

    def test_itxt_bad_compressed_data(self):
        body = b"Comment\x00\x01\x00en\x00\x00" + b"garbage"
        inspection = analyze(build_png([png_chunk("iTXt", body)]), "x.png")
        self.assertIn("undecodable compressed text", fields_by_name(inspection)["Comment"])
        self.assertTrue(any("invalid" in item.value for item in inspection.findings))

    def test_itxt_malformed_headers_warn(self):
        cases = [
            b"Comment\x00\x01",  # fewer than two flag bytes
            b"Comment\x00\x00\x00en",  # no language terminator
            b"Comment\x00\x00\x00en\x00",  # no translated keyword terminator
            b"Comment\x00\x05\x00en\x00\x00text",  # invalid compression flag
        ]
        for body in cases:
            with self.subTest(body=body):
                inspection = analyze(build_png([png_chunk("iTXt", body)]), "x.png")
                found = fields_by_name(inspection)
                self.assertTrue(found["Comment"].startswith("(malformed iTXt chunk"))
                self.assertIn("png-text", sensitive_codes(inspection))
                self.assertTrue(
                    any(item.code == "malformed-metadata" for item in inspection.findings)
                )

    def test_itxt_manual_frame_without_terminator_in_keyword(self):
        body = b"Author\x00\x00\x00en\x00\x00plain text"
        inspection = analyze(build_png([png_chunk("iTXt", body)]), "x.png")
        self.assertEqual(fields_by_name(inspection), {"Author": "plain text"})

    def test_time_chunk_is_a_timestamp(self):
        data = build_png([time_chunk(2026, 7, 14, 18, 31, 5)])
        inspection = analyze(data, "x.png")
        self.assertEqual(fields_by_name(inspection), {"ModifyTime": "2026-07-14 18:31:05 UTC"})
        self.assertEqual(sensitive_codes(inspection), ["timestamps"])
        finding = inspection.findings[0]
        self.assertEqual((finding.source, finding.field), ("PNG tIME", "ModifyTime"))
        plan = strip(data)
        self.assertEqual(kinds(plan), ["PNG tIME"])
        self.assertEqual(plan.removed[0].size, 19)

    def test_time_chunk_wrong_length_is_warned(self):
        data = build_png([png_chunk("tIME", b"\x07\xea\x07")])
        inspection = analyze(data, "x.png")
        self.assertEqual(fields_by_name(inspection), {"ModifyTime": "3 bytes"})
        self.assertEqual(sensitive_codes(inspection), ["timestamps"])
        self.assertTrue(any("wrong length" in item.value for item in inspection.findings))

    def test_time_chunk_out_of_range_fields_are_warned(self):
        data = build_png([time_chunk(2026, 13, 40, 25, 61, 61)])
        inspection = analyze(data, "x.png")
        self.assertEqual(sensitive_codes(inspection), ["timestamps"])
        self.assertTrue(any("out of range" in item.value for item in inspection.findings))

    def test_ztxt_exif_time_and_text_all_stripped(self):
        data = build_png(
            [
                text_chunk("Author", "Jane Example"),
                ztxt_chunk("Comment", "Draft"),
                itxt_chunk("Description", "Flow chart"),
                time_chunk(),
                png_exif_chunk(),
                png_chunk("pHYs", struct.pack(">IIB", 1, 1, 0)),
            ]
        )
        inspection = analyze(data, "diagram.png")
        self.assertIn("gps-location", sensitive_codes(inspection))
        self.assertIn("png-text", sensitive_codes(inspection))
        plan = strip(data)
        self.assertEqual(
            kinds(plan),
            ["PNG tEXt", "PNG zTXt", "PNG iTXt", "PNG tIME", "PNG eXIf"],
        )
        cleaned = inspect_bytes(plan.data, "diagram.png")
        self.assertEqual(cleaned.sensitive, [])
        self.assertEqual(cleaned.fields, [])
        self.assertEqual(
            [chunk.type for chunk in parse_structure(plan.data).chunks],
            ["IHDR", "pHYs", "IDAT", "IEND"],
        )
        self.assertEqual(len(plan.data), len(data) - plan.removed_bytes)
        self.assertEqual(strip_bytes(data).data, plan.data)


class PngExifTests(unittest.TestCase):
    def test_exif_chunk_is_parsed_and_reported_as_info_and_gps(self):
        data = build_png([png_exif_chunk()])
        inspection = analyze(data, "x.png")
        found = fields_by_name(inspection)
        self.assertEqual(found["Make"], "Acme Camera Co.")
        self.assertEqual(found["GPSLatitude"], "50.087472 N")
        self.assertEqual(
            sensitive_codes(inspection), ["author-or-owner", "timestamps", "gps-location"]
        )
        notes = [item for item in inspection.findings if not item.sensitive]
        self.assertEqual([item.code for item in notes], ["exif-chunk", "software"])
        self.assertEqual(notes[0].value, "{} bytes".format(len(png_exif_chunk()) - 12))

    def test_exif_chunk_with_exif_prefix_is_tolerated(self):
        from .support import EXIF_HEADER, build_tiff

        tiff = build_tiff([(271, 2, "Acme")])
        data = build_png([png_chunk("eXIf", EXIF_HEADER + tiff)])
        inspection = analyze(data, "x.png")
        self.assertEqual(fields_by_name(inspection)["Make"], "Acme")

    def test_broken_exif_chunk_warns_and_is_still_removed(self):
        data = build_png([png_chunk("eXIf", b"II*\x00")])
        inspection = analyze(data, "x.png")
        self.assertEqual([item.code for item in inspection.sensitive], [])
        warning_codes = [item.code for item in inspection.findings]
        self.assertEqual(warning_codes, ["exif-chunk", "malformed-metadata"])
        self.assertTrue(any(item.source == "PNG eXIf" for item in inspection.findings))
        self.assertEqual(kinds(strip(data)), ["PNG eXIf"])


class PngCorruptTests(unittest.TestCase):
    def assertCorrupt(self, data: bytes, fragment: str):
        with self.assertRaises(ExiffenceError) as caught:
            parse_structure(data)
        self.assertTrue(str(caught.exception).startswith("corrupt PNG:"), str(caught.exception))
        self.assertIn(fragment, str(caught.exception))

    def test_bad_signature(self):
        self.assertCorrupt(b"\x89PNG\r\n\x1a\x00" + b"\x00" * 30, "bad signature")

    def test_truncated_chunk_header(self):
        self.assertCorrupt(PNG_SIGNATURE + b"\x00\x00\x00", "truncated chunk header")

    def test_truncated_chunk_body(self):
        data = PNG_SIGNATURE + struct.pack(">I", 100) + b"IHDR" + b"\x00" * 20
        self.assertCorrupt(data, "truncated IHDR chunk")

    def test_crc_mismatch_on_idat(self):
        good = build_png()
        structure = parse_structure(good)
        idat = [chunk for chunk in structure.chunks if chunk.type == "IDAT"][0]
        broken = bytearray(good)
        broken[idat.start + 8] ^= 0xFF  # flip one body byte, leave the CRC alone
        self.assertCorrupt(bytes(broken), "CRC mismatch in IDAT chunk")

    def test_missing_iend(self):
        data = (
            PNG_SIGNATURE
            + png_chunk("IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + png_chunk("IDAT", b"x")
        )
        self.assertCorrupt(data, "missing IEND")

    def test_first_chunk_must_be_ihdr(self):
        data = PNG_SIGNATURE + text_chunk("Author", "A") + png_chunk("IEND", b"")
        self.assertCorrupt(data, "first chunk is tEXt, expected IHDR")

    def test_ihdr_length_must_be_13(self):
        data = (
            PNG_SIGNATURE
            + png_chunk("IHDR", struct.pack(">IIBBBB", 1, 1, 8, 2, 0, 0))
            + png_chunk("IDAT", b"x")
            + png_chunk("IEND", b"")
        )
        self.assertCorrupt(data, "IHDR length is 12")

    def test_duplicate_ihdr(self):
        ihdr = png_chunk("IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        data = PNG_SIGNATURE + ihdr + ihdr + png_chunk("IDAT", b"x") + png_chunk("IEND", b"")
        self.assertCorrupt(data, "multiple IHDR chunks")

    def test_zero_dimensions(self):
        data = (
            PNG_SIGNATURE
            + png_chunk("IHDR", struct.pack(">IIBBBBB", 0, 1, 8, 2, 0, 0, 0))
            + png_chunk("IDAT", b"x")
            + png_chunk("IEND", b"")
        )
        self.assertCorrupt(data, "zero dimension")

    def test_missing_idat(self):
        data = (
            PNG_SIGNATURE
            + png_chunk("IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + png_chunk("IEND", b"")
        )
        self.assertCorrupt(data, "missing IDAT")

    def test_non_empty_iend(self):
        data = (
            PNG_SIGNATURE
            + png_chunk("IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + png_chunk("IDAT", b"x")
            + png_chunk("IEND", b"junk")
        )
        self.assertCorrupt(data, "IEND chunk is not empty")

    def test_invalid_chunk_type(self):
        data = PNG_SIGNATURE + struct.pack(">I", 0) + b"IH1R" + b"\x00\x00\x00\x00"
        self.assertCorrupt(data, "invalid chunk type")

    def test_chunk_length_above_png_limit(self):
        data = PNG_SIGNATURE + struct.pack(">I", 0x80000000) + b"IHDR" + b"\x00\x00\x00\x00"
        self.assertCorrupt(data, "exceeds PNG limit")

    def test_strip_and_inspect_refuse_corrupt_png(self):
        data = build_png([text_chunk("Author", "A")])
        broken = data[:-1] + bytes([data[-1] ^ 0xFF])  # IEND CRC now wrong
        for func in (strip_bytes, lambda blob: inspect_bytes(blob, "x.png")):
            with self.assertRaises(ExiffenceError):
                func(broken)

    def test_format_detection_uses_signature_not_extension(self):
        with self.assertRaises(ExiffenceError) as caught:
            inspect_bytes(b"not an image", "photo.jpg")
        self.assertIn("unsupported format", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
