"""End-to-end CLI behaviour: text, JSON, exit codes and overwrite safety."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from exiffence import __version__
from exiffence.cli import main
from exiffence.image import inspect_bytes, strip_bytes
from exiffence.jpeg import parse_structure
from exiffence.png import parse_structure as parse_png_structure

from .support import (
    CliResult,
    build_png,
    com_segment,
    exif_segment,
    icc_segment,
    itxt_chunk,
    jpeg_with,
    png_chunk,
    run_cli,
    temp_dir,
    text_chunk,
    time_chunk,
    write_bytes,
)

ROOT = Path(__file__).resolve().parent.parent


def dirty_jpeg() -> bytes:
    return jpeg_with([exif_segment(), icc_segment(b"profile-bytes"), com_segment("keep private")])


def clean_png() -> bytes:
    return build_png([png_chunk("pHYs", b"\x00\x00\x0b\x13\x00\x00\x0b\x13\x01")])


def dirty_png() -> bytes:
    return build_png(
        [
            text_chunk("Author", "Jane Example"),
            itxt_chunk("Comment", "a private note"),
            time_chunk(),
        ]
    )


URL = "https://example.invalid/photo"


def run_cli_tty(*argv: str, env=None) -> CliResult:
    """Like run_cli, but stdout claims to be a terminal so colour is considered."""

    class TtyIO(io.StringIO):
        def isatty(self) -> bool:
            return True

    out = TtyIO()
    err = io.StringIO()
    with mock.patch.dict(os.environ, env or {}, clear=False):
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
    return CliResult(int(code or 0), out.getvalue(), err.getvalue())


class InspectCliTests(unittest.TestCase):
    def test_version_works_before_and_after_subcommand(self):
        for argv in (("--version",), ("inspect", "--version"), ("strip", "--version")):
            with self.subTest(argv=argv):
                result = run_cli(*argv)
                self.assertEqual(result.code, 0)
                self.assertEqual(result.out, "exiffence {}\n".format(__version__))
                self.assertEqual(result.err, "")

    def test_missing_command_and_missing_files_are_usage_errors(self):
        for argv in ((), ("inspect",), ("strip", "--out", "x")):
            with self.subTest(argv=argv):
                result = run_cli(*argv)
                self.assertEqual(result.code, 2)
                self.assertIn("usage:", result.err)
                self.assertEqual(result.out, "")

    def test_inspect_clean_file_exits_zero(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "clean.png", clean_png())
            result = run_cli("inspect", str(path))
            self.assertEqual(result.code, 0)
            self.assertEqual(result.err, "")
            self.assertIn("{}: PNG 2x3, {} bytes".format(path, len(clean_png())), result.out)
            self.assertIn("  fields: none\n", result.out)
            self.assertIn("  findings: none\n", result.out)
            self.assertIn("  notes: none\n", result.out)
            self.assertIn("result: no sensitive findings", result.out)
            self.assertNotIn("\x1b[", result.out)

    def test_inspect_sensitive_file_exits_one(self):
        with temp_dir() as tmp:
            data = dirty_jpeg()
            path = write_bytes(tmp / "photo.jpg", data)
            result = run_cli("inspect", str(path))
            self.assertEqual(result.code, 1)
            self.assertEqual(result.err, "")
            self.assertIn("  findings (", result.out)
            self.assertIn("gps-location", result.out)
            self.assertIn("50.087472, 14.421250, 255 m", result.out)
            self.assertIn("strip before sharing", result.out)
            self.assertIn("  notes (3):", result.out)
            self.assertIn("icc-profile", result.out)
            self.assertIn("jfif", result.out)
            self.assertIn("software", result.out)

    def test_inspect_fail_on_never_before_and_after_subcommand(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            for argv in (
                ("inspect", str(path), "--fail-on", "never"),
                ("--fail-on", "never", "inspect", str(path)),
                ("inspect", str(path), "--fail-on=never"),
            ):
                with self.subTest(argv=argv):
                    result = run_cli(*argv)
                    self.assertEqual(result.code, 0)
                    self.assertIn("strip before sharing", result.out)

    def test_inspect_clean_file_with_fail_on_findings_stays_zero(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "clean.png", clean_png())
            result = run_cli("inspect", str(path), "--fail-on", "findings")
            self.assertEqual(result.code, 0)

    def test_inspect_json_is_stable_before_and_after_subcommand(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            first = run_cli("--json", "inspect", str(path))
            second = run_cli("inspect", str(path), "--json")
            self.assertEqual(first.code, 1)
            self.assertEqual(first.err, "")
            self.assertEqual(first.out, second.out)
            payload = json.loads(first.out)
            self.assertEqual(payload["command"], "inspect")
            self.assertEqual(payload["version"], __version__)
            self.assertEqual(set(payload), {"command", "version", "files", "summary"})
            entry = payload["files"][0]
            self.assertEqual(entry["path"], str(path))
            self.assertTrue(entry["ok"])
            self.assertEqual(entry["format"], "jpeg")
            self.assertEqual((entry["width"], entry["height"]), (1, 1))
            self.assertEqual(entry["size"], len(dirty_jpeg()))
            self.assertGreater(entry["sensitive_count"], 5)
            self.assertEqual(entry["finding_count"], entry["sensitive_count"])
            self.assertEqual(entry["note_count"], 3)
            self.assertFalse(entry["clean"])
            names = [field["name"] for field in entry["fields"]]
            self.assertIn("GPSLatitude", names)
            self.assertEqual(set(entry["fields"][0]), {"source", "name", "value"})
            self.assertEqual(
                set(entry["findings"][0]),
                {"code", "title", "severity", "sensitive", "source", "field", "value"},
            )
            self.assertEqual(
                payload["summary"],
                {
                    "files": 1,
                    "errors": 0,
                    "clean": 0,
                    "with_findings": 1,
                    "sensitive_findings": entry["sensitive_count"],
                },
            )

    def test_inspect_json_for_clean_file(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "clean.png", clean_png())
            result = run_cli("inspect", "--json", str(path))
            self.assertEqual(result.code, 0)
            payload = json.loads(result.out)
            entry = payload["files"][0]
            self.assertTrue(entry["clean"])
            self.assertEqual(entry["fields"], [])
            self.assertEqual(entry["findings"], [])
            self.assertEqual(entry["sensitive_count"], 0)
            self.assertEqual(payload["summary"]["clean"], 1)

    def test_inspect_multiple_files_text_blocks_are_separated(self):
        with temp_dir() as tmp:
            photo = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            clean = write_bytes(tmp / "clean.png", clean_png())
            result = run_cli("inspect", str(photo), str(clean))
            self.assertEqual(result.code, 1)
            self.assertTrue(result.out.startswith("{}: JPEG".format(photo)))
            self.assertIn("\n\n{}: PNG 2x3".format(clean), result.out)
            self.assertIn("result: no sensitive findings", result.out)
            self.assertIn("fields (", result.out)
            self.assertIn("fields: none", result.out)
            self.assertEqual(result.out.count("result:"), 2)

    def test_inspect_error_among_good_files_exits_two(self):
        with temp_dir() as tmp:
            clean = write_bytes(tmp / "clean.png", clean_png())
            missing = tmp / "nope.jpg"
            result = run_cli("inspect", str(missing), str(clean))
            self.assertEqual(result.code, 2)
            self.assertEqual(result.err, "")
            self.assertIn("error: {}: no such file".format(missing), result.out)
            self.assertIn("result: no sensitive findings", result.out)
            # The block order follows the argument order.
            self.assertLess(result.out.index("no such file"), result.out.index(str(clean)))

    def test_inspect_json_error_entries(self):
        with temp_dir() as tmp:
            clean = write_bytes(tmp / "clean.png", clean_png())
            missing = tmp / "nope.jpg"
            result = run_cli("inspect", "--json", str(missing), str(clean))
            self.assertEqual(result.code, 2)
            payload = json.loads(result.out)
            self.assertEqual(
                payload["files"][0],
                {"path": str(missing), "ok": False, "error": "no such file"},
            )
            self.assertTrue(payload["files"][1]["ok"])
            self.assertEqual(
                payload["summary"],
                {
                    "files": 2,
                    "errors": 1,
                    "clean": 1,
                    "with_findings": 0,
                    "sensitive_findings": 0,
                },
            )

    def test_inspect_error_kinds(self):
        with temp_dir() as tmp:
            directory = tmp / "folder"
            directory.mkdir()
            text = write_bytes(tmp / "note.txt", b"just text")
            jpeg = write_bytes(tmp / "broken.jpg", b"\xff\xd8\xff\xe1\x00\x20abc")
            png = write_bytes(
                tmp / "broken.png", build_png([text_chunk("Author", "A")])[:-1] + b"\x00"
            )
            result = run_cli("inspect", str(directory), str(text), str(jpeg), str(png), "--json")
            self.assertEqual(result.code, 2)
            payload = json.loads(result.out)
            errors = [entry["error"] for entry in payload["files"]]
            self.assertEqual(errors[0], "is a directory")
            self.assertEqual(errors[1], "unsupported format: expected JPEG or PNG")
            self.assertEqual(errors[2], "corrupt JPEG: truncated segment FFE1 at byte 2")
            self.assertTrue(errors[3].startswith("corrupt PNG: CRC mismatch in IEND chunk"))
            self.assertTrue(all(entry["ok"] is False for entry in payload["files"]))

    def test_fail_on_never_does_not_mask_errors(self):
        with temp_dir() as tmp:
            missing = tmp / "missing.png"
            result = run_cli("inspect", str(missing), "--fail-on", "never")
            self.assertEqual(result.code, 2)
            self.assertIn("no such file", result.out)

    def test_color_is_used_only_on_a_tty_and_respects_no_color(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            colored = run_cli_tty("inspect", str(path), env={"NO_COLOR": ""})
            self.assertEqual(colored.code, 1)
            self.assertIn("\x1b[", colored.out)
            plain = run_cli_tty("inspect", str(path), "--no-color", env={"NO_COLOR": ""})
            self.assertEqual(plain.code, 1)
            self.assertNotIn("\x1b[", plain.out)
            no_color_env = run_cli_tty("inspect", str(path), env={"NO_COLOR": "1"})
            self.assertNotIn("\x1b[", no_color_env.out)
            as_json = run_cli_tty("inspect", "--json", str(path), env={"NO_COLOR": ""})
            self.assertNotIn("\x1b[", as_json.out)
            json.loads(as_json.out)


class StripCliTests(unittest.TestCase):
    def test_strip_requires_out_or_in_place(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            result = run_cli("strip", str(path))
            self.assertEqual(result.code, 2)
            self.assertIn("--out DIR | --in-place", result.err)
            self.assertEqual(result.out, "")
            self.assertEqual(path.read_bytes(), dirty_jpeg())

    def test_out_and_in_place_together_are_rejected(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            result = run_cli("strip", str(path), "--out", str(tmp / "out"), "--in-place")
            self.assertEqual(result.code, 2)
            self.assertIn("not allowed with argument", result.err)
            self.assertEqual(path.read_bytes(), dirty_jpeg())

    def test_strip_out_writes_copy_and_leaves_input_untouched(self):
        with temp_dir() as tmp:
            original = dirty_jpeg()
            path = write_bytes(tmp / "photo.jpg", original)
            out = tmp / "nested" / "out"
            result = run_cli("strip", str(path), "--out", str(out))
            self.assertEqual(result.code, 0)
            self.assertEqual(result.err, "")
            self.assertEqual(
                result.out,
                "wrote photo.jpg (2 segments removed, {} bytes removed)\n".format(
                    len(original) - len(strip_bytes(original).data)
                ),
            )
            self.assertEqual(path.read_bytes(), original)
            written = out / "photo.jpg"
            self.assertEqual(written.read_bytes(), strip_bytes(original).data)
            before = parse_structure(original)
            after = parse_structure(written.read_bytes())
            self.assertEqual(
                original[before.scan_offset :], written.read_bytes()[after.scan_offset :]
            )
            cleaned = inspect_bytes(written.read_bytes(), "photo.jpg")
            self.assertEqual(cleaned.sensitive, [])
            self.assertEqual([item.code for item in cleaned.notes], ["jfif", "icc-profile"])
            self.assertEqual([p.name for p in out.iterdir()], ["photo.jpg"])

    def test_strip_png_out_summary_line(self):
        with temp_dir() as tmp:
            original = dirty_png()
            path = write_bytes(tmp / "diagram.png", original)
            out = tmp / "out"
            result = run_cli("strip", str(path), "--out", str(out))
            self.assertEqual(result.code, 0)
            self.assertEqual(
                result.out,
                "wrote diagram.png (3 chunks removed, {} bytes removed)\n".format(
                    len(original) - len(strip_bytes(original).data)
                ),
            )
            self.assertEqual(path.read_bytes(), original)
            stripped = (out / "diagram.png").read_bytes()
            self.assertEqual(inspect_bytes(stripped, "diagram.png").sensitive, [])
            before = parse_png_structure(original)
            after = parse_png_structure(stripped)
            self.assertEqual(
                [c.body for c in after.chunks if c.type == "IDAT"],
                [c.body for c in before.chunks if c.type == "IDAT"],
            )
            self.assertEqual([c.type for c in after.chunks], ["IHDR", "IDAT", "IEND"])

    def test_strip_out_multi_file_text_order(self):
        with temp_dir() as tmp:
            photo = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            png = write_bytes(tmp / "diagram.png", dirty_png())
            clean = write_bytes(tmp / "clean.png", clean_png())
            out = tmp / "out"
            result = run_cli("strip", str(photo), str(png), str(clean), "--out", str(out))
            self.assertEqual(result.code, 0)
            lines = result.out.splitlines()
            self.assertEqual(len(lines), 3)
            self.assertTrue(lines[0].startswith("wrote photo.jpg (2 segments removed, "))
            self.assertTrue(lines[1].startswith("wrote diagram.png (3 chunks removed, "))
            self.assertTrue(
                lines[2].startswith("wrote clean.png (0 chunks removed, 0 bytes removed)")
            )
            self.assertEqual(
                sorted(p.name for p in out.iterdir()), ["clean.png", "diagram.png", "photo.jpg"]
            )
            # A clean input still produces a stripped copy.
            self.assertEqual((out / "clean.png").read_bytes(), clean_png())

    def test_strip_json_payload(self):
        with temp_dir() as tmp:
            original = dirty_jpeg()
            path = write_bytes(tmp / "photo.jpg", original)
            out = tmp / "out"
            for argv in (
                ("strip", str(path), "--out", str(out), "--json"),
                ("--json", "strip", str(path), "--out", str(out), "--force"),
            ):
                with self.subTest(argv=argv):
                    result = run_cli(*argv)
                    self.assertEqual(result.code, 0)
                    payload = json.loads(result.out)
                    self.assertEqual(payload["command"], "strip")
                    self.assertEqual(payload["version"], __version__)
                    self.assertFalse(payload["in_place"])
                    self.assertEqual(payload["out"], str(out))
                    entry = payload["files"][0]
                    self.assertEqual(entry["path"], str(path))
                    self.assertTrue(entry["ok"])
                    self.assertEqual(entry["output"], str(out / "photo.jpg"))
                    self.assertEqual(entry["format"], "jpeg")
                    self.assertEqual(entry["removed_count"], 2)
                    self.assertEqual(
                        entry["removed"],
                        [
                            {"kind": "APP1 Exif", "bytes": entry["removed"][0]["bytes"]},
                            {"kind": "COM", "bytes": entry["removed"][1]["bytes"]},
                        ],
                    )
                    self.assertEqual(
                        entry["removed_bytes"], len(original) - len(strip_bytes(original).data)
                    )
                    self.assertEqual(entry["input_bytes"], len(original))
                    self.assertEqual(entry["output_bytes"], len(strip_bytes(original).data))
                    self.assertTrue(entry["changed"])
                    self.assertFalse(entry["in_place"])
                    self.assertEqual(
                        payload["summary"],
                        {
                            "files": 1,
                            "errors": 0,
                            "succeeded": 1,
                            "removed": 2,
                            "removed_bytes": entry["removed_bytes"],
                        },
                    )

    def test_strip_existing_output_requires_force(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            out = tmp / "out"
            out.mkdir()
            existing = write_bytes(out / "photo.jpg", b"existing bytes")
            refused = run_cli("strip", str(path), "--out", str(out))
            self.assertEqual(refused.code, 2)
            self.assertEqual(refused.err, "")
            self.assertIn("error: {}: output exists: {}".format(path, existing), refused.out)
            self.assertIn("--force", refused.out)
            self.assertEqual(existing.read_bytes(), b"existing bytes")
            self.assertEqual(path.read_bytes(), dirty_jpeg())

            forced = run_cli("strip", str(path), "--out", str(out), "--force")
            self.assertEqual(forced.code, 0)
            self.assertTrue(forced.out.startswith("wrote photo.jpg (2 segments removed, "))
            self.assertEqual(existing.read_bytes(), strip_bytes(dirty_jpeg()).data)

    def test_strip_existing_output_error_in_json(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            out = tmp / "out"
            existing = write_bytes(out / "photo.jpg", b"existing")
            result = run_cli("strip", "--json", str(path), "--out", str(out))
            self.assertEqual(result.code, 2)
            payload = json.loads(result.out)
            entry = payload["files"][0]
            self.assertEqual(entry["ok"], False)
            self.assertIn("output exists", entry["error"])
            self.assertEqual(payload["summary"]["errors"], 1)
            self.assertEqual(payload["summary"]["succeeded"], 0)
            self.assertEqual(existing.read_bytes(), b"existing")

    def test_out_same_directory_as_input_is_refused_even_with_force(self):
        with temp_dir() as tmp:
            original = dirty_jpeg()
            path = write_bytes(tmp / "photo.jpg", original)
            for out_arg in (str(tmp), str(tmp) + "/.", str(tmp / "sub" / "..")):
                for extra in ((), ("--force",)):
                    with self.subTest(out_arg=out_arg, extra=extra):
                        result = run_cli("strip", str(path), "--out", out_arg, *extra)
                        self.assertEqual(result.code, 2)
                        self.assertIn("refusing to overwrite input", result.err)
                        self.assertEqual(result.out, "")
                        self.assertEqual(path.read_bytes(), original)
            self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["photo.jpg"])

    def test_out_hardlink_or_symlink_to_input_is_refused_even_with_force(self):
        with temp_dir() as tmp:
            original = dirty_jpeg()
            path = write_bytes(tmp / "src" / "photo.jpg", original)
            out = tmp / "out"
            out.mkdir()
            os.link(str(path), str(out / "photo.jpg"))
            result = run_cli("strip", str(path), "--out", str(out), "--force")
            self.assertEqual(result.code, 2)
            self.assertIn("refusing to overwrite input", result.err)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual((out / "photo.jpg").read_bytes(), original)

            (out / "photo.jpg").unlink()
            os.symlink(str(path), str(out / "photo.jpg"))
            linked = run_cli("strip", str(path), "--out", str(out), "--force")
            self.assertEqual(linked.code, 2)
            self.assertIn("refusing to overwrite input", linked.err)
            self.assertEqual(path.read_bytes(), original)

    def test_duplicate_input_basenames_are_refused_before_writing(self):
        with temp_dir() as tmp:
            first = write_bytes(tmp / "a" / "photo.jpg", dirty_jpeg())
            second = write_bytes(tmp / "b" / "photo.jpg", dirty_jpeg())
            out = tmp / "out"
            result = run_cli("strip", str(first), str(second), "--out", str(out))
            self.assertEqual(result.code, 2)
            self.assertEqual(result.out, "")
            self.assertIn("duplicate input name 'photo.jpg'", result.err)
            self.assertFalse(out.exists())
            self.assertEqual(first.read_bytes(), dirty_jpeg())
            self.assertEqual(second.read_bytes(), dirty_jpeg())

    def test_out_that_is_a_file_is_refused(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            target = write_bytes(tmp / "not-a-dir", b"file")
            result = run_cli("strip", str(path), "--out", str(target))
            self.assertEqual(result.code, 2)
            self.assertIn("exists and is not a directory", result.err)
            self.assertEqual(result.out, "")
            self.assertEqual(target.read_bytes(), b"file")
            self.assertEqual(path.read_bytes(), dirty_jpeg())

    def test_strip_in_place_replaces_file_and_preserves_mode(self):
        with temp_dir() as tmp:
            original = dirty_jpeg()
            path = write_bytes(tmp / "photo.jpg", original)
            os.chmod(str(path), 0o640)
            result = run_cli("strip", str(path), "--in-place")
            self.assertEqual(result.code, 0)
            self.assertEqual(result.err, "")
            expected = strip_bytes(original)
            self.assertEqual(
                result.out,
                "stripped photo.jpg in place (2 segments removed, {} bytes removed)\n".format(
                    len(original) - len(expected.data)
                ),
            )
            self.assertEqual(path.read_bytes(), expected.data)
            self.assertEqual(os.stat(str(path)).st_mode & 0o777, 0o640)
            self.assertEqual([p.name for p in tmp.iterdir()], ["photo.jpg"])
            self.assertEqual(inspect_bytes(path.read_bytes(), "photo.jpg").sensitive, [])

    def test_strip_in_place_json(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "diagram.png", dirty_png())
            result = run_cli("strip", "--json", str(path), "--in-place")
            self.assertEqual(result.code, 0)
            payload = json.loads(result.out)
            self.assertTrue(payload["in_place"])
            self.assertIsNone(payload["out"])
            entry = payload["files"][0]
            self.assertTrue(entry["in_place"])
            self.assertEqual(entry["output"], str(path))
            self.assertEqual(entry["removed_count"], 3)
            self.assertEqual(
                [item["kind"] for item in entry["removed"]], ["PNG tEXt", "PNG iTXt", "PNG tIME"]
            )
            self.assertEqual(entry["removed"][0]["detail"], "Author")
            self.assertTrue(entry["changed"])
            self.assertEqual(payload["summary"]["removed"], 3)
            self.assertEqual(inspect_bytes(path.read_bytes(), "diagram.png").sensitive, [])

    def test_strip_in_place_clean_file_is_not_rewritten(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "clean.png", clean_png())
            os.utime(str(path), (1_700_000_000, 1_700_000_000))
            before = os.stat(str(path))
            result = run_cli("strip", str(path), "--in-place", "--json")
            self.assertEqual(result.code, 0)
            payload = json.loads(result.out)
            entry = payload["files"][0]
            self.assertFalse(entry["changed"])
            self.assertEqual(entry["removed_count"], 0)
            self.assertEqual(entry["removed_bytes"], 0)
            self.assertEqual(entry["output_bytes"], entry["input_bytes"])
            text = run_cli("strip", str(path), "--in-place")
            self.assertEqual(text.code, 0)
            self.assertEqual(
                text.out, "stripped clean.png in place (0 chunks removed, 0 bytes removed)\n"
            )
            after = os.stat(str(path))
            self.assertEqual(after.st_mtime_ns, before.st_mtime_ns)
            self.assertEqual(after.st_ino, before.st_ino)
            self.assertEqual(path.read_bytes(), clean_png())

    def test_strip_out_preserves_permission_bits(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            os.chmod(str(path), 0o604)
            out = tmp / "out"
            result = run_cli("strip", str(path), "--out", str(out))
            self.assertEqual(result.code, 0)
            self.assertEqual(os.stat(str(out / "photo.jpg")).st_mode & 0o777, 0o604)

    def test_strip_out_replaces_symlink_but_not_its_target_with_force(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            victim = write_bytes(tmp / "victim.txt", b"do not touch")
            out = tmp / "out"
            out.mkdir()
            os.symlink(str(victim), str(out / "photo.jpg"))
            refused = run_cli("strip", str(path), "--out", str(out))
            self.assertEqual(refused.code, 2)
            self.assertIn("output exists", refused.out)
            self.assertTrue((out / "photo.jpg").is_symlink())
            forced = run_cli("strip", str(path), "--out", str(out), "--force")
            self.assertEqual(forced.code, 0)
            self.assertFalse((out / "photo.jpg").is_symlink())
            self.assertEqual((out / "photo.jpg").read_bytes(), strip_bytes(dirty_jpeg()).data)
            self.assertEqual(victim.read_bytes(), b"do not touch")

    def test_strip_partial_failure_exit_two_and_continues(self):
        with temp_dir() as tmp:
            missing = tmp / "missing.jpg"
            good = write_bytes(tmp / "good.png", dirty_png())
            corrupt = write_bytes(tmp / "corrupt.jpg", b"\xff\xd8\xff\xe1\x00\x20abc")
            unsupported = write_bytes(tmp / "notes.txt", b"plain text")
            out = tmp / "out"
            result = run_cli(
                "strip", str(missing), str(good), str(corrupt), str(unsupported), "--out", str(out)
            )
            self.assertEqual(result.code, 2)
            self.assertEqual(result.err, "")
            lines = result.out.splitlines()
            self.assertEqual(len(lines), 4)
            self.assertEqual(lines[0], "error: {}: no such file".format(missing))
            self.assertTrue(lines[1].startswith("wrote good.png (3 chunks removed, "))
            self.assertEqual(
                lines[2],
                "error: {}: corrupt JPEG: truncated segment FFE1 at byte 2".format(corrupt),
            )
            self.assertEqual(
                lines[3], "error: {}: unsupported format: expected JPEG or PNG".format(unsupported)
            )
            self.assertEqual([p.name for p in out.iterdir()], ["good.png"])
            self.assertEqual(corrupt.read_bytes(), b"\xff\xd8\xff\xe1\x00\x20abc")
            self.assertFalse(any(p.name.startswith(".exiffence-") for p in out.iterdir()))
            self.assertFalse(any(p.name.startswith(".exiffence-") for p in tmp.iterdir()))

    def test_strip_json_partial_failure(self):
        with temp_dir() as tmp:
            good = write_bytes(tmp / "good.png", dirty_png())
            missing = tmp / "missing.png"
            out = tmp / "out"
            result = run_cli("strip", "--json", str(good), str(missing), "--out", str(out))
            self.assertEqual(result.code, 2)
            payload = json.loads(result.out)
            self.assertTrue(payload["files"][0]["ok"])
            self.assertEqual(
                payload["files"][1], {"path": str(missing), "ok": False, "error": "no such file"}
            )
            self.assertEqual(payload["summary"]["files"], 2)
            self.assertEqual(payload["summary"]["errors"], 1)
            self.assertEqual(payload["summary"]["succeeded"], 1)
            self.assertEqual(payload["summary"]["removed"], 3)
            self.assertEqual((out / "good.png").read_bytes(), strip_bytes(dirty_png()).data)

    def test_strip_in_place_with_corrupt_file_leaves_it_untouched(self):
        with temp_dir() as tmp:
            corrupt = write_bytes(tmp / "corrupt.png", build_png()[:-1] + b"\x00")
            good = write_bytes(tmp / "good.jpg", dirty_jpeg())
            result = run_cli("strip", str(corrupt), str(good), "--in-place")
            self.assertEqual(result.code, 2)
            self.assertIn("corrupt PNG: CRC mismatch in IEND chunk", result.out)
            self.assertTrue(corrupt.read_bytes().startswith(b"\x89PNG"))
            self.assertEqual(good.read_bytes(), strip_bytes(dirty_jpeg()).data)
            self.assertFalse(any(p.name.startswith(".exiffence-") for p in tmp.iterdir()))

    def test_strip_fail_on_is_accepted_and_ignored(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "photo.jpg", dirty_jpeg())
            out = tmp / "out"
            result = run_cli("strip", "--fail-on", "never", str(path), "--out", str(out))
            self.assertEqual(result.code, 0)
            self.assertIn("wrote photo.jpg", result.out)

    def test_running_from_another_directory_uses_basenames_in_messages(self):
        with temp_dir() as tmp:
            write_bytes(tmp / "photo.jpg", dirty_jpeg())
            write_bytes(tmp / "diagram.png", dirty_png())
            previous = os.getcwd()
            try:
                os.chdir(str(tmp))
                result = run_cli("strip", "photo.jpg", "diagram.png", "--out", "out")
                inspected = run_cli("inspect", "--json", "out/diagram.png")
            finally:
                os.chdir(previous)
            self.assertEqual(result.code, 0)
            lines = result.out.splitlines()
            self.assertTrue(lines[0].startswith("wrote photo.jpg (2 segments removed, "))
            self.assertTrue(lines[1].startswith("wrote diagram.png (3 chunks removed, "))
            self.assertNotIn(str(tmp), result.out)
            self.assertEqual(inspected.code, 0)
            self.assertEqual(json.loads(inspected.out)["files"][0]["path"], "out/diagram.png")
            self.assertTrue((tmp / "out" / "photo.jpg").is_file())

    def test_python_dash_m_entry_point(self):
        with temp_dir() as tmp:
            path = write_bytes(tmp / "diagram.png", dirty_png())
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
            env.pop("NO_COLOR", None)
            completed = subprocess.run(
                [sys.executable, "-m", "exiffence", "inspect", "--json", str(path)],
                cwd=str(tmp),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 1, completed.stderr)
            payload = json.loads(completed.stdout)
            self.assertEqual(payload["command"], "inspect")
            self.assertEqual(payload["files"][0]["sensitive_count"], 3)
            version = subprocess.run(
                [sys.executable, "-m", "exiffence", "--version"],
                cwd=str(tmp),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(version.returncode, 0)
            self.assertEqual(version.stdout.strip(), "exiffence {}".format(__version__))


class RenderTests(unittest.TestCase):
    def test_long_values_are_shortened_for_display_only(self):
        long_comment = "word " * 40
        data = jpeg_with([com_segment(long_comment)])
        inspection = inspect_bytes(data, "x.jpg")
        finding = [item for item in inspection.findings if item.code == "comments"][0]
        self.assertEqual(finding.value, " ".join(long_comment.split()))
        from exiffence.render import Palette, inspection_report, shorten

        report = inspection_report(inspection, Palette(False))
        self.assertIn("...", report)
        self.assertIn("JPEG COM: Comment", report)
        self.assertEqual(shorten("a" * 60, 20), "a" * 17 + "...")
        self.assertEqual(shorten("short", 20), "short")
        self.assertNotRegex(report, r"\x1b\[")

    def test_colored_report_can_be_disabled(self):
        from exiffence.render import Palette, inspection_report

        inspection = inspect_bytes(dirty_jpeg(), "photo.jpg")
        colored = inspection_report(inspection, Palette(True))
        plain = inspection_report(inspection, Palette(False))
        self.assertIn("\x1b[", colored)
        self.assertNotIn("\x1b[", plain)
        self.assertIn("high", plain)
        self.assertEqual(plain.count("\n"), colored.count("\n"))

    def test_strip_line_wording(self):
        from exiffence.render import strip_line

        self.assertEqual(
            strip_line("out", "a.jpg", "jpeg", 1, 1),
            "wrote a.jpg (1 segment removed, 1 byte removed)",
        )
        self.assertEqual(
            strip_line("out", "a.png", "png", 2, 100),
            "wrote a.png (2 chunks removed, 100 bytes removed)",
        )
        self.assertEqual(
            strip_line("in-place", "a.png", "png", 0, 0),
            "stripped a.png in place (0 chunks removed, 0 bytes removed)",
        )


if __name__ == "__main__":
    unittest.main()
