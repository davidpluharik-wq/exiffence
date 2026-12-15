"""Demo files, README examples and packaging documentation stay in sync."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

from exiffence.image import inspect_bytes, strip_bytes
from exiffence.model import FINDING_DEFS

ROOT = Path(__file__).resolve().parent.parent


class DemoFileTests(unittest.TestCase):
    def run_tool(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_make_demo_check_passes(self):
        proc = self.run_tool("tools/make_demo.py", "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_expected_demo_files_exist(self):
        files = sorted(path.name for path in (ROOT / "examples").iterdir())
        self.assertEqual(files, ["diagram.png", "photo.jpg"])

    def test_photo_demo_has_expected_report_shape(self):
        data = (ROOT / "examples" / "photo.jpg").read_bytes()
        item = inspect_bytes(data, "examples/photo.jpg")
        self.assertEqual(
            (item.format, item.width, item.height, item.size), ("jpeg", 1, 1, len(data))
        )
        self.assertEqual(len(item.fields), 24)
        self.assertEqual(len(item.sensitive), 20)
        self.assertEqual(len(item.notes), 5)
        codes = {finding.code for finding in item.sensitive}
        self.assertEqual(
            codes,
            {
                "gps-location",
                "serial-number",
                "author-or-owner",
                "location",
                "timestamps",
                "comments",
                "xmp-metadata",
                "iptc-metadata",
            },
        )
        for finding in item.findings:
            self.assertIn(finding.code, FINDING_DEFS)
            self.assertEqual(finding.severity, FINDING_DEFS[finding.code][1])
            self.assertEqual(finding.sensitive, FINDING_DEFS[finding.code][2])

    def test_diagram_demo_has_expected_report_shape(self):
        data = (ROOT / "examples" / "diagram.png").read_bytes()
        item = inspect_bytes(data, "examples/diagram.png")
        self.assertEqual(
            (item.format, item.width, item.height, item.size), ("png", 1, 1, len(data))
        )
        self.assertEqual(len(item.fields), 6)
        self.assertEqual(len(item.sensitive), 5)
        self.assertEqual(len(item.notes), 2)
        self.assertEqual({finding.code for finding in item.sensitive}, {"png-text", "timestamps"})

    def test_stripping_demo_files_leaves_them_clean(self):
        photo = strip_bytes((ROOT / "examples" / "photo.jpg").read_bytes())
        self.assertEqual(len(photo.removed), 5)
        self.assertEqual(photo.removed_bytes, 1350)
        clean_photo = inspect_bytes(photo.data, "photo.jpg")
        self.assertEqual(clean_photo.sensitive, [])
        self.assertEqual({field.name for field in clean_photo.fields}, set())
        self.assertEqual({finding.code for finding in clean_photo.notes}, {"jfif", "icc-profile"})

        diagram = strip_bytes((ROOT / "examples" / "diagram.png").read_bytes())
        self.assertEqual(len(diagram.removed), 5)
        self.assertEqual(diagram.removed_bytes, 252)
        clean_diagram = inspect_bytes(diagram.data, "diagram.png")
        self.assertEqual(clean_diagram.findings, [])
        self.assertEqual(clean_diagram.fields, [])

    def test_check_readme_script_matches_current_output(self):
        proc = self.run_tool("scripts/check_readme.py")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("documented command blocks match real output", proc.stdout)

    def test_readme_shows_ci_badge(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(
            "https://github.com/davidpluharik-wq/exiffence/actions/workflows/ci.yml/badge.svg",
            readme,
        )

    def test_readme_is_shipped_as_project_readme(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('readme = "README.md"', pyproject)
        self.assertIn('exiffence = "exiffence.cli:main"', pyproject)
        self.assertIn('license-files = ["LICENSE"]', pyproject)

    def test_publish_script_is_executable_and_targets_repository(self):
        script = ROOT / "publish.sh"
        self.assertTrue(script.stat().st_mode & 0o111)
        text = script.read_text(encoding="utf-8")
        self.assertIn('REPO="davidpluharik-wq/exiffence"', text)
        self.assertIn("v0.1.0", text)
        self.assertIn('"offline"', text)


if __name__ == "__main__":
    unittest.main()
