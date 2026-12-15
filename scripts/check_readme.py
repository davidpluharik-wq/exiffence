#!/usr/bin/env python3
"""Verify that every command block in README.md matches real output.

The README's examples are captured output, not sketches. This script re-runs each
documented command against examples/ and fails if the text drifted. The strip example
is pointed at a fresh temporary directory, because its output prints basenames only.

Usage:
    python scripts/check_readme.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
DEMO_OUT = "/tmp/exiffence-demo"


def console_blocks(text: str) -> List[str]:
    parts = text.split("```console\n")
    return [part.split("```")[0] for part in parts[1:]]


def run(*args: str, allowed=(0,)) -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "exiffence", *args, "--no-color"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if proc.returncode not in allowed:
        raise SystemExit(
            "command failed: exiffence {}\nexit {}\n{}".format(
                " ".join(args), proc.returncode, proc.stderr
            )
        )
    return proc.stdout


def expected_blocks() -> List[Tuple[str, str]]:
    with tempfile.TemporaryDirectory(prefix="exiffence-readme-") as tmp:
        strip_output = run(
            "strip",
            "examples/photo.jpg",
            "examples/diagram.png",
            "--out",
            tmp,
        )
    photo_output = run("inspect", "examples/photo.jpg", allowed=(0, 1))
    diagram_output = run("inspect", "examples/diagram.png", allowed=(0, 1))
    return [
        (
            "inspect-photo",
            "$ exiffence inspect examples/photo.jpg\n" + photo_output,
        ),
        (
            "strip",
            "$ exiffence strip examples/photo.jpg examples/diagram.png --out {}\n".format(DEMO_OUT)
            + strip_output,
        ),
        (
            "inspect-diagram",
            "$ exiffence inspect examples/diagram.png\n" + diagram_output,
        ),
    ]


def main() -> int:
    documented = console_blocks(README.read_text(encoding="utf-8"))
    expected = expected_blocks()

    failures = 0
    checked = 0
    for label, wanted in expected:
        if wanted not in documented:
            failures += 1
            print("DRIFT  {}".format(label))
            closest = _closest(documented, wanted)
            for real, shown in zip(wanted.splitlines(), closest.splitlines()):
                if real != shown:
                    print("   real: {}".format(real))
                    print("   README: {}".format(shown))
            if len(wanted.splitlines()) != len(closest.splitlines()):
                print(
                    "   (real has {} lines, README block has {})".format(
                        len(wanted.splitlines()), len(closest.splitlines())
                    )
                )
            continue
        checked += 1

    print("{} of {} documented command blocks match real output".format(checked, len(expected)))
    return 1 if failures else 0


def _closest(blocks: List[str], wanted: str) -> str:
    """The block that shares the most lines with the expected one, for a readable diff."""

    def score(block: str) -> int:
        return len(set(block.splitlines()) & set(wanted.splitlines()))

    return max(blocks, key=score)


if __name__ == "__main__":
    sys.exit(main())
