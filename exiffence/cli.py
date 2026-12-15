"""Command line interface for exiffence."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .errors import ExiffenceError
from .image import file_mode, inspect_bytes, read_file, strip_bytes
from .render import Palette, inspection_report, strip_line


def _common(suppress: bool) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help="emit JSON instead of text",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help="disable ANSI color",
    )
    parser.add_argument(
        "--fail-on",
        choices=("findings", "never"),
        default=argparse.SUPPRESS if suppress else "findings",
        help="with inspect, exit 1 when sensitive findings are present (default) or always "
        "exit 0; ignored by strip",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="exiffence {}".format(__version__),
        help="print the version and exit",
    )
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exiffence",
        description="Inspect and strip EXIF, GPS, XMP, IPTC, comments and PNG metadata "
        "offline without re-encoding the image.",
        parents=[_common(False)],
    )
    parser.set_defaults(json=False, no_color=False, fail_on="findings")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    inspect_parser = sub.add_parser(
        "inspect",
        parents=[_common(True)],
        help="report metadata and privacy findings",
        description="Report metadata fields and privacy findings for JPEG or PNG files. "
        "Exits 1 when sensitive findings are present unless --fail-on never is given.",
    )
    inspect_parser.add_argument("files", nargs="+", metavar="FILE", help="JPEG or PNG file")

    strip_parser = sub.add_parser(
        "strip",
        parents=[_common(True)],
        help="write copies without metadata, or replace files with --in-place",
        description="Remove metadata segments and chunks without touching image data. "
        "Requires --out DIR (safe copy) or --in-place. Never overwrites an input otherwise.",
    )
    strip_parser.add_argument("files", nargs="+", metavar="FILE", help="JPEG or PNG file")
    target = strip_parser.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "--out",
        metavar="DIR",
        help="write stripped copies to DIR (created if missing; inputs are never overwritten)",
    )
    target.add_argument(
        "--in-place",
        action="store_true",
        help="atomically replace each input file with its stripped version",
    )
    strip_parser.add_argument(
        "--force",
        action="store_true",
        help="with --out, replace files that already exist in DIR (never the input itself)",
    )
    return parser


def _palette(args: argparse.Namespace) -> Palette:
    enabled = (
        not args.no_color
        and not args.json
        and sys.stdout.isatty()
        and not os.environ.get("NO_COLOR")
    )
    return Palette(enabled)


def _emit_json(payload: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")


def _run_inspect(args: argparse.Namespace, palette: Palette) -> int:
    entries: List[Dict[str, Any]] = []
    blocks: List[str] = []
    errors = 0
    clean = 0
    with_findings = 0
    total_sensitive = 0
    for path_text in args.files:
        try:
            data = read_file(Path(path_text))
            item = inspect_bytes(data, path_text)
        except ExiffenceError as exc:
            errors += 1
            message = str(exc)
            entries.append({"path": path_text, "ok": False, "error": message})
            blocks.append("error: {}: {}".format(path_text, message))
            continue
        entries.append(item.as_dict())
        blocks.append(inspection_report(item, palette).rstrip("\n"))
        if item.sensitive:
            with_findings += 1
            total_sensitive += len(item.sensitive)
        else:
            clean += 1
    if args.json:
        _emit_json(
            {
                "command": "inspect",
                "version": __version__,
                "files": entries,
                "summary": {
                    "files": len(entries),
                    "errors": errors,
                    "clean": clean,
                    "with_findings": with_findings,
                    "sensitive_findings": total_sensitive,
                },
            }
        )
    elif blocks:
        sys.stdout.write("\n\n".join(blocks) + "\n")
    if errors:
        return 2
    if with_findings and args.fail_on == "findings":
        return 1
    return 0


def _same_path(first: Path, second: Path) -> bool:
    """True when two paths name the same file, including hard links and symlinks."""
    try:
        if os.path.exists(str(second)):
            return os.path.samefile(str(first), str(second))
    except OSError:
        pass
    return os.path.abspath(str(first)) == os.path.abspath(str(second))


def _plan_outputs(args: argparse.Namespace) -> Tuple[Optional[Path], List[Path]]:
    """Validate --out/--in-place before anything is written; return out dir and targets."""
    if args.in_place:
        return None, []
    out_dir = Path(args.out)
    if os.path.lexists(str(out_dir)) and not out_dir.is_dir():
        raise ExiffenceError("--out {} exists and is not a directory".format(args.out))
    seen: Dict[str, str] = {}
    targets: List[Path] = []
    for path_text in args.files:
        name = Path(path_text).name
        if name in ("", ".", ".."):
            raise ExiffenceError("cannot derive an output file name from {!r}".format(path_text))
        if name in seen:
            raise ExiffenceError(
                "duplicate input name {!r} for --out ({} and {}); rename one or use "
                "--in-place".format(name, seen[name], path_text)
            )
        seen[name] = path_text
        target = out_dir / name
        if os.path.lexists(path_text) and _same_path(Path(path_text), target):
            raise ExiffenceError(
                "refusing to overwrite input {} via --out; choose another output directory "
                "or use --in-place".format(path_text)
            )
        targets.append(target)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ExiffenceError(
            "cannot create output directory {}: {}".format(args.out, exc.strerror or str(exc))
        ) from None
    if not out_dir.is_dir():
        raise ExiffenceError("--out {} is not a directory".format(args.out))
    return out_dir, targets


def _atomic_write(target: Path, data: bytes, mode: int) -> None:
    """Write ``data`` beside ``target`` and rename it into place."""
    directory = target.parent
    fd = -1
    temp_name: Optional[str] = None
    try:
        fd, temp_name = tempfile.mkstemp(prefix=".exiffence-", suffix=".tmp", dir=str(directory))
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        os.replace(temp_name, str(target))
        temp_name = None
    except OSError as exc:
        raise ExiffenceError(
            "cannot write {}: {}".format(target, exc.strerror or str(exc))
        ) from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass


def _run_strip(args: argparse.Namespace) -> int:
    _, targets = _plan_outputs(args)
    entries: List[Dict[str, Any]] = []
    lines: List[str] = []
    errors = 0
    succeeded = 0
    total_removed = 0
    total_bytes = 0
    for index, path_text in enumerate(args.files):
        source = Path(path_text)
        target = source if args.in_place else targets[index]
        try:
            data = read_file(source)
            plan = strip_bytes(data)
        except ExiffenceError as exc:
            errors += 1
            message = str(exc)
            entries.append({"path": path_text, "ok": False, "error": message})
            lines.append("error: {}: {}".format(path_text, message))
            continue
        changed = bool(plan.removed)
        try:
            if args.in_place:
                if changed:
                    _atomic_write(target, plan.data, file_mode(source) & 0o777)
            else:
                if os.path.lexists(str(target)) and not args.force:
                    raise ExiffenceError(
                        "output exists: {} (use --force to overwrite)".format(target)
                    )
                _atomic_write(target, plan.data, file_mode(source) & 0o777)
        except (ExiffenceError, OSError) as exc:
            errors += 1
            message = str(exc)
            entries.append({"path": path_text, "ok": False, "error": message})
            lines.append("error: {}: {}".format(path_text, message))
            continue
        succeeded += 1
        total_removed += len(plan.removed)
        total_bytes += plan.removed_bytes
        entries.append(
            {
                "path": path_text,
                "ok": True,
                "output": str(target),
                "format": plan.format,
                "removed": [item.as_dict() for item in plan.removed],
                "removed_count": len(plan.removed),
                "removed_bytes": plan.removed_bytes,
                "input_bytes": len(data),
                "output_bytes": len(plan.data),
                "changed": changed,
                "in_place": bool(args.in_place),
            }
        )
        action = "in-place" if args.in_place else "out"
        lines.append(
            strip_line(
                action,
                Path(path_text).name,
                plan.format,
                len(plan.removed),
                plan.removed_bytes,
            )
        )
    if args.json:
        _emit_json(
            {
                "command": "strip",
                "version": __version__,
                "in_place": bool(args.in_place),
                "out": None if args.in_place else args.out,
                "files": entries,
                "summary": {
                    "files": len(entries),
                    "errors": errors,
                    "succeeded": succeeded,
                    "removed": total_removed,
                    "removed_bytes": total_bytes,
                },
            }
        )
    elif lines:
        sys.stdout.write("\n".join(lines) + "\n")
    return 2 if errors else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    palette = _palette(args)
    try:
        if args.command == "inspect":
            return _run_inspect(args, palette)
        return _run_strip(args)
    except ExiffenceError as exc:
        sys.stderr.write("exiffence: {}\n".format(exc))
        return 2
