"""Guard the Python 3.9 floor claimed by ``requires-python``.

This machine runs one interpreter, so the matrix in CI is the only place the older
versions are exercised. A syntax check against the 3.9 grammar catches the mistakes that
would otherwise surface there, and short deny-lists catch standard-library calls and
keywords that did not exist yet.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "exiffence"

# Added after 3.9; using one would break the floor at runtime without breaking the syntax.
POST_39_CALLS = {
    "removeprefix",
    "removesuffix",
    "pairwise",
    "batched",
    "getargs",
    "getargvalues",
}

# Modules added after 3.9 that a hand-written import might reach for.
POST_39_MODULES = {"tomllib"}


def modules():
    return sorted(path for path in PACKAGE.glob("*.py"))


class SyntaxTests(unittest.TestCase):
    def test_package_parses_as_python_39(self):
        for path in modules():
            with self.subTest(module=path.name):
                source = path.read_text(encoding="utf-8")
                ast.parse(source, filename=str(path), feature_version=(3, 9))

    def test_no_standard_library_additions_after_39(self):
        for path in modules():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr in POST_39_CALLS:
                    self.fail(
                        "{} uses {!r} at line {}, which does not exist in Python 3.9".format(
                            path.name, node.attr, node.lineno
                        )
                    )

    def test_no_post_39_imports(self):
        for path in modules():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [(node.module or "").split(".")[0]]
                else:
                    continue
                for name in names:
                    if name in POST_39_MODULES:
                        self.fail(
                            "{} imports {!r} at line {}, which does not exist in Python 3.9".format(
                                path.name, name, node.lineno
                            )
                        )

    def test_no_zip_strict_keyword(self):
        # ``strict=`` on zip() was added in Python 3.10.
        for path in modules():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    if node.func.id == "zip" and any(kw.arg == "strict" for kw in node.keywords):
                        self.fail(
                            "{} uses zip(strict=...) at line {}, which needs Python 3.10".format(
                                path.name, node.lineno
                            )
                        )

    def test_no_structural_pattern_matching(self):
        # ast.Match does not exist on 3.9, so the test suite itself must not name it.
        match_node = getattr(ast, "Match", ())
        if not isinstance(match_node, type):
            self.skipTest("this interpreter cannot represent match statements")
        for path in modules():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                self.assertNotIsInstance(
                    node,
                    match_node,
                    "{} uses match statements, which need Python 3.10".format(path.name),
                )


if __name__ == "__main__":
    unittest.main()
