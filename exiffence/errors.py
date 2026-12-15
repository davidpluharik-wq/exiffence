"""Errors shared by the parsers and the command line."""

from __future__ import annotations


class ExiffenceError(Exception):
    """A file could not be read, is unsupported, or is structurally corrupt."""
