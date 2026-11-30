"""Exception type shared by every core parser."""

from __future__ import annotations

__all__ = ["ParseError"]


class ParseError(ValueError):
    """The input bytes do not hold the expected structure, are truncated, or exceed a hard cap.

    Core parsers raise only this exception for bad input data: ``IndexError``,
    ``struct.error``, ``UnicodeDecodeError``, ``RecursionError`` and
    ``MemoryError`` never escape them.  Invalid *arguments* (wrong types,
    unknown encodings, unsupported pointer sizes) are programming errors and
    raise ``TypeError`` or ``ValueError`` instead.
    """
