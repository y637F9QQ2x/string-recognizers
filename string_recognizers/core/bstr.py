"""OLE Automation BSTR strings.

Layout (Microsoft documentation "BSTR"; reproduced by ``SysAllocString``)::

    UInt32  byte length of the data, not counting the terminator
    data    UTF-16LE code units
    UInt16  0 (terminator)

A ``BSTR`` pointer points at the first character, four bytes after the
length prefix.  ``SysAllocStringByteLen`` can create BSTRs with an odd byte
length holding binary data; those are not text and are rejected.
"""

from __future__ import annotations

from typing import Optional

from .encodings import decode, encode
from .errors import ParseError
from .limits import DEFAULT_MAX_BYTES, check_base, check_bool, check_max_bytes, check_min_length, check_offset
from .models import RecognizedString, value_or_none
from .reader import ByteReader, BytesLike

__all__ = ["KIND", "build_bstr", "parse_bstr", "read_bstr"]

KIND = "bstr"
_MAX_PREFIX = 0xFFFFFFFF


def _read(reader: ByteReader, offset: int, at_chars: bool, base: int, min_length: int, max_bytes: int,
          allow_nul: bool, require_terminator: bool) -> RecognizedString:
    prefix_at = offset - 4 if at_chars else offset
    if prefix_at < 0:
        raise ParseError(f"BSTR characters at {offset:#x} leave no room for the length prefix")
    nbytes = reader.u32(prefix_at, "BSTR length prefix")
    if nbytes % 2:
        raise ParseError(f"BSTR byte length {nbytes} is odd (binary data, not UTF-16 text)")
    if nbytes > max_bytes:
        raise ParseError(f"BSTR byte length {nbytes:#x} exceeds the {max_bytes:#x}-byte cap")
    chars_at = prefix_at + 4
    chars = reader.bytes_at(chars_at, nbytes, "BSTR characters")
    end = chars_at + nbytes
    terminated = reader.has(end, 2) and reader.data[end:end + 2] == b"\x00\x00"
    if require_terminator and not terminated:
        raise ParseError("BSTR is not followed by a two-byte NUL terminator")
    text = decode(chars, "utf-16-le", "BSTR")
    if not allow_nul and "\x00" in text:
        raise ParseError("BSTR contains an embedded NUL character")
    if len(text) < min_length:
        raise ParseError(f"BSTR has {len(text)} characters; at least {min_length} are required")
    details = (("byte_length", nbytes), ("terminated", terminated))
    return RecognizedString(KIND, text, base + prefix_at, base + end + (2 if terminated else 0), base + chars_at,
                            base + chars_at, nbytes, "utf-16-le", details)


def read_bstr(data: BytesLike, offset: int, *, at_chars: bool = False, base: int = 0, min_length: int = 1,
              max_bytes: int = DEFAULT_MAX_BYTES, allow_nul: bool = False,
              require_terminator: bool = True) -> RecognizedString:
    """Read a BSTR whose length prefix is at ``offset`` (or whose first character is, with ``at_chars``).

    ``max_bytes`` caps the byte length; ``require_terminator`` demands the
    two-byte NUL after the data (always present in a real BSTR).
    """
    return _read(ByteReader(data), check_offset(offset), check_bool(at_chars, "at_chars"), check_base(base),
                 check_min_length(min_length), check_max_bytes(max_bytes), check_bool(allow_nul, "allow_nul"),
                 check_bool(require_terminator, "require_terminator"))


def parse_bstr(data: BytesLike, offset: int, **options: object) -> Optional[str]:
    """BSTR at ``offset`` (4-byte byte length, UTF-16LE characters, NUL), or ``None``."""
    return value_or_none(read_bstr, data, offset, **options)


def build_bstr(text: str) -> bytes:
    """Length prefix + UTF-16LE characters + terminator, as ``SysAllocString`` lays them out."""
    raw = encode(text, "utf-16-le")
    if len(raw) > _MAX_PREFIX:  # pragma: no cover - would need a 4 GiB string
        raise ValueError("string too long for a BSTR")
    return len(raw).to_bytes(4, "little") + raw + b"\x00\x00"
