"""Strings preceded by an unsigned 8-, 16-, 32- or 64-bit length, or by a ULEB128 (7-bit encoded) length.

The length counts bytes by default; with ``length_units="code_units"`` it
counts code units of the encoding (2 bytes for UTF-16, 4 for UTF-32).  A NUL
terminator after the data is optional unless ``require_terminator`` is set.

The ULEB128 form is what .NET's ``BinaryWriter.Write(string)`` and protobuf
length-delimited fields use: 7 bits per byte, least significant group first,
the high bit set on every byte but the last.  Only minimal encodings of at
most 5 bytes are accepted (a longer or zero-padded prefix is not text).
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Optional

from .encodings import code_unit_size, decode, encode, normalize_encoding
from .errors import ParseError
from .limits import (DEFAULT_MAX_BYTES, check_base, check_bool, check_byteorder, check_max_bytes, check_min_length,
                     check_offset)
from .models import RecognizedString, value_or_none
from .reader import ByteReader, BytesLike, check_int

__all__ = [
    "KINDS",
    "KIND_ULEB128",
    "LENGTH_UNITS",
    "build_prefixed",
    "build_uleb128_prefixed",
    "parse_u16_prefixed",
    "parse_u32_prefixed",
    "parse_u8_prefixed",
    "read_prefixed",
    "read_uleb128_prefixed",
]

KINDS = MappingProxyType({1: "u8-prefixed", 2: "u16-prefixed", 4: "u32-prefixed", 8: "u64-prefixed"})
KIND_ULEB128 = "uleb128-prefixed"
LENGTH_UNITS = ("bytes", "code_units")
_MAX_LEB_BYTES = 5


def _check_width(width: object) -> int:
    check_int(width, "width")
    if width not in KINDS:
        raise ValueError(f"width must be 1, 2, 4 or 8 bytes, not {width}")
    return width  # type: ignore[return-value]


def _check_units(length_units: object) -> str:
    if length_units not in LENGTH_UNITS:
        raise ValueError(f"length_units must be 'bytes' or 'code_units', not {length_units!r}")
    return length_units  # type: ignore[return-value]


def _read_uleb(reader: ByteReader, offset: int) -> "tuple[int, int]":
    """``(value, prefix bytes)`` of the minimal ULEB128 number at ``offset``."""
    value = 0
    for index in range(_MAX_LEB_BYTES):
        byte = reader.u8(offset + index, "ULEB128 length prefix")
        value |= (byte & 0x7F) << (7 * index)
        if not byte & 0x80:
            if byte == 0 and index:
                raise ParseError("ULEB128 length prefix is not minimally encoded")
            return value, index + 1
    raise ParseError(f"ULEB128 length prefix is longer than {_MAX_LEB_BYTES} bytes")


def _read(reader: ByteReader, offset: int, width: int, encoding: str, byteorder: str, length_units: str, base: int,
          min_length: int, max_bytes: int, allow_nul: bool, require_terminator: bool) -> RecognizedString:
    """``width`` 0 reads a ULEB128 prefix; otherwise an unsigned ``width``-byte integer."""
    unit = code_unit_size(encoding)
    if width == 0:
        count, prefix_size = _read_uleb(reader, offset)
        kind = KIND_ULEB128
    else:
        count, prefix_size = reader.uint(offset, width, byteorder, "length prefix"), width
        kind = KINDS[width]
    nbytes = count * unit if length_units == "code_units" else count
    if nbytes % unit:
        raise ParseError(f"byte length {nbytes} is not a whole number of {unit}-byte code units")
    if nbytes > max_bytes:
        raise ParseError(f"length {nbytes:#x} bytes exceeds the {max_bytes:#x}-byte cap")
    chars_at = offset + prefix_size
    chars = reader.bytes_at(chars_at, nbytes, "string characters")
    end = chars_at + nbytes
    if require_terminator:
        if reader.bytes_at(end, unit, "terminator") != b"\x00" * unit:
            raise ParseError("string is not followed by a NUL terminator")
        end += unit
    text = decode(chars, encoding, "length-prefixed string")
    if not allow_nul and "\x00" in text:
        raise ParseError("length-prefixed string contains an embedded NUL character")
    if len(text) < min_length:
        raise ParseError(f"string has {len(text)} characters; at least {min_length} are required")
    details = (("prefix", count), ("byteorder", byteorder), ("length_units", length_units),
               ("terminated", require_terminator))
    if width == 0:
        details = (("prefix", count), ("prefix_bytes", prefix_size), ("length_units", length_units),
                   ("terminated", require_terminator))
    return RecognizedString(kind, text, base + offset, base + end, base + offset, base + chars_at, nbytes,
                            encoding, details)


def read_prefixed(data: BytesLike, offset: int, width: int, *, encoding: str = "utf-8", byteorder: str = "little",
                  length_units: str = "bytes", base: int = 0, min_length: int = 1,
                  max_bytes: int = DEFAULT_MAX_BYTES, allow_nul: bool = False,
                  require_terminator: bool = False) -> RecognizedString:
    """Read a string whose ``width``-byte length prefix is at ``offset``."""
    return _read(ByteReader(data), check_offset(offset), _check_width(width), normalize_encoding(encoding),
                 check_byteorder(byteorder), _check_units(length_units), check_base(base),
                 check_min_length(min_length), check_max_bytes(max_bytes), check_bool(allow_nul, "allow_nul"),
                 check_bool(require_terminator, "require_terminator"))


def read_uleb128_prefixed(data: BytesLike, offset: int, *, encoding: str = "utf-8", length_units: str = "bytes",
                          base: int = 0, min_length: int = 1, max_bytes: int = DEFAULT_MAX_BYTES,
                          allow_nul: bool = False, require_terminator: bool = False) -> RecognizedString:
    """Read a string whose ULEB128 length prefix is at ``offset`` (.NET ``BinaryWriter``, protobuf)."""
    return _read(ByteReader(data), check_offset(offset), 0, normalize_encoding(encoding), "little",
                 _check_units(length_units), check_base(base), check_min_length(min_length),
                 check_max_bytes(max_bytes), check_bool(allow_nul, "allow_nul"),
                 check_bool(require_terminator, "require_terminator"))


def parse_u8_prefixed(data: BytesLike, offset: int, encoding: str = "utf-8", **options: object) -> Optional[str]:
    """String after an 8-bit length at ``offset``, or ``None``."""
    return value_or_none(read_prefixed, data, offset, 1, encoding=encoding, **options)


def parse_u16_prefixed(data: BytesLike, offset: int, encoding: str = "utf-8", **options: object) -> Optional[str]:
    """String after a 16-bit length at ``offset`` (little-endian unless ``byteorder="big"``), or ``None``."""
    return value_or_none(read_prefixed, data, offset, 2, encoding=encoding, **options)


def parse_u32_prefixed(data: BytesLike, offset: int, encoding: str = "utf-8", **options: object) -> Optional[str]:
    """String after a 32-bit length at ``offset`` (little-endian unless ``byteorder="big"``), or ``None``."""
    return value_or_none(read_prefixed, data, offset, 4, encoding=encoding, **options)


def build_prefixed(text: str, width: int, *, encoding: str = "utf-8", byteorder: str = "little",
                   length_units: str = "bytes", terminator: bool = False) -> bytes:
    """Length prefix + encoded characters (+ NUL code unit with ``terminator``)."""
    width = _check_width(width)
    canonical = normalize_encoding(encoding)
    check_byteorder(byteorder)
    _check_units(length_units)
    check_bool(terminator, "terminator")
    raw = encode(text, canonical)
    unit = code_unit_size(canonical)
    count = len(raw) // unit if length_units == "code_units" else len(raw)
    if count >= 1 << (8 * width):
        raise ValueError(f"{count} does not fit a {width}-byte length prefix")
    return count.to_bytes(width, byteorder) + raw + (b"\x00" * unit if terminator else b"")


def build_uleb128_prefixed(text: str, *, encoding: str = "utf-8", length_units: str = "bytes",
                           terminator: bool = False) -> bytes:
    """ULEB128 length + encoded characters (+ NUL code unit with ``terminator``), as ``BinaryWriter`` writes."""
    canonical = normalize_encoding(encoding)
    _check_units(length_units)
    check_bool(terminator, "terminator")
    raw = encode(text, canonical)
    unit = code_unit_size(canonical)
    count = len(raw) // unit if length_units == "code_units" else len(raw)
    if count >= 1 << (7 * _MAX_LEB_BYTES):  # pragma: no cover - would need a 32 GiB string
        raise ValueError(f"{count} does not fit a {_MAX_LEB_BYTES}-byte ULEB128 prefix")
    prefix = bytearray()
    while True:
        group = count & 0x7F
        count >>= 7
        prefix.append(group | (0x80 if count else 0))
        if not count:
            break
    return bytes(prefix) + raw + (b"\x00" * unit if terminator else b"")
