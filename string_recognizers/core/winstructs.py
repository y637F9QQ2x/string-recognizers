"""Windows counted strings: ``UNICODE_STRING`` and ``ANSI_STRING`` (``STRING``).

Layout (Microsoft's public documentation of ``UNICODE_STRING`` and ``STRING``)::

    USHORT Length          bytes of text, not counting any terminator
    USHORT MaximumLength   bytes allocated for Buffer
    [4 bytes padding]      64-bit only
    PWSTR / PCHAR Buffer   pointer to the text

8 bytes on 32-bit targets, 16 on 64-bit targets.  ``RtlInitUnicodeString``
sets ``MaximumLength = Length + 2``; ``RTL_CONSTANT_STRING`` produces the same
for literals.  The text is read through a :class:`~.reader.Memory` (by
default the input buffer itself, mapped at ``base``), because ``Buffer`` is
a virtual address.
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple

from .encodings import code_unit_size, decode, encode, normalize_encoding
from .errors import ParseError
from .limits import check_base, check_bool, check_max_bytes, check_min_length, check_offset, check_ptrsize
from .models import RecognizedString, value_or_none
from .reader import MAX_ADDRESS, ByteReader, BytesLike, FlatMemory, Memory, check_int, read_exact

__all__ = [
    "KIND_ANSI",
    "KIND_UNICODE",
    "MAX_COUNTED_BYTES",
    "build_ansi_string",
    "build_unicode_string",
    "parse_ansi_string",
    "parse_unicode_string",
    "read_ansi_string",
    "read_unicode_string",
    "struct_size",
]

KIND_UNICODE = "unicode-string"
KIND_ANSI = "ansi-string"
MAX_COUNTED_BYTES = 0xFFFF


def struct_size(ptrsize: int) -> int:
    """8 bytes for 32-bit targets, 16 for 64-bit targets."""
    return 16 if check_ptrsize(ptrsize) == 8 else 8


def _read(kind: str, reader: ByteReader, offset: int, ptrsize: int, base: int, memory: Optional[Memory],
          encoding: str, min_length: int, max_bytes: int, allow_nul: bool, check_padding: bool,
          require_aligned_buffer: bool) -> RecognizedString:
    name = "UNICODE_STRING" if kind == KIND_UNICODE else "ANSI_STRING"
    size = 16 if ptrsize == 8 else 8
    reader.require(offset, size, name)
    length = reader.u16(offset)
    maximum = reader.u16(offset + 2)
    if ptrsize == 8:
        padding = reader.u32(offset + 4)
        buffer = reader.u64(offset + 8)
        if check_padding and padding:
            raise ParseError(f"{name} padding is {padding:#x}, not zero")
    else:
        buffer = reader.u32(offset + 4)
    unit = code_unit_size(encoding)
    if length > maximum:
        raise ParseError(f"{name}.Length {length} exceeds MaximumLength {maximum}")
    if unit == 2 and (length % 2 or maximum % 2):
        raise ParseError(f"{name} lengths ({length}, {maximum}) are not whole UTF-16 code units")
    if length > max_bytes:
        raise ParseError(f"{name}.Length {length:#x} exceeds the {max_bytes:#x}-byte cap")
    if length == 0:
        text = ""
    else:
        if buffer == 0:
            raise ParseError(f"{name}.Buffer is NULL but Length is {length}")
        if require_aligned_buffer and unit == 2 and buffer % 2:
            raise ParseError(f"{name}.Buffer {buffer:#x} is not 2-byte aligned")
        source = memory if memory is not None else FlatMemory(reader.data, base)
        raw = read_exact(source, buffer, length, f"{name}.Buffer")
        text = decode(raw, encoding, name)
    if not allow_nul and "\x00" in text:
        raise ParseError(f"{name} text contains an embedded NUL character")
    if len(text) < min_length:
        raise ParseError(f"{name} text has {len(text)} characters; at least {min_length} are required")
    return _result(kind, text, base + offset, ptrsize, length, maximum, buffer, encoding)


def _result(kind: str, text: str, start: int, ptrsize: int, length: int, maximum: int, buffer: int,
            encoding: str) -> RecognizedString:
    """The result for the structure at ``start`` whose fields are ``length``, ``maximum`` and ``buffer``."""
    details = (("length", length), ("maximum_length", maximum), ("buffer", buffer))
    size = 16 if ptrsize == 8 else 8
    return RecognizedString(kind, text, start, start + size, start, buffer, length, encoding, details)


def _options(ptrsize: int, base: int, min_length: int, max_bytes: int, allow_nul: bool, check_padding: bool,
             require_aligned_buffer: bool) -> Tuple[int, int, int, int, bool, bool, bool]:
    return (check_ptrsize(ptrsize), check_base(base), check_min_length(min_length), check_max_bytes(max_bytes),
            check_bool(allow_nul, "allow_nul"), check_bool(check_padding, "check_padding"),
            check_bool(require_aligned_buffer, "require_aligned_buffer"))


def read_unicode_string(data: BytesLike, offset: int, *, ptrsize: int = 8, base: int = 0,
                        memory: Optional[Memory] = None, min_length: int = 1, max_bytes: int = MAX_COUNTED_BYTES,
                        allow_nul: bool = False, check_padding: bool = True,
                        require_aligned_buffer: bool = True) -> RecognizedString:
    """Read a ``UNICODE_STRING`` at ``offset`` and the UTF-16LE text its ``Buffer`` points to.

    ``check_padding`` requires the 64-bit padding to be zero (as in static
    data); ``require_aligned_buffer`` requires an even ``Buffer`` address.
    """
    ptrsize, base, min_length, max_bytes, allow_nul, check_padding, aligned = _options(
        ptrsize, base, min_length, max_bytes, allow_nul, check_padding, require_aligned_buffer)
    return _read(KIND_UNICODE, ByteReader(data), check_offset(offset), ptrsize, base, memory, "utf-16-le",
                 min_length, max_bytes, allow_nul, check_padding, aligned)


def read_ansi_string(data: BytesLike, offset: int, *, ptrsize: int = 8, base: int = 0,
                     memory: Optional[Memory] = None, encoding: str = "cp1252", min_length: int = 1,
                     max_bytes: int = MAX_COUNTED_BYTES, allow_nul: bool = False,
                     check_padding: bool = True) -> RecognizedString:
    """Read an ``ANSI_STRING`` / ``STRING`` at ``offset``; ``encoding`` decodes its single-byte text."""
    ptrsize, base, min_length, max_bytes, allow_nul, check_padding, _aligned = _options(
        ptrsize, base, min_length, max_bytes, allow_nul, check_padding, False)
    canonical = normalize_encoding(encoding)
    if code_unit_size(canonical) != 1:
        raise ValueError(f"ANSI_STRING needs an encoding with 1-byte code units, not {canonical}")
    return _read(KIND_ANSI, ByteReader(data), check_offset(offset), ptrsize, base, memory, canonical, min_length,
                 max_bytes, allow_nul, check_padding, False)


def parse_unicode_string(data: BytesLike, offset: int, **options: object) -> Optional[str]:
    """Text of the ``UNICODE_STRING`` at ``offset`` (Length, MaximumLength, Buffer), or ``None``."""
    return value_or_none(read_unicode_string, data, offset, **options)


def parse_ansi_string(data: BytesLike, offset: int, **options: object) -> Optional[str]:
    """Text of the ``ANSI_STRING`` at ``offset``, or ``None``."""
    return value_or_none(read_ansi_string, data, offset, **options)


def _build(text: str, encoding: str, unit: int, ptrsize: int, buffer_address: int, maximum_length: Optional[int],
           terminator: bool) -> Tuple[bytes, bytes]:
    check_ptrsize(ptrsize)
    check_int(buffer_address, "buffer_address")
    check_bool(terminator, "terminator")
    if not 0 <= buffer_address <= (MAX_ADDRESS if ptrsize == 8 else 0xFFFFFFFF):
        raise ValueError(f"buffer_address {buffer_address:#x} does not fit a {ptrsize}-byte pointer")
    raw = encode(text, encoding)
    length = len(raw)
    if maximum_length is None:
        maximum = length + (unit if terminator else 0)
    else:
        maximum = check_int(maximum_length, "maximum_length")
    if length > MAX_COUNTED_BYTES or not length <= maximum <= MAX_COUNTED_BYTES:
        raise ValueError(f"Length {length} / MaximumLength {maximum} do not fit the USHORT fields")
    if ptrsize == 8:
        header = struct.pack("<HHIQ", length, maximum, 0, buffer_address)
    else:
        header = struct.pack("<HHI", length, maximum, buffer_address)
    return header, raw + (b"\x00" * unit if terminator else b"")


def build_unicode_string(text: str, *, buffer_address: int, ptrsize: int = 8, maximum_length: Optional[int] = None,
                         terminator: bool = True) -> Tuple[bytes, bytes]:
    """``(struct bytes, buffer bytes)`` as ``RtlInitUnicodeString`` / ``RTL_CONSTANT_STRING`` lay them out."""
    return _build(text, "utf-16-le", 2, ptrsize, buffer_address, maximum_length, terminator)


def build_ansi_string(text: str, *, buffer_address: int, ptrsize: int = 8, encoding: str = "cp1252",
                      maximum_length: Optional[int] = None, terminator: bool = True) -> Tuple[bytes, bytes]:
    """``(struct bytes, buffer bytes)`` as ``RtlInitAnsiString`` lays them out."""
    canonical = normalize_encoding(encoding)
    if code_unit_size(canonical) != 1:
        raise ValueError(f"ANSI_STRING needs an encoding with 1-byte code units, not {canonical}")
    return _build(text, canonical, 1, ptrsize, buffer_address, maximum_length, terminator)
