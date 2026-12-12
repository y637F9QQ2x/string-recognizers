"""Delphi and Free Pascal string layouts: ShortString, AnsiString and UnicodeString.

References (public documentation): Embarcadero DocWiki "Internal Data
Formats (Delphi)" and the Free Pascal Programmer's Guide (memory layout of
ansistrings).  The code below reads these documented memory layouts and
contains no Delphi or Free Pascal code.

* **ShortString** -- one length byte (0-255) followed by that many
  single-byte characters; no terminator.  RTTI names are ShortStrings
  (UTF-8 since Delphi 2009).
* **AnsiString / UnicodeString** -- a string variable points at the first
  character.  The header in front of it (Delphi 2009 and later, both 32- and
  64-bit literals; Free Pascal 2.7+ on 32-bit targets)::

      offset -12  codePage  UInt16   1200 for UnicodeString
      offset -10  elemSize  UInt16   1 = AnsiString, 2 = UnicodeString
      offset  -8  refCnt    Int32    -1 for literals (constants)
      offset  -4  length    Int32    characters, not bytes
      offset   0  characters, then one #0 character

  Delphi 2007 and earlier (32-bit only) store just ``refCnt`` and
  ``length``.  The 64-bit Delphi string record also has 4 padding bytes
  before ``codePage``; compiled literals do not reliably contain them, so
  they are neither read nor required.

* **Free Pascal, 64-bit** (``fpc64``) -- ``SizeInt`` reference count and
  length and 4 padding bytes after the element size: ``codePage`` (-24),
  ``elemSize`` (-22), padding (-20), ``Ref`` Int64 (-16), ``Len`` Int64
  (-8).  Free Pascal before 2.7 (``fpc64-legacy``) stores only ``Ref`` and
  ``Len``.  On non-Windows targets ``UnicodeString`` uses the same header
  with ``elemSize`` 2 and code page 1200.

A string literal has ``refCnt = -1``; heap strings (seen in memory dumps)
have a non-negative count.  Delphi stores empty strings as ``nil``, so a
length of zero is never valid.  ``byteorder="big"`` reads the header fields
and UTF-16 characters big-endian (Free Pascal on PowerPC, SPARC, MIPS-BE).
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple

from .encodings import WINDOWS_CODEPAGE_IDS, code_unit_size, codepage_encoding, decode, encode, normalize_encoding
from .errors import ParseError
from .limits import (DEFAULT_MAX_BYTES, check_base, check_bool, check_byteorder, check_max_bytes, check_min_length,
                     check_offset, check_ptrsize)
from .models import RecognizedString, value_or_none
from .reader import ByteReader, BytesLike, check_int

__all__ = [
    "CONSTANT_REFCOUNT",
    "FPC64_HEADER_SIZE",
    "FPC64_LEGACY_HEADER_SIZE",
    "HEADER_SIZE",
    "KIND_ANSI",
    "KIND_SHORT",
    "KIND_UNICODE",
    "LEGACY_HEADER_SIZE",
    "SYSTEM_CODEPAGES",
    "UNICODE_CODEPAGE",
    "build_ansi_string",
    "build_fpc_string",
    "build_short_string",
    "build_unicode_string",
    "parse_ansi_string",
    "parse_fpc_string",
    "parse_short_string",
    "parse_unicode_string",
    "read_ansi_string",
    "read_fpc_string",
    "read_short_string",
    "read_unicode_string",
]

KIND_SHORT = "delphi-short"
KIND_ANSI = "delphi-ansi"
KIND_UNICODE = "delphi-unicode"
UNICODE_CODEPAGE = 1200
CONSTANT_REFCOUNT = -1
HEADER_SIZE = 12  # codePage, elemSize, refCnt, length
LEGACY_HEADER_SIZE = 8  # refCnt, length
FPC64_HEADER_SIZE = 24  # codePage, elemSize, padding, Ref (Int64), Len (Int64)
FPC64_LEGACY_HEADER_SIZE = 16  # Ref (Int64), Len (Int64)
_INT32_MAX = 0x7FFFFFFF
_INT64_MAX = (1 << 63) - 1
#: Code pages that mean "the system's ANSI code page" or "none": CP_ACP, CP_OEMCP, CP_MACCP,
#: CP_THREAD_ACP and CP_NONE ($FFFF, RawByteString).  Their text is decoded with ``encoding``.
SYSTEM_CODEPAGES = frozenset({0, 1, 2, 3, 0xFFFF})
#: Code pages whose code units are wider than one byte; an AnsiString header can never name them.
_WIDE_CODEPAGES = frozenset({1200, 1201, 12000, 12001})


def _single_byte_encoding(encoding: str, what: str) -> str:
    canonical = normalize_encoding(encoding)
    if code_unit_size(canonical) != 1:
        raise ValueError(f"{what} needs an encoding with 1-byte code units, not {canonical}")
    return canonical


def _ansi_codepage_encoding(codepage: int) -> Optional[str]:
    name = codepage_encoding(codepage)
    if name is None or code_unit_size(name) != 1:
        return None
    return name


def _plausible_ansi_codepage(codepage: int) -> bool:
    """A code page an AnsiString header can name: a system code page or any Windows code page identifier."""
    if codepage in _WIDE_CODEPAGES:
        return False
    return codepage in SYSTEM_CODEPAGES or codepage in WINDOWS_CODEPAGE_IDS


def _check_refcount(refcount: int, constant_only: bool) -> None:
    if refcount == CONSTANT_REFCOUNT:
        return
    if constant_only:
        raise ParseError(f"reference count {refcount} is not -1 (not a string literal)")
    if refcount < 0:
        raise ParseError(f"reference count {refcount} is negative")


def _check_text(text: str, min_length: int, allow_nul: bool, what: str) -> None:
    if not allow_nul and "\x00" in text:
        raise ParseError(f"{what} contains an embedded NUL character")
    if len(text) < min_length:
        raise ParseError(f"{what} has {len(text)} characters; at least {min_length} are required")


def _utf16(byteorder: str) -> str:
    return "utf-16-be" if byteorder == "big" else "utf-16-le"


def _ansi_codec(codepage: Optional[int], encoding: str) -> Tuple[str, bool]:
    """Codec for an AnsiString with ``codepage`` (``None``: no header) and whether the code page has one."""
    if codepage is None or codepage in SYSTEM_CODEPAGES:
        return encoding, True
    found = _ansi_codepage_encoding(codepage)
    return (found, True) if found is not None else (encoding, False)


# --------------------------------------------------------------------------- ShortString


def _read_short(reader: ByteReader, offset: int, encoding: str, base: int, min_length: int,
                allow_nul: bool) -> RecognizedString:
    length = reader.u8(offset, "ShortString length")
    chars = reader.bytes_at(offset + 1, length, "ShortString characters")
    text = decode(chars, encoding, "ShortString")
    _check_text(text, min_length, allow_nul, "ShortString")
    return RecognizedString(KIND_SHORT, text, base + offset, base + offset + 1 + length, base + offset,
                            base + offset + 1, length, encoding, (("length", length),))


def read_short_string(data: BytesLike, offset: int, *, encoding: str = "utf-8", base: int = 0, min_length: int = 1,
                      allow_nul: bool = False) -> RecognizedString:
    """Read a ShortString whose length byte is at ``offset``; raise :class:`ParseError` if it does not fit."""
    return _read_short(ByteReader(data), check_offset(offset), _single_byte_encoding(encoding, "ShortString"),
                       check_base(base), check_min_length(min_length), check_bool(allow_nul, "allow_nul"))


def parse_short_string(data: BytesLike, offset: int, **options: object) -> Optional[str]:
    """ShortString at ``offset`` (length byte + characters, at most 255), or ``None``."""
    return value_or_none(read_short_string, data, offset, **options)


# --------------------------------------------------------------------------- AnsiString


def _read_ansi(reader: ByteReader, offset: int, ptrsize: int, encoding: str, base: int, min_length: int,
               max_bytes: int, allow_nul: bool, constant_only: bool, require_header: bool,
               byteorder: str = "little") -> RecognizedString:
    if offset < LEGACY_HEADER_SIZE:
        raise ParseError(f"AnsiString characters at {offset:#x} leave no room for the header")
    refcount = reader.sint(offset - 8, 4, byteorder, "AnsiString reference count")
    length = reader.sint(offset - 4, 4, byteorder, "AnsiString length")
    _check_refcount(refcount, constant_only)
    if length <= 0:
        raise ParseError(f"AnsiString length {length} is not positive")
    if length > max_bytes:
        raise ParseError(f"AnsiString length {length:#x} exceeds the {max_bytes:#x}-byte cap")
    codepage: Optional[int] = None
    if offset >= HEADER_SIZE:
        cp = reader.uint(offset - 12, 2, byteorder)
        elem = reader.uint(offset - 10, 2, byteorder)
        if elem == 2 and cp == UNICODE_CODEPAGE:
            raise ParseError("the header describes a UnicodeString (codePage 1200, elemSize 2)")
        if elem == 1 and _plausible_ansi_codepage(cp):
            codepage = cp
    if codepage is None and (ptrsize == 8 or require_header):
        raise ParseError("no Delphi 2009+ header (codePage, elemSize 1) in front of the characters")
    chars = reader.bytes_at(offset, length, "AnsiString characters")
    if reader.u8(offset + length, "AnsiString terminator") != 0:
        raise ParseError("AnsiString is not NUL-terminated at its length")
    if not allow_nul and b"\x00" in chars:
        raise ParseError("AnsiString contains an embedded NUL character")
    used, known = _ansi_codec(codepage, encoding)
    text = decode(chars, used, "AnsiString")
    _check_text(text, min_length, allow_nul, "AnsiString")
    start = offset - (HEADER_SIZE if codepage is not None else LEGACY_HEADER_SIZE)
    details: Tuple[Tuple[str, object], ...] = (("refcount", refcount), ("codepage", codepage),
                                               ("header", "2009" if codepage is not None else "legacy"))
    if codepage is not None:
        details += (("codepage_known", known),)
    if byteorder == "big":
        details += (("byteorder", "big"),)
    return RecognizedString(KIND_ANSI, text, base + start, base + offset + length + 1, base + offset, base + offset,
                            length, used, details)  # type: ignore[arg-type]


def read_ansi_string(data: BytesLike, offset: int, ptrsize: int, *, encoding: str = "cp1252", base: int = 0,
                     min_length: int = 1, max_bytes: int = DEFAULT_MAX_BYTES, allow_nul: bool = False,
                     constant_only: bool = False, require_header: bool = False,
                     byteorder: str = "little") -> RecognizedString:
    """Read an AnsiString whose first character is at ``offset`` (the header precedes it).

    ``encoding`` decodes strings without a header, strings whose header
    names the system code page (0, 1, 2, 3 or $FFFF) and strings whose header
    names a Windows code page Python has no codec for (``codepage_known`` is
    then ``False``); any other code page in the header selects its own codec.
    64-bit strings (``ptrsize=8``) must have the Delphi 2009+ header;
    ``require_header`` demands it for 32-bit strings too.  ``constant_only``
    accepts only literals (``refCnt = -1``).
    """
    return _read_ansi(ByteReader(data), check_offset(offset), check_ptrsize(ptrsize),
                      _single_byte_encoding(encoding, "AnsiString"), check_base(base), check_min_length(min_length),
                      check_max_bytes(max_bytes), check_bool(allow_nul, "allow_nul"),
                      check_bool(constant_only, "constant_only"), check_bool(require_header, "require_header"),
                      check_byteorder(byteorder))


def parse_ansi_string(data: BytesLike, offset: int, ptrsize: int, **options: object) -> Optional[str]:
    """AnsiString whose characters start at ``offset`` (refCnt + length + chars + #0), or ``None``."""
    return value_or_none(read_ansi_string, data, offset, ptrsize, **options)


# --------------------------------------------------------------------------- UnicodeString


def _read_unicode(reader: ByteReader, offset: int, base: int, min_length: int, max_bytes: int, allow_nul: bool,
                  constant_only: bool, byteorder: str = "little") -> RecognizedString:
    if offset < HEADER_SIZE:
        raise ParseError(f"UnicodeString characters at {offset:#x} leave no room for the header")
    codepage = reader.uint(offset - 12, 2, byteorder, "UnicodeString code page")
    elem = reader.uint(offset - 10, 2, byteorder, "UnicodeString element size")
    if elem != 2 or codepage != UNICODE_CODEPAGE:
        raise ParseError(f"header (codePage {codepage}, elemSize {elem}) is not a UnicodeString header (1200, 2)")
    refcount = reader.sint(offset - 8, 4, byteorder, "UnicodeString reference count")
    length = reader.sint(offset - 4, 4, byteorder, "UnicodeString length")
    _check_refcount(refcount, constant_only)
    if length <= 0:
        raise ParseError(f"UnicodeString length {length} is not positive")
    if length > max_bytes // 2:
        raise ParseError(f"UnicodeString length {length:#x} exceeds the {max_bytes:#x}-byte cap")
    nbytes = 2 * length
    chars = reader.bytes_at(offset, nbytes, "UnicodeString characters")
    if reader.uint(offset + nbytes, 2, byteorder, "UnicodeString terminator") != 0:
        raise ParseError("UnicodeString is not NUL-terminated at its length")
    codec = _utf16(byteorder)
    text = decode(chars, codec, "UnicodeString")
    _check_text(text, min_length, allow_nul, "UnicodeString")
    details: Tuple[Tuple[str, object], ...] = (("refcount", refcount), ("codepage", UNICODE_CODEPAGE),
                                               ("header", "2009"))
    if byteorder == "big":
        details += (("byteorder", "big"),)
    return RecognizedString(KIND_UNICODE, text, base + offset - HEADER_SIZE, base + offset + nbytes + 2,
                            base + offset, base + offset, nbytes, codec, details)  # type: ignore[arg-type]


def read_unicode_string(data: BytesLike, offset: int, ptrsize: int, *, base: int = 0, min_length: int = 1,
                        max_bytes: int = DEFAULT_MAX_BYTES, allow_nul: bool = False,
                        constant_only: bool = False, byteorder: str = "little") -> RecognizedString:
    """Read a UnicodeString (UTF-16) whose first character is at ``offset``.

    32- and 64-bit Delphi literals share the 12-byte header, so ``ptrsize``
    is only validated.  ``length`` counts UTF-16 code units; ``max_bytes``
    caps the character data in bytes.
    """
    check_ptrsize(ptrsize)
    return _read_unicode(ByteReader(data), check_offset(offset), check_base(base), check_min_length(min_length),
                         check_max_bytes(max_bytes), check_bool(allow_nul, "allow_nul"),
                         check_bool(constant_only, "constant_only"), check_byteorder(byteorder))


def parse_unicode_string(data: BytesLike, offset: int, ptrsize: int, **options: object) -> Optional[str]:
    """UnicodeString whose characters start at ``offset`` (header + UTF-16 chars + #0#0), or ``None``."""
    return value_or_none(read_unicode_string, data, offset, ptrsize, **options)


# --------------------------------------------------------------------------- Free Pascal, 64-bit


def _read_fpc64(reader: ByteReader, offset: int, encoding: str, base: int, min_length: int, max_bytes: int,
                allow_nul: bool, constant_only: bool, legacy: bool, byteorder: str = "little") -> RecognizedString:
    header = FPC64_LEGACY_HEADER_SIZE if legacy else FPC64_HEADER_SIZE
    if offset < header:
        raise ParseError(f"Free Pascal string characters at {offset:#x} leave no room for the {header}-byte header")
    refcount = reader.sint(offset - 16, 8, byteorder, "Free Pascal reference count")
    length = reader.sint(offset - 8, 8, byteorder, "Free Pascal length")
    _check_refcount(refcount, constant_only)
    if length <= 0:
        raise ParseError(f"Free Pascal string length {length} is not positive")
    unit = 1
    codepage: Optional[int] = None
    if not legacy:
        codepage = reader.uint(offset - 24, 2, byteorder, "Free Pascal code page")
        elem = reader.uint(offset - 22, 2, byteorder, "Free Pascal element size")
        if elem == 2 and codepage == UNICODE_CODEPAGE:
            unit = 2
        elif elem != 1 or not _plausible_ansi_codepage(codepage):
            raise ParseError(f"header (codePage {codepage}, elemSize {elem}) is not a Free Pascal string header")
    if length > max_bytes // unit:
        raise ParseError(f"Free Pascal string length {length:#x} exceeds the {max_bytes:#x}-byte cap")
    nbytes = unit * length
    chars = reader.bytes_at(offset, nbytes, "Free Pascal string characters")
    if reader.uint(offset + nbytes, unit, byteorder, "Free Pascal string terminator") != 0:
        raise ParseError("Free Pascal string is not NUL-terminated at its length")
    if unit == 2:
        kind, used, known = KIND_UNICODE, _utf16(byteorder), True
    else:
        if not allow_nul and b"\x00" in chars:
            raise ParseError("Free Pascal string contains an embedded NUL character")
        kind = KIND_ANSI
        used, known = _ansi_codec(codepage, encoding)
    text = decode(chars, used, "Free Pascal string")
    _check_text(text, min_length, allow_nul, "Free Pascal string")
    details: Tuple[Tuple[str, object], ...] = (("refcount", refcount), ("codepage", codepage),
                                               ("header", "fpc64-legacy" if legacy else "fpc64"))
    if codepage is not None and unit == 1:
        details += (("codepage_known", known),)
    if byteorder == "big":
        details += (("byteorder", "big"),)
    return RecognizedString(kind, text, base + offset - header, base + offset + nbytes + unit, base + offset,
                            base + offset, nbytes, used, details)  # type: ignore[arg-type]


def read_fpc_string(data: BytesLike, offset: int, *, encoding: str = "cp1252", base: int = 0, min_length: int = 1,
                    max_bytes: int = DEFAULT_MAX_BYTES, allow_nul: bool = False, constant_only: bool = False,
                    legacy: bool = False, byteorder: str = "little") -> RecognizedString:
    """Read a 64-bit Free Pascal AnsiString / UnicodeString whose first character is at ``offset``.

    The 24-byte header (``legacy=False``, Free Pascal 2.7+) selects
    AnsiString (``elemSize`` 1) or UnicodeString (``elemSize`` 2, code page
    1200); the 16-byte pre-2.7 header holds only ``Ref`` and ``Len`` and is
    read as an AnsiString decoded with ``encoding``.
    """
    return _read_fpc64(ByteReader(data), check_offset(offset), _single_byte_encoding(encoding, "AnsiString"),
                       check_base(base), check_min_length(min_length), check_max_bytes(max_bytes),
                       check_bool(allow_nul, "allow_nul"), check_bool(constant_only, "constant_only"),
                       check_bool(legacy, "legacy"), check_byteorder(byteorder))


def parse_fpc_string(data: BytesLike, offset: int, **options: object) -> Optional[str]:
    """64-bit Free Pascal string whose characters start at ``offset``, or ``None``."""
    return value_or_none(read_fpc_string, data, offset, **options)


# --------------------------------------------------------------------------- builders


def _check_refcount_arg(refcount: int, maximum: int = _INT32_MAX) -> int:
    check_int(refcount, "refcount")
    if refcount < -1 or refcount > maximum:
        raise ValueError(f"refcount must be -1 or a non-negative integer up to {maximum:#x}, not {refcount}")
    return refcount


def _check_codepage_arg(codepage: int) -> int:
    check_int(codepage, "codepage")
    if not 0 <= codepage <= 0xFFFF:
        raise ValueError(f"codepage must be a UInt16, not {codepage}")
    return codepage


def _builder_encoding(codepage: int, encoding: Optional[str]) -> str:
    if encoding is None:
        if codepage in SYSTEM_CODEPAGES:
            raise ValueError(f"code page {codepage} is the system code page; pass encoding")
        found = _ansi_codepage_encoding(codepage)
        if found is None:
            raise ValueError(f"code page {codepage} has no single-byte codec here; pass encoding")
        encoding = found
    return _single_byte_encoding(encoding, "AnsiString")


def build_short_string(text: str, encoding: str = "utf-8") -> bytes:
    """Length byte + encoded characters."""
    raw = encode(text, _single_byte_encoding(encoding, "ShortString"))
    if len(raw) > 255:
        raise ValueError(f"a ShortString holds at most 255 bytes, not {len(raw)}")
    return bytes((len(raw),)) + raw


def build_ansi_string(text: str, ptrsize: int = 4, *, codepage: int = 1252, refcount: int = CONSTANT_REFCOUNT,
                      encoding: Optional[str] = None, legacy: bool = False,
                      byteorder: str = "little") -> Tuple[bytes, int]:
    """Header + characters + #0 as the compiler emits a literal; returns ``(blob, offset of the characters)``.

    ``encoding`` defaults to the codec of ``codepage`` and is required for the
    system code pages (0, 1, 2, 3, $FFFF) and for code pages without a
    codec.  ``legacy`` writes the pre-2009 header (32-bit only).
    """
    check_ptrsize(ptrsize)
    _check_codepage_arg(codepage)
    _check_refcount_arg(refcount)
    check_byteorder(byteorder)
    if legacy and ptrsize == 8:
        raise ValueError("the pre-2009 header exists only in 32-bit Delphi")
    raw = encode(text, _builder_encoding(codepage, encoding))
    if not raw:
        raise ValueError("Delphi represents the empty string as nil; there is no literal to build")
    if len(raw) > _INT32_MAX:  # pragma: no cover - would need a 2 GiB string
        raise ValueError("string too long for an Int32 length")
    order = ">" if byteorder == "big" else "<"
    if legacy:
        header = struct.pack(order + "iI", refcount, len(raw))
    else:
        header = struct.pack(order + "HHiI", codepage, 1, refcount, len(raw))
    return header + raw + b"\x00", len(header)


def build_unicode_string(text: str, ptrsize: int = 4, *, refcount: int = CONSTANT_REFCOUNT,
                         byteorder: str = "little") -> Tuple[bytes, int]:
    """UnicodeString header + UTF-16 characters + #0#0; returns ``(blob, offset of the characters)``."""
    check_ptrsize(ptrsize)
    _check_refcount_arg(refcount)
    check_byteorder(byteorder)
    raw = encode(text, _utf16(byteorder))
    if not raw:
        raise ValueError("Delphi represents the empty string as nil; there is no literal to build")
    order = ">" if byteorder == "big" else "<"
    header = struct.pack(order + "HHiI", UNICODE_CODEPAGE, 2, refcount, len(raw) // 2)
    return header + raw + b"\x00\x00", len(header)


def build_fpc_string(text: str, *, unicode: bool = False, codepage: int = 65001, refcount: int = CONSTANT_REFCOUNT,
                     encoding: Optional[str] = None, legacy: bool = False,
                     byteorder: str = "little") -> Tuple[bytes, int]:
    """A 64-bit Free Pascal string as the compiler emits a literal; returns ``(blob, offset of the characters)``.

    ``unicode`` builds a UnicodeString (code page 1200, 2-byte characters);
    otherwise an AnsiString in ``codepage`` (``encoding`` as for
    :func:`build_ansi_string`: required for CP_ACP 0, which literals of
    sources without ``{$codepage}`` carry).  ``legacy`` writes the pre-2.7
    ``{Ref, Len}`` header (AnsiString only; ``codepage`` then only selects
    the codec).
    """
    check_bool(unicode, "unicode")
    check_bool(legacy, "legacy")
    _check_codepage_arg(codepage)
    _check_refcount_arg(refcount, _INT64_MAX)
    check_byteorder(byteorder)
    if unicode and legacy:
        raise ValueError("the pre-2.7 header is built for AnsiStrings only")
    if unicode:
        raw, unit, codepage, elem = encode(text, _utf16(byteorder)), 2, UNICODE_CODEPAGE, 2
    else:
        raw, unit, elem = encode(text, _builder_encoding(codepage, encoding)), 1, 1
    if not raw:
        raise ValueError("Free Pascal represents the empty string as nil; there is no literal to build")
    order = ">" if byteorder == "big" else "<"
    counted = struct.pack(order + "qq", refcount, len(raw) // unit)
    header = counted if legacy else struct.pack(order + "HHI", codepage, elem, 0) + counted
    return header + raw + b"\x00" * unit, len(header)
