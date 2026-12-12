"""Known-answer vectors and small builders shared by the tests.

Provenance: every byte vector here is synthetic.  It is built below, by
this file's own small builders (independent of the plugin code under test),
from the public descriptions of the layouts, with texts chosen for the tests.
No bytes are taken from any third-party program, library or file.

* ``DELPHI_*``: Delphi 2009+ string literals as described in Embarcadero's
  DocWiki "Internal Data Formats (Delphi)": ``codePage`` (UInt16),
  ``elemSize`` (UInt16), ``refCnt`` (Int32, -1 for a literal), ``length``
  (Int32, characters), the characters and one NUL character.  The header is
  the same for 32- and 64-bit code; the ``_X64`` / ``_X86`` suffix only names
  the pointer width a test uses the vector with.
* ``SHORT_*``: ShortStrings (one length byte, then the characters).
* ``BSTR_*``: the layout of Microsoft's ``BSTR`` documentation (UInt32 byte
  length, UTF-16LE characters, two-byte NUL).
* ``UNICODE_STRING_*`` / ``ANSI_STRING_*``: ``Length`` / ``MaximumLength``
  (USHORT) and the 4 padding bytes of the 64-bit structure, from Microsoft's
  ``UNICODE_STRING`` / ``STRING`` documentation, with ``MaximumLength`` one
  character longer than the text (room for the NUL).
"""

from __future__ import annotations

import struct

_UTF16 = 1200  # the Windows code page identifier of UTF-16LE


def _delphi_literal(text: str, codepage: int) -> bytes:
    """A Delphi 2009+ string literal: 12-byte header, the characters, one NUL character."""
    if codepage == _UTF16:
        data, elem_size = text.encode("utf-16-le"), 2
    else:
        data, elem_size = text.encode(f"cp{codepage}"), 1
    return struct.pack("<HHiI", codepage, elem_size, -1, len(data) // elem_size) + data + bytes(elem_size)


def _short_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return bytes([len(raw)]) + raw


def _bstr(raw: bytes) -> bytes:
    return struct.pack("<I", len(raw)) + raw + b"\x00\x00"


def _counted_fields(length: int, maximum_length: int) -> bytes:
    """``Length``, ``MaximumLength`` and the 4 padding bytes of a 64-bit UNICODE_STRING / STRING."""
    return struct.pack("<HHI", length, maximum_length, 0)


# Delphi UnicodeString literal 'True': codePage 1200, elemSize 2, refCnt -1, length 4, UTF-16LE, #0#0.
DELPHI_UNICODE_TRUE_X64 = _delphi_literal("True", _UTF16)
DELPHI_UNICODE_FALSE_X64 = _delphi_literal("False", _UTF16)
DELPHI_UNICODE_INF_X86 = _delphi_literal("+Inf", _UTF16)
# Delphi AnsiString literal '[Set]': codePage 1252, elemSize 1, refCnt -1, length 5, chars, #0.
DELPHI_ANSI_SET_X64 = _delphi_literal("[Set]", 1252)
DELPHI_ANSI_METHOD_X64 = _delphi_literal("[Method]", 1252)
# ShortStrings as RTTI stores class and unit names.
SHORT_TOBJECT = _short_string("TObject")
SHORT_SYSTEM = _short_string("System")
SHORT_TCOMPONENT = _short_string("TComponent")

BSTR_HELLO = _bstr("Hello".encode("utf-16-le"))
BSTR_EMPTY = _bstr(b"")
BSTR_CAFE_CHINESE = _bstr("café 中文".encode("utf-16-le"))
BSTR_ODD_BINARY = _bstr(b"abc")  # an odd byte length: binary data, not text

UNICODE_STRING_DEVICE_TEXT = "\\Device\\HarddiskVolume1"
UNICODE_STRING_DEVICE_FIELDS = _counted_fields(2 * len(UNICODE_STRING_DEVICE_TEXT),
                                               2 * len(UNICODE_STRING_DEVICE_TEXT) + 2)  # 46, 48
ANSI_STRING_TEXT = "NtQueryInformationProcess"
ANSI_STRING_FIELDS = _counted_fields(len(ANSI_STRING_TEXT), len(ANSI_STRING_TEXT) + 1)  # 25, 26

# The spelled-out bytes of two vectors, so that a slip in the builders above cannot go unnoticed.
assert DELPHI_UNICODE_TRUE_X64 == bytes.fromhex("b004 0200 ffffffff 04000000 5400 7200 7500 6500 0000")
assert DELPHI_ANSI_SET_X64 == bytes.fromhex("e404 0100 ffffffff 05000000 5b53 6574 5d 00")


class Image:
    """A zero-filled memory image at ``base`` with bytes placed at absolute addresses."""

    def __init__(self, base: int, size: int) -> None:
        self.base = base
        self.data = bytearray(size)

    def put(self, address: int, blob: bytes) -> "Image":
        offset = address - self.base
        if offset < 0 or offset + len(blob) > len(self.data):
            raise ValueError("blob does not fit the image")
        self.data[offset:offset + len(blob)] = blob
        return self

    def bytes(self) -> bytes:
        return bytes(self.data)

    def offset(self, address: int) -> int:
        return address - self.base


def unicode_string_x64(buffer_address: int, fields: bytes = UNICODE_STRING_DEVICE_FIELDS) -> bytes:
    return fields + buffer_address.to_bytes(8, "little")


def utf16z(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


class Recorder:
    """Memory wrapper that records reads (for minimal-read assertions)."""

    def __init__(self, memory) -> None:
        self.memory = memory
        self.reads = []

    def read(self, address: int, length: int) -> bytes:
        self.reads.append((address, length))
        return self.memory.read(address, length)
