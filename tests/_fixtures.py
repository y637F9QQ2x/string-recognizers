"""Known-answer vectors and small builders shared by the tests.

Provenance of the byte vectors:

* ``DELPHI_*``: copied from string literals in Inno Setup uninstallers (written
  in Delphi) installed on the development machine: ``unins001.exe`` of Git
  for Windows (x64, PE machine 0x8664) and ``unins000.exe`` of KeePass 2
  (x86, machine 0x14c).
* ``BSTR_*``: bytes around the pointers returned by ``SysAllocString`` /
  ``SysAllocStringByteLen`` (oleaut32.dll, Windows 11, x64 process).
* ``UNICODE_STRING_*`` / ``ANSI_STRING_*``: structures filled by
  ``RtlInitUnicodeString`` / ``RtlInitAnsiString`` (ntdll.dll, Windows 11, x64).
"""

from __future__ import annotations

# Delphi UnicodeString literal 'True' (x64): codePage 1200, elemSize 2, refCnt -1, length 4, UTF-16LE, #0#0.
DELPHI_UNICODE_TRUE_X64 = bytes.fromhex("b004 0200 ffffffff 04000000 5400 7200 7500 6500 0000")
DELPHI_UNICODE_FALSE_X64 = bytes.fromhex("b004 0200 ffffffff 05000000 4600 6100 6c00 7300 6500 0000")
# Same layout from the 32-bit build: '+Inf'.
DELPHI_UNICODE_INF_X86 = bytes.fromhex("b004 0200 ffffffff 04000000 2b00 4900 6e00 6600 0000")
# Delphi AnsiString literal '[Set]' (x64): codePage 1252, elemSize 1, refCnt -1, length 5, chars, #0.
DELPHI_ANSI_SET_X64 = bytes.fromhex("e404 0100 ffffffff 05000000 5b53 6574 5d 00")
DELPHI_ANSI_METHOD_X64 = bytes.fromhex("e404 0100 ffffffff 08000000 5b4d 6574 686f 645d 00")
# RTTI ShortStrings.
SHORT_TOBJECT = bytes.fromhex("07 544f626a656374")
SHORT_SYSTEM = bytes.fromhex("06 53797374656d")
SHORT_TCOMPONENT = bytes.fromhex("0a 54436f6d706f6e656e74")

BSTR_HELLO = bytes.fromhex("0a000000 4800 6500 6c00 6c00 6f00 0000")
BSTR_EMPTY = bytes.fromhex("00000000 0000")
BSTR_CAFE_CHINESE = bytes.fromhex("0e000000 6300 6100 6600 e900 2000 2d4e 8765 0000")  # 'café 中文'
BSTR_ODD_BINARY = bytes.fromhex("03000000 616263 0000")  # SysAllocStringByteLen("abc", 3)

UNICODE_STRING_DEVICE_TEXT = "\\Device\\HarddiskVolume1"
UNICODE_STRING_DEVICE_FIELDS = bytes.fromhex("2e00 3000 00000000")  # Length 46, MaximumLength 48, padding
ANSI_STRING_TEXT = "NtQueryInformationProcess"
ANSI_STRING_FIELDS = bytes.fromhex("1900 1a00 00000000")  # Length 25, MaximumLength 26, padding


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
