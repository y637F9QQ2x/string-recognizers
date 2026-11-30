"""Bounds-checked reads over byte buffers and address spaces."""

from __future__ import annotations

from typing import Protocol, Union

from .errors import ParseError

__all__ = [
    "BytesLike",
    "MAX_ADDRESS",
    "MAX_INPUT_BYTES",
    "MAX_READ_BYTES",
    "ByteReader",
    "FlatMemory",
    "Memory",
    "as_bytes",
    "check_int",
    "read_exact",
]

BytesLike = Union[bytes, bytearray, memoryview]

#: Largest buffer any core function accepts (larger inputs raise ParseError instead of exhausting memory).
MAX_INPUT_BYTES = 256 * 1024 * 1024
#: Largest single read through a :class:`Memory` object.
MAX_READ_BYTES = 16 * 1024 * 1024
#: Addresses are unsigned 64-bit values.
MAX_ADDRESS = (1 << 64) - 1

_BYTEORDERS = ("little", "big")


def check_int(value: object, what: str) -> int:
    """Return ``value`` if it is an ``int`` (``bool`` excluded); raise ``TypeError`` otherwise."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{what} must be an int, not {type(value).__name__}")
    return value


def as_bytes(data: BytesLike, *, limit: int = MAX_INPUT_BYTES, what: str = "input") -> bytes:
    """Return ``data`` as immutable ``bytes``; raise :class:`ParseError` above ``limit`` bytes.

    ``TypeError`` is raised for objects that are not bytes-like (a programming error).
    """
    if isinstance(data, bytes):
        size = len(data)
    elif isinstance(data, bytearray):
        size = len(data)
    elif isinstance(data, memoryview):
        size = data.nbytes
    else:
        raise TypeError(f"{what} must be bytes-like, not {type(data).__name__}")
    if size > limit:
        raise ParseError(f"{what} is {size:#x} bytes; the hard cap is {limit:#x}")
    return data if isinstance(data, bytes) else bytes(data)


class ByteReader:
    """Random-access reader whose every access is checked against the end of the buffer.

    Offsets and lengths outside the buffer raise :class:`ParseError`; integer
    conversions never see a short slice, so ``struct.error`` and ``IndexError``
    cannot occur.
    """

    __slots__ = ("data", "size")

    def __init__(self, data: BytesLike, *, limit: int = MAX_INPUT_BYTES) -> None:
        self.data = as_bytes(data, limit=limit)
        self.size = len(self.data)

    def has(self, offset: int, length: int) -> bool:
        """True when ``[offset, offset + length)`` lies inside the buffer."""
        return 0 <= offset and 0 <= length and offset + length <= self.size

    def require(self, offset: int, length: int, what: str = "field") -> None:
        if not self.has(offset, length):
            raise ParseError(f"{what} at offset {offset:#x} (+{length:#x}) is outside the {self.size:#x}-byte input")

    def uint(self, offset: int, width: int, byteorder: str = "little", what: str = "integer") -> int:
        if byteorder not in _BYTEORDERS:
            raise ValueError(f"byteorder must be 'little' or 'big', not {byteorder!r}")
        self.require(offset, width, what)
        return int.from_bytes(self.data[offset:offset + width], byteorder)

    def sint(self, offset: int, width: int, byteorder: str = "little", what: str = "integer") -> int:
        if byteorder not in _BYTEORDERS:
            raise ValueError(f"byteorder must be 'little' or 'big', not {byteorder!r}")
        self.require(offset, width, what)
        return int.from_bytes(self.data[offset:offset + width], byteorder, signed=True)

    def u8(self, offset: int, what: str = "u8") -> int:
        self.require(offset, 1, what)
        return self.data[offset]

    def u16(self, offset: int, what: str = "u16") -> int:
        return self.uint(offset, 2, "little", what)

    def u32(self, offset: int, what: str = "u32") -> int:
        return self.uint(offset, 4, "little", what)

    def u64(self, offset: int, what: str = "u64") -> int:
        return self.uint(offset, 8, "little", what)

    def i32(self, offset: int, what: str = "i32") -> int:
        return self.sint(offset, 4, "little", what)

    def bytes_at(self, offset: int, length: int, what: str = "bytes") -> bytes:
        self.require(offset, length, what)
        return self.data[offset:offset + length]


class Memory(Protocol):
    """Anything that can read bytes at a virtual address.

    ``read`` returns at most ``length`` bytes starting at ``address`` and stops
    at the first unreadable byte (an empty result when ``address`` itself is
    unreadable), like Binary Ninja's ``BinaryView.read``.
    """

    def read(self, address: int, length: int) -> bytes:  # pragma: no cover - protocol signature only
        ...


class FlatMemory:
    """A byte buffer mapped at virtual address ``base``."""

    __slots__ = ("data", "base", "end")

    def __init__(self, data: BytesLike, base: int = 0) -> None:
        self.data = as_bytes(data)
        check_int(base, "base")
        if not 0 <= base <= MAX_ADDRESS:
            raise ValueError(f"base {base:#x} is not a 64-bit address")
        self.base = base
        self.end = base + len(self.data)

    def contains(self, address: int, length: int = 1) -> bool:
        return self.base <= address and length >= 0 and address + length <= self.end

    def read(self, address: int, length: int) -> bytes:
        if length <= 0 or address < self.base or address >= self.end:
            return b""
        lo = address - self.base
        return self.data[lo:lo + length]


def read_exact(memory: Memory, address: int, length: int, what: str = "data") -> bytes:
    """Read exactly ``length`` bytes at ``address``; raise :class:`ParseError` when they are not all readable."""
    if length < 0 or length > MAX_READ_BYTES:
        raise ParseError(f"{what}: a read of {length:#x} bytes is outside the {MAX_READ_BYTES:#x}-byte cap")
    if address < 0 or address > MAX_ADDRESS or (length and address + length - 1 > MAX_ADDRESS):
        raise ParseError(f"{what}: address {address:#x} (+{length:#x}) is not a 64-bit address range")
    if length == 0:
        return b""
    raw = memory.read(address, length)
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ParseError(f"{what}: memory returned {type(raw).__name__}, not bytes")
    raw = bytes(raw)
    if len(raw) != length:
        raise ParseError(f"{what} at {address:#x} (+{length:#x}) is not readable")
    return raw
