import pytest

from string_recognizers.core import limits
from string_recognizers.core.errors import ParseError
from string_recognizers.core.reader import (MAX_ADDRESS, MAX_READ_BYTES, ByteReader, FlatMemory, as_bytes, check_int,
                                            read_exact)


def test_parse_error_is_a_value_error():
    assert issubclass(ParseError, ValueError)


def test_check_int_rejects_bool_and_non_int():
    assert check_int(5, "x") == 5
    for bad in (True, 1.0, "1", None):
        with pytest.raises(TypeError):
            check_int(bad, "x")


def test_as_bytes_accepts_bytes_like_and_enforces_limit():
    assert as_bytes(b"ab") == b"ab"
    assert as_bytes(bytearray(b"ab")) == b"ab"
    assert as_bytes(memoryview(b"abc")[1:]) == b"bc"
    original = b"xyz"
    assert as_bytes(original) is original  # no copy for bytes
    with pytest.raises(ParseError, match="hard cap"):
        as_bytes(b"abcd", limit=3)
    with pytest.raises(TypeError):
        as_bytes("text")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        as_bytes([1, 2])  # type: ignore[arg-type]


def test_memoryview_size_uses_nbytes():
    import array

    view = memoryview(array.array("H", [1, 2, 3]))
    assert as_bytes(view) == b"\x01\x00\x02\x00\x03\x00"
    with pytest.raises(ParseError):
        as_bytes(view, limit=5)


def test_byte_reader_integers():
    reader = ByteReader(bytes(range(16)))
    assert reader.size == 16
    assert reader.u8(3) == 3
    assert reader.u16(0) == 0x0100
    assert reader.u32(4) == 0x07060504
    assert reader.u64(8) == 0x0F0E0D0C0B0A0908
    assert reader.uint(0, 2, "big") == 0x0001
    assert ByteReader(b"\xff\xff\xff\xff").i32(0) == -1
    assert ByteReader(b"\xfe\xff").sint(0, 2) == -2
    assert ByteReader(b"\xff\xfe").sint(0, 2, "big") == -2
    assert reader.bytes_at(2, 3) == b"\x02\x03\x04"
    assert reader.bytes_at(16, 0) == b""


@pytest.mark.parametrize("offset, length", [(-1, 1), (15, 2), (16, 1), (0, 17), (2 ** 70, 1), (0, -1)])
def test_byte_reader_bounds(offset, length):
    reader = ByteReader(bytes(16))
    assert not reader.has(offset, length)
    with pytest.raises(ParseError, match="outside"):
        reader.bytes_at(offset, length)


def test_byte_reader_rejects_bad_byteorder():
    reader = ByteReader(b"\x00\x00")
    with pytest.raises(ValueError):
        reader.uint(0, 2, "middle")
    with pytest.raises(ValueError):
        reader.sint(0, 2, "middle")


def test_byte_reader_limit():
    with pytest.raises(ParseError):
        ByteReader(b"12345", limit=4)


def test_flat_memory_reads_like_binaryview():
    memory = FlatMemory(b"abcdef", base=0x1000)
    assert memory.read(0x1000, 3) == b"abc"
    assert memory.read(0x1004, 10) == b"ef"  # stops at the end
    assert memory.read(0xFFF, 4) == b""  # unreadable start reads nothing
    assert memory.read(0x1006, 1) == b""
    assert memory.read(0x1000, 0) == b""
    assert memory.read(0x1000, -1) == b""
    assert memory.contains(0x1000, 6) and not memory.contains(0x1001, 6) and not memory.contains(0xFFF)
    with pytest.raises(ValueError):
        FlatMemory(b"", base=-1)
    with pytest.raises(TypeError):
        FlatMemory(b"", base="0")  # type: ignore[arg-type]


def test_read_exact():
    memory = FlatMemory(b"abcdef", base=0x10)
    assert read_exact(memory, 0x11, 2) == b"bc"
    assert read_exact(memory, 0x11, 0) == b""
    with pytest.raises(ParseError, match="not readable"):
        read_exact(memory, 0x14, 3)
    with pytest.raises(ParseError, match="64-bit"):
        read_exact(memory, -1, 1)
    with pytest.raises(ParseError, match="64-bit"):
        read_exact(memory, MAX_ADDRESS, 2)
    with pytest.raises(ParseError, match="cap"):
        read_exact(memory, 0, MAX_READ_BYTES + 1)
    with pytest.raises(ParseError, match="cap"):
        read_exact(memory, 0, -1)


def test_read_exact_rejects_non_bytes_from_memory():
    class Broken:
        def read(self, address, length):
            return "text"

    with pytest.raises(ParseError, match="not bytes"):
        read_exact(Broken(), 0, 4)

    class Mutable:
        def read(self, address, length):
            return bytearray(length)

    assert read_exact(Mutable(), 0, 4) == bytes(4)


def test_limit_checks():
    assert limits.check_bool(True, "x") is True
    with pytest.raises(TypeError):
        limits.check_bool(1, "x")
    assert limits.check_offset(-3) == -3
    with pytest.raises(TypeError):
        limits.check_offset(1.5)
    assert limits.check_base(0) == 0
    with pytest.raises(ValueError):
        limits.check_base(-1)
    with pytest.raises(ValueError):
        limits.check_base(MAX_ADDRESS + 1)
    assert limits.check_min_length(0) == 0
    for bad in (-1, limits.HARD_MAX_BYTES + 1):
        with pytest.raises(ValueError):
            limits.check_min_length(bad)
        with pytest.raises(ValueError):
            limits.check_max_bytes(bad)
    assert limits.check_max_bytes(limits.HARD_MAX_BYTES) == limits.HARD_MAX_BYTES
    assert limits.check_ptrsize(4) == 4 and limits.check_ptrsize(8) == 8
    for bad in (2, 16):
        with pytest.raises(ValueError):
            limits.check_ptrsize(bad)
    assert limits.check_byteorder("big") == "big"
    with pytest.raises(ValueError):
        limits.check_byteorder("native")
    assert limits.check_ratio(1, "r") == 1.0
    with pytest.raises(TypeError):
        limits.check_ratio(True, "r")
    with pytest.raises(TypeError):
        limits.check_ratio("0.5", "r")
    with pytest.raises(ValueError):
        limits.check_ratio(1.5, "r")
