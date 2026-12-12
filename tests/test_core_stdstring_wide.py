"""std::wstring / u16string / u32string, big-endian targets and the libc++ alternate layout.

The objects are synthetic: assembled by hand, field by field, from the memory layouts described in
``string_recognizers/core/stdstring.py`` (C = character size, P = pointer size: the Microsoft STL keeps up to
16 / C characters in the object, libstdc++ a local capacity of 15 / C, libc++ (3P - 1) / C characters stored from
byte C, and the field order of libc++'s alternate layout) and round-tripped.  No library code is used.
"""

import random
import struct

import pytest

from _fixtures import Image
from string_recognizers.core import stdstring
from string_recognizers.core.errors import ParseError
from string_recognizers.core.stdstring import (arch_byteorder, build_std_string, char_encoding, detect_sso_layout,
                                               libcxx_min_cap, object_size, parse_std_string, read_std_string)

OBJ = 0x10000
HEAP = 0x10100


def image_with(obj, heap=b""):
    image = Image(OBJ, 0x300).put(OBJ, obj)
    if heap:
        image.put(HEAP, heap)
    return image.bytes()


def u16(text):
    return text.encode("utf-16-le")


def test_msvc_wstring_small_and_heap():
    small = u16("wide").ljust(16, b"\x00") + struct.pack("<QQ", 4, 7)
    result = read_std_string(image_with(small), 0, "x64", "msvc", base=OBJ, char_size=2)
    assert (result.kind, result.value, result.encoding) == ("std-u16string", "wide", "utf-16-le")
    assert result.data_length == 8 and result.detail("capacity") == 7 and result.detail("char_size") == 2
    assert detect_sso_layout(image_with(small), 0, "x64", "msvc", base=OBJ, char_size=2) == "msvc-sso"
    seven = u16("seven77").ljust(16, b"\x00") + struct.pack("<QQ", 7, 7)
    assert parse_std_string(image_with(seven), 0, "x64", "msvc", base=OBJ, char_size=2) == "seven77"
    eight = struct.pack("<Q", HEAP).ljust(16, b"\x00") + struct.pack("<QQ", 8, 15)
    heap = u16("eight888") + b"\x00\x00"
    assert parse_std_string(image_with(eight, heap), 0, "x64", "msvc", base=OBJ, char_size=2) == "eight888"
    with pytest.raises(ParseError, match="below the small-string capacity 7"):
        read_std_string(image_with(u16("ab").ljust(16, b"\x00") + struct.pack("<QQ", 2, 6)), 0, "x64", "msvc",
                        base=OBJ, char_size=2)


def test_libstdcxx_wstring_is_utf32_on_linux():
    local = struct.pack("<QQ", OBJ + 16, 3) + "abc".encode("utf-32-le") + b"\x00" * 4
    result = read_std_string(image_with(local), 0, "x64", "libstdc++", base=OBJ, char_size=4)
    assert result.kind == "std-u32string" and result.value == "abc" and result.detail("capacity") == 3
    too_long = struct.pack("<QQ", OBJ + 16, 4) + "abcd".encode("utf-32-le")
    with pytest.raises(ParseError, match="exceeds 3"):
        read_std_string(image_with(too_long), 0, "x64", "libstdc++-cxx11", base=OBJ, char_size=4)
    heap = struct.pack("<QQQQ", HEAP, 3, 3, 0)
    with pytest.raises(ParseError, match="would fit"):
        read_std_string(image_with(heap, "abc".encode("utf-32-le") + bytes(4)), 0, "x64", "libstdc++-cxx11",
                        base=OBJ, char_size=4)
    five = struct.pack("<QQQQ", HEAP, 5, 5, 0)  # above the local capacity of 3: a heap string
    assert parse_std_string(image_with(five, "heap5".encode("utf-32-le") + bytes(4)), 0, "x64", "libstdc++-cxx11",
                            base=OBJ, char_size=4) == "heap5"


def test_libcxx_wide_short_layout():
    p = 8
    assert libcxx_min_cap(p, 1) == 23 and libcxx_min_cap(p, 2) == 11 and libcxx_min_cap(p, 4) == 5
    assert libcxx_min_cap(4, 4) == 2 and libcxx_min_cap(4, 2) == 5
    short = bytes((5 << 1, 0)) + u16("hello") + b"\x00" * (24 - 2 - 10)
    result = read_std_string(image_with(short), 0, "x64", "libc++", base=OBJ, char_size=2)
    assert result.value == "hello" and result.data_start == OBJ + 2 and result.detail("capacity") == 10
    with pytest.raises(ParseError, match="exceeds 10"):
        read_std_string(image_with(bytes((11 << 1,)) + bytes(23)), 0, "x64", "libc++", base=OBJ, char_size=2)


def test_libcxx_big_endian_flags():
    # Default layout on a big-endian target: is_long is bit 7 of byte 0 and the short size is stored unshifted.
    short = bytes((5,)) + b"hello" + bytes(6)
    result = read_std_string(short, 0, "ppc", "libc++", byteorder="big")
    assert result.value == "hello" and result.detail("layout") == "libc++-short" and result.detail("byteorder") == "big"
    long_obj = struct.pack(">III", 0x80000000 | 32, 20, HEAP)
    heap = b"twenty characters!!!" + b"\x00" * 13
    assert parse_std_string(image_with(long_obj, heap), 0, "ppc", "libc++", base=OBJ, byteorder="big") == \
        "twenty characters!!!"


def test_libcxx_alternate_layout():
    # Little-endian alternate layout: the short size is the last byte (is_long = bit 7 there), data at byte 0.
    short = b"alt short".ljust(23, b"\x00") + bytes((9,))
    result = read_std_string(short, 0, "x64", "libc++-alt")
    assert result.value == "alt short" and result.data_start == 0 and result.detail("layout") == "libc++-alt-short"
    long_obj = struct.pack("<QQQ", HEAP, 30, (1 << 63) | 48)
    heap = b"x" * 30 + b"\x00" * 18
    long_result = read_std_string(image_with(long_obj, heap), 0, "x64", "libc++-alt", base=OBJ)
    assert long_result.detail("layout") == "libc++-alt-long" and long_result.detail("capacity") == 47
    assert parse_std_string(image_with(long_obj, heap), 0, "x64", "libc++", base=OBJ) is None
    # Big-endian alternate layout: is_long is bit 0 of the last byte, the size is shifted.
    be_short = b"abc".ljust(11, b"\x00") + bytes((3 << 1,))
    assert parse_std_string(be_short, 0, "mips32", "libc++-alt", byteorder="big") == "abc"
    assert object_size("x64", "libc++-alt") == 24
    with pytest.raises(ParseError, match="zero allocation"):
        read_std_string(struct.pack("<QQQ", HEAP, 0, 1 << 63), 0, "x64", "libc++-alt")


def test_big_endian_msvc_and_libstdcxx_fields():
    small = b"be".ljust(16, b"\x00") + struct.pack(">II", 2, 15)
    assert parse_std_string(small, 0, "mips32", "msvc", byteorder="big") == "be"
    assert parse_std_string(small, 0, "mips32", "msvc") is None  # little-endian reading sees huge fields
    local = struct.pack(">QQ", OBJ + 16, 4) + b"sprc".ljust(16, b"\x00")
    assert parse_std_string(image_with(local), 0, "sparc64", "libstdc++", base=OBJ, byteorder="big") == "sprc"
    rep = struct.pack(">IIi", 3, 3, 0)
    cow = image_with(struct.pack(">I", HEAP + 12), rep + b"cow\x00")
    assert parse_std_string(cow, 0, "ppc", "libstdc++-cow", base=OBJ, byteorder="big") == "cow"


def test_wide_heap_terminators_are_full_characters():
    obj = struct.pack("<Q", HEAP).ljust(16, b"\x00") + struct.pack("<QQ", 8, 15)
    heap = u16("eight888") + b"\x00A"  # only half a NUL character
    with pytest.raises(ParseError, match="not NUL-terminated"):
        read_std_string(image_with(obj, heap), 0, "x64", "msvc", base=OBJ, char_size=2)
    bad = struct.pack("<Q", HEAP).ljust(16, b"\x00") + struct.pack("<QQ", 8, 15)
    with pytest.raises(ParseError, match="not valid utf-16-le"):
        read_std_string(image_with(bad, b"\x00\xd8" * 8 + b"\x00\x00"), 0, "x64", "msvc", base=OBJ, char_size=2)


def test_char_size_and_byteorder_arguments():
    assert char_encoding(1) == "utf-8" and char_encoding(2, "big") == "utf-16-be" and char_encoding(4) == "utf-32-le"
    assert char_encoding(1, narrow="cp1252") == "cp1252"
    with pytest.raises(ValueError):
        char_encoding(3)
    with pytest.raises(TypeError):
        read_std_string(b"", 0, "x64", "msvc", char_size=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        read_std_string(b"", 0, "x64", "msvc", byteorder="pdp")
    with pytest.raises(ValueError, match="use char_size"):
        read_std_string(b"", 0, "x64", "msvc", encoding="utf-16-le")
    assert arch_byteorder("PPC") == "big" and arch_byteorder("x86_64") == "little"
    with pytest.raises(ValueError):
        arch_byteorder("z80")
    assert stdstring.KINDS[2] == "std-u16string" and "libc++-alt" in stdstring.LAYOUTS


@pytest.mark.parametrize("compiler", ["msvc", "msvc-debug", "libstdc++", "libstdc++-cow", "libc++", "libc++-alt"])
@pytest.mark.parametrize("arch", ["x86", "x86_64"])
@pytest.mark.parametrize("char_size", [1, 2, 4])
@pytest.mark.parametrize("byteorder", ["little", "big"])
def test_wide_builder_round_trips(compiler, arch, char_size, byteorder):
    rng = random.Random(f"{compiler}{arch}{char_size}{byteorder}")
    for _ in range(25):
        text = "".join(rng.choice("abcXYZ 01é中") for _ in range(rng.randint(0, 40)))
        force = rng.random() < 0.2
        obj, heap = build_std_string(text, arch, compiler, address=OBJ, heap_address=HEAP, force_heap=force,
                                     char_size=char_size, byteorder=byteorder)
        data = image_with(obj, heap)
        result = read_std_string(data, 0, arch, compiler, base=OBJ, char_size=char_size, byteorder=byteorder)
        assert result.value == text and len(obj) == object_size(arch, compiler)
        assert result.data_length == len(text.encode(char_encoding(char_size, byteorder)))
        if char_size > 1:
            assert result.kind == stdstring.KINDS[char_size]


def test_wide_builder_errors():
    with pytest.raises(ValueError, match="at least 8"):
        build_std_string("x", "x64", "msvc", address=OBJ, heap_address=HEAP, force_heap=True, capacity=7, char_size=2)
    with pytest.raises(ValueError, match="above 3"):
        build_std_string("x", "x64", "libstdc++", address=OBJ, heap_address=HEAP, force_heap=True, capacity=3,
                         char_size=4)
    with pytest.raises(ValueError, match="at least 11"):
        build_std_string("x", "x64", "libc++", address=OBJ, heap_address=HEAP, force_heap=True, capacity=10,
                         char_size=2)
    with pytest.raises(ValueError, match="odd"):
        build_std_string("x" * 30, "x64", "libc++-alt", address=OBJ, heap_address=HEAP, capacity=40,
                         byteorder="big")
    obj, _ = build_std_string("x" * 30, "x64", "libc++-alt", address=OBJ, heap_address=HEAP, capacity=40)
    assert struct.unpack_from("<Q", obj, 16)[0] == (1 << 63) | 41  # little-endian alternate: the high bit
    with pytest.raises(ValueError):
        build_std_string("x", "x64", "msvc", address=OBJ, char_size=3)
