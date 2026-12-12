"""std::string layouts: synthetic objects hand-assembled from the memory layouts described in
``string_recognizers/core/stdstring.py`` (Microsoft STL, libstdc++ C++11 and copy-on-write, libc++) and round-tripped
through the builder.  No library code is used."""

import random
import struct

import pytest

from _fixtures import Image
from string_recognizers.core.errors import ParseError
from string_recognizers.core.reader import FlatMemory
from string_recognizers.core.stdstring import (build_std_string, detect_sso_layout, expand_compiler, object_size,
                                               parse_std_string, pointer_size, read_std_string)

OBJ = 0x10000
HEAP = 0x10100
LONG = "this string is longer than 22 bytes"


def q(value):
    return struct.pack("<Q", value)


def d(value):
    return struct.pack("<I", value)


def image_with(obj_bytes, heap_bytes=b"", heap_at=HEAP):
    image = Image(OBJ, 0x200).put(OBJ, obj_bytes)
    if heap_bytes:
        image.put(heap_at, heap_bytes)
    return image.bytes()


# --------------------------------------------------------------------------- hand-assembled objects


def test_msvc_x64_small_and_large():
    small = b"hello".ljust(16, b"\x00") + q(5) + q(15)
    assert detect_sso_layout(image_with(small), 0, "x86_64", "msvc", base=OBJ) == "msvc-sso"
    result = read_std_string(image_with(small), 0, "x64", "msvc", base=OBJ)
    assert result.value == "hello" and result.data_start == OBJ and result.end == OBJ + 32
    assert result.detail("size") == 5 and result.detail("capacity") == 15
    large = q(HEAP) + q(0) + q(len(LONG)) + q(47)
    data = image_with(large, LONG.encode() + b"\x00")
    assert detect_sso_layout(data, 0, "x64", "msvc", base=OBJ) == "msvc-heap"
    assert parse_std_string(data, 0, "x64", "msvc", base=OBJ) == LONG
    assert read_std_string(data, 0, "x64", "msvc", base=OBJ).data_start == HEAP


def test_msvc_x86_and_debug_proxy():
    small = b"hi".ljust(16, b"\x00") + d(2) + d(15)
    assert parse_std_string(small, 0, "x86", "msvc") == "hi"
    assert object_size("x86", "msvc") == 24 and object_size("x64", "msvc") == 32
    debug = q(0x5000) + b"hi".ljust(16, b"\x00") + q(2) + q(15)
    assert detect_sso_layout(debug, 0, "x64", "msvc-debug") == "msvc-debug-sso"
    assert read_std_string(debug, 0, "x64", "msvc-debug").detail("proxy") == 0x5000
    assert detect_sso_layout(q(0) + debug[8:], 0, "x64", "msvc-debug") is None  # NULL proxy
    assert object_size("x64", "msvc-debug") == 40


@pytest.mark.parametrize("obj, heap, message", [
    (b"hello".ljust(16, b"\x00") + q(5) + q(5), b"", "below the small-string capacity"),
    (b"hello".ljust(16, b"\x00") + q(16) + q(15), b"", "exceeds its capacity"),
    (b"hellohellohello!" + q(15) + q(15), b"", "not NUL-terminated"),
    (q(0) + q(0) + q(20) + q(31), b"", "NULL"),
    (q(HEAP) + q(0) + q(20) + q(31), b"x" * 21, "not NUL-terminated"),
    (q(0x9000) + q(0) + q(20) + q(31), b"", "not readable"),
    (q(HEAP) + q(0) + q(20) + q(2 ** 63), b"", "impossibly large"),
])
def test_msvc_validation(obj, heap, message):
    with pytest.raises(ParseError, match=message):
        read_std_string(image_with(obj, heap), 0, "x64", "msvc", base=OBJ)


def test_libstdcxx_cxx11():
    local = q(OBJ + 16) + q(5) + b"hello".ljust(16, b"\x00")
    assert detect_sso_layout(image_with(local), 0, "x64", "libstdc++", base=OBJ) == "libstdc++-sso"
    assert read_std_string(image_with(local), 0, "x64", "libstdc++", base=OBJ).data_start == OBJ + 16
    heap = q(HEAP) + q(len(LONG)) + q(len(LONG)) + q(0)
    data = image_with(heap, LONG.encode() + b"\x00")
    assert detect_sso_layout(data, 0, "x64", "libstdc++-cxx11", base=OBJ) == "libstdc++-heap"
    x86 = d(OBJ + 8) + d(3) + b"abc".ljust(16, b"\x00")
    assert parse_std_string(image_with(x86), 0, "x86", "libstdc++", base=OBJ) == "abc"
    assert object_size("x64", "libstdc++") == 32 and object_size(4, "libstdc++-cxx11") == 24


@pytest.mark.parametrize("obj, heap, message", [
    (q(OBJ + 16) + q(16) + b"x" * 16, b"", "exceeds 15"),
    (q(OBJ + 16) + q(5) + b"hellohellohello!", b"", "not NUL-terminated"),
    (q(HEAP) + q(5) + q(15) + q(0), b"hello\x00", "would fit the local buffer"),
    (q(HEAP) + q(40) + q(30) + q(0), b"", "exceeds its capacity"),
])
def test_libstdcxx_cxx11_validation(obj, heap, message):
    with pytest.raises(ParseError, match=message):
        read_std_string(image_with(obj, heap), 0, "x64", "libstdc++-cxx11", base=OBJ)


def test_libstdcxx_cow():
    rep = q(5) + q(5) + struct.pack("<i", 0) + b"\x00" * 4
    data = image_with(q(HEAP + 24), rep + b"hello\x00")
    assert detect_sso_layout(data, 0, "x64", "libstdc++", base=OBJ) == "libstdc++-cow"
    result = read_std_string(data, 0, "x64", "libstdc++-cow", base=OBJ)
    assert result.value == "hello" and result.detail("refcount") == 0 and result.end == OBJ + 8
    leaked = image_with(q(HEAP + 24), q(5) + q(8) + struct.pack("<i", -1) + b"\x00" * 4 + b"hello\x00")
    assert read_std_string(leaked, 0, "x64", "libstdc++-cow", base=OBJ).detail("refcount") == -1
    x86 = image_with(d(HEAP + 12), d(3) + d(3) + struct.pack("<i", 2) + b"abc\x00")
    assert parse_std_string(x86, 0, "x86", "libstdc++-cow", base=OBJ) == "abc"
    empty_rep = image_with(q(HEAP + 24), q(0) + q(0) + struct.pack("<i", 0) + b"\x00" * 4 + b"\x00")
    assert parse_std_string(empty_rep, 0, "x64", "libstdc++-cow", base=OBJ) == ""
    assert object_size("x64", "libstdc++-cow") == 8


@pytest.mark.parametrize("obj, heap, message", [
    (q(0), b"", "NULL"),
    (q(16), b"", "no room"),
    (q(HEAP + 24), q(5) + q(5) + struct.pack("<i", -2) + b"\x00" * 4 + b"hello\x00", "below -1"),
    (q(HEAP + 24), q(9) + q(5) + struct.pack("<i", 0) + b"\x00" * 4 + b"hello\x00", "exceeds its capacity"),
    (q(0x9000), b"", "not readable"),
])
def test_libstdcxx_cow_validation(obj, heap, message):
    with pytest.raises(ParseError, match=message):
        read_std_string(image_with(obj, heap), 0, "x64", "libstdc++-cow", base=OBJ)


def test_libcxx_short_and_long():
    short = bytes([5 << 1]) + b"hello".ljust(23, b"\x00")
    assert detect_sso_layout(short, 0, "aarch64", "libc++") == "libc++-short"
    assert read_std_string(short, 0, "arm64", "libc++", base=OBJ).data_start == OBJ + 1
    longest_short = bytes([22 << 1]) + b"x" * 22 + b"\x00"
    assert parse_std_string(longest_short, 0, "x64", "libc++") == "x" * 22
    long = q(48 | 1) + q(len(LONG)) + q(HEAP)
    data = image_with(long, LONG.encode() + b"\x00")
    assert detect_sso_layout(data, 0, "x64", "libc++", base=OBJ) == "libc++-long"
    assert read_std_string(data, 0, "x64", "libc++", base=OBJ).detail("capacity") == 47
    x86_short = bytes([10 << 1]) + b"0123456789\x00"
    assert parse_std_string(x86_short, 0, "x86", "libc++") == "0123456789"
    assert parse_std_string(bytes(24), 0, "x64", "libc++") == ""  # default-constructed: all zero
    assert object_size("x64", "libc++") == 24 and object_size("armv7", "libc++") == 12


@pytest.mark.parametrize("obj, heap, message", [
    (bytes([23 << 1]) + b"x" * 23, b"", "exceeds 22"),
    (bytes([3 << 1]) + b"abcd" + bytes(19), b"", "not NUL-terminated"),
    (q(1) + q(0) + q(HEAP), b"", "zero allocation"),
    (q(16 | 1) + q(3) + q(HEAP), b"abc\x00", "would fit the short buffer"),
    (q(48 | 1) + q(50) + q(HEAP), b"", "exceeds its capacity"),
    (q(48 | 1) + q(3) + q(0), b"", "NULL"),
])
def test_libcxx_validation(obj, heap, message):
    with pytest.raises(ParseError, match=message):
        read_std_string(image_with(obj, heap), 0, "x64", "libc++", base=OBJ)


def test_options_and_external_memory():
    long = q(HEAP) + q(0) + q(4) + q(31)
    heap = FlatMemory(b"caf\xe9\x00", base=HEAP)
    assert parse_std_string(long, 0, "x64", "msvc", memory=heap) is None  # not UTF-8
    assert parse_std_string(long, 0, "x64", "msvc", memory=heap, encoding="cp1252") == "café"
    nul = b"a\x00b".ljust(16, b"\x00") + q(3) + q(15)
    assert parse_std_string(nul, 0, "x64", "msvc") is None
    assert parse_std_string(nul, 0, "x64", "msvc", allow_nul=True) == "a\x00b"
    assert parse_std_string(nul, 0, "x64", "msvc", allow_nul=True, min_length=4) is None
    small = b"hello".ljust(16, b"\x00") + q(5) + q(15)
    assert parse_std_string(small, 0, "x64", "msvc", max_bytes=4) is None
    with pytest.raises(ValueError):
        read_std_string(small, 0, "x64", "msvc", encoding="utf-16-le")


def test_truncation_and_offsets():
    small = b"hello".ljust(16, b"\x00") + q(5) + q(15)
    for size in range(len(small)):
        assert parse_std_string(small[:size], 0, "x64", "msvc") is None
    assert parse_std_string(small, -8, "x64", "msvc") is None
    assert parse_std_string(small, 1, "x64", "msvc") is None


def test_arch_and_compiler_names():
    assert pointer_size("x86_64") == 8 and pointer_size("thumb2") == 4 and pointer_size(" AArch64 ") == 8
    assert pointer_size(4) == 4
    assert pointer_size("mips32") == 4 and pointer_size("ppc64") == 8 and pointer_size("sparc") == 4
    for bad in ("z80", "6502", ""):
        with pytest.raises(ValueError, match="unsupported architecture"):
            pointer_size(bad)
    with pytest.raises(ValueError):
        pointer_size(2)
    with pytest.raises(TypeError):
        pointer_size(True)
    with pytest.raises(TypeError):
        pointer_size(None)  # type: ignore[arg-type]
    assert expand_compiler("libstdc++") == ("libstdc++-cxx11", "libstdc++-cow")
    assert expand_compiler(" MSVC ") == ("msvc",)
    with pytest.raises(ValueError, match="unknown compiler"):
        expand_compiler("borland")
    with pytest.raises(TypeError):
        expand_compiler(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        detect_sso_layout(b"", 0, "x64", "gcc")


def test_layout_errors_name_every_attempt():
    with pytest.raises(ParseError, match="libstdc\\+\\+-cxx11: .*; libstdc\\+\\+-cow: "):
        read_std_string(bytes(32), 0, "x64", "libstdc++")


# --------------------------------------------------------------------------- builder


@pytest.mark.parametrize("compiler, short_label, long_label", [
    ("msvc", "msvc-sso", "msvc-heap"), ("msvc-debug", "msvc-debug-sso", "msvc-debug-heap"),
    ("libstdc++", "libstdc++-sso", "libstdc++-heap"), ("libstdc++-cow", "libstdc++-cow", "libstdc++-cow"),
    ("libc++", "libc++-short", "libc++-long"),
])
@pytest.mark.parametrize("arch", ["x86", "x86_64"])
def test_builder_round_trips(compiler, short_label, long_label, arch):
    rng = random.Random(42)
    for _ in range(60):
        text = "".join(rng.choice("abcdefXYZ 0123é") for _ in range(rng.randint(0, 60)))
        force = rng.random() < 0.2
        obj, heap = build_std_string(text, arch, compiler, address=OBJ, heap_address=HEAP, force_heap=force)
        data = image_with(obj, heap)
        layout = detect_sso_layout(data, 0, arch, compiler, base=OBJ)
        assert layout in (short_label, long_label)
        assert (layout == long_label) == bool(heap) or short_label == long_label
        assert parse_std_string(data, 0, arch, compiler, base=OBJ) == text
        assert len(obj) == object_size(arch, compiler)


def test_builder_capacities():
    obj, heap = build_std_string("x" * 20, "x64", "msvc", address=OBJ, heap_address=HEAP)
    assert struct.unpack_from("<QQ", obj, 16) == (20, 31) and len(heap) == 32
    obj, heap = build_std_string("x" * 20, "x64", "libstdc++", address=OBJ, heap_address=HEAP)
    assert struct.unpack_from("<Q", obj, 16)[0] == 20
    obj, heap = build_std_string("x" * 30, "x64", "libc++", address=OBJ, heap_address=HEAP)
    assert struct.unpack_from("<Q", obj, 0)[0] == 32 | 1
    obj, _ = build_std_string("x" * 20, "x64", "msvc", address=OBJ, heap_address=HEAP, capacity=40)
    assert struct.unpack_from("<Q", obj, 24)[0] == 40


def test_builder_errors():
    with pytest.raises(ValueError, match="heap_address"):
        build_std_string("x" * 30, "x64", "msvc", address=OBJ)
    with pytest.raises(ValueError, match="smaller than the string"):
        build_std_string("x" * 30, "x64", "msvc", address=OBJ, heap_address=HEAP, capacity=10)
    with pytest.raises(ValueError, match="at least 16"):
        build_std_string("x", "x64", "msvc", address=OBJ, heap_address=HEAP, force_heap=True, capacity=15)
    with pytest.raises(ValueError, match="above 15"):
        build_std_string("x", "x64", "libstdc++", address=OBJ, heap_address=HEAP, force_heap=True, capacity=15)
    with pytest.raises(ValueError, match="at least 23"):
        build_std_string("x", "x64", "libc++", address=OBJ, heap_address=HEAP, force_heap=True, capacity=21)
    with pytest.raises(ValueError, match="odd"):
        build_std_string("x" * 30, "x64", "libc++", address=OBJ, heap_address=HEAP, capacity=40)
    with pytest.raises(ValueError, match="refcount"):
        build_std_string("x", "x64", "libstdc++-cow", address=OBJ, heap_address=HEAP, refcount=-2)
    with pytest.raises(ValueError):
        build_std_string("x", "x64", "msvc", address=-1)
    with pytest.raises(ValueError):
        build_std_string("x", "x86", "msvc", address=OBJ, heap_address=2 ** 33, force_heap=True)
    with pytest.raises(ValueError):
        build_std_string("x", "x64", "msvc", address=OBJ, encoding="utf-16-le")
    with pytest.raises(TypeError):
        build_std_string("x", "x64", "msvc", address=OBJ, force_heap=1)  # type: ignore[arg-type]
