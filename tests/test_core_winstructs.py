import random
import struct

import pytest

from _fixtures import (ANSI_STRING_FIELDS, ANSI_STRING_TEXT, UNICODE_STRING_DEVICE_TEXT, Image, Recorder,
                       unicode_string_x64, utf16z)
from string_recognizers.core.errors import ParseError
from string_recognizers.core.reader import FlatMemory
from string_recognizers.core.winstructs import (build_ansi_string, build_unicode_string, parse_ansi_string,
                                                parse_unicode_string, read_ansi_string, read_unicode_string,
                                                struct_size)

BASE = 0x140000000


def _device_image():
    image = Image(BASE, 0x100)
    image.put(BASE, unicode_string_x64(BASE + 0x40))
    image.put(BASE + 0x40, utf16z(UNICODE_STRING_DEVICE_TEXT))
    return image


def test_rtlinitunicodestring_vector_x64():
    image = _device_image()
    assert parse_unicode_string(image.bytes(), 0, base=BASE) == UNICODE_STRING_DEVICE_TEXT
    result = read_unicode_string(image.bytes(), 0, base=BASE)
    assert result.kind == "unicode-string"
    assert (result.start, result.end, result.anchor) == (BASE, BASE + 16, BASE)
    assert (result.data_start, result.data_length) == (BASE + 0x40, 46)
    assert result.details == (("length", 46), ("maximum_length", 48), ("buffer", BASE + 0x40))


def test_rtlinitansistring_vector_x64():
    image = Image(BASE, 0x80)
    image.put(BASE + 8, ANSI_STRING_FIELDS + (BASE + 0x30).to_bytes(8, "little"))
    image.put(BASE + 0x30, ANSI_STRING_TEXT.encode() + b"\x00")
    assert parse_ansi_string(image.bytes(), 8, base=BASE) == ANSI_STRING_TEXT
    result = read_ansi_string(image.bytes(), 8, base=BASE)
    assert result.kind == "ansi-string" and result.data_length == 25 and result.encoding == "cp1252"


def test_builders_reproduce_the_windows_layout():
    header, buffer = build_unicode_string(UNICODE_STRING_DEVICE_TEXT, buffer_address=BASE + 0x40)
    assert header == unicode_string_x64(BASE + 0x40)
    assert buffer == utf16z(UNICODE_STRING_DEVICE_TEXT)
    header, buffer = build_ansi_string(ANSI_STRING_TEXT, buffer_address=0x1234)
    assert header == ANSI_STRING_FIELDS + (0x1234).to_bytes(8, "little")
    assert buffer == ANSI_STRING_TEXT.encode() + b"\x00"


def test_x86_layout():
    header, buffer = build_unicode_string("Hello", buffer_address=0x401010, ptrsize=4)
    assert header == struct.pack("<HHI", 10, 12, 0x401010)
    image = Image(0x401000, 0x40).put(0x401000, header).put(0x401010, buffer)
    assert parse_unicode_string(image.bytes(), 0, ptrsize=4, base=0x401000) == "Hello"
    assert read_unicode_string(image.bytes(), 0, ptrsize=4, base=0x401000).end == 0x401008
    assert struct_size(4) == 8 and struct_size(8) == 16


def test_external_memory_and_minimal_reads():
    struct_bytes = unicode_string_x64(0x7FF000001000)
    heap = FlatMemory(utf16z(UNICODE_STRING_DEVICE_TEXT), base=0x7FF000001000)
    recorder = Recorder(heap)
    assert parse_unicode_string(struct_bytes, 0, memory=recorder) == UNICODE_STRING_DEVICE_TEXT
    assert recorder.reads == [(0x7FF000001000, 46)]
    assert parse_unicode_string(struct_bytes, 0) is None  # the buffer is not inside the input


@pytest.mark.parametrize("fields, message", [
    (struct.pack("<HHI", 50, 48, 0), "exceeds MaximumLength"),
    (struct.pack("<HHI", 45, 48, 0), "whole UTF-16"),
    (struct.pack("<HHI", 46, 47, 0), "whole UTF-16"),
    (struct.pack("<HHI", 46, 48, 1), "padding"),
])
def test_unicode_field_validation(fields, message):
    image = _device_image()
    image.put(BASE, fields)
    with pytest.raises(ParseError, match=message):
        read_unicode_string(image.bytes(), 0, base=BASE)


def test_buffer_validation():
    image = _device_image()
    image.put(BASE + 8, (0).to_bytes(8, "little"))
    with pytest.raises(ParseError, match="NULL"):
        read_unicode_string(image.bytes(), 0, base=BASE)
    image.put(BASE + 8, (BASE + 0x41).to_bytes(8, "little"))
    with pytest.raises(ParseError, match="aligned"):
        read_unicode_string(image.bytes(), 0, base=BASE)
    image.put(BASE + 8, (BASE + 0xF0).to_bytes(8, "little"))
    with pytest.raises(ParseError, match="not readable"):
        read_unicode_string(image.bytes(), 0, base=BASE)
    image.put(BASE + 8, (2 ** 64 - 4).to_bytes(8, "little"))
    with pytest.raises(ParseError, match="64-bit"):
        read_unicode_string(image.bytes(), 0, base=BASE, require_aligned_buffer=False)


def test_text_validation():
    image = Image(0, 0x40)
    image.put(0, struct.pack("<HHIQ", 4, 6, 0, 0x20))
    image.put(0x20, "A\x00".encode("utf-16-le"))
    assert parse_unicode_string(image.bytes(), 0) is None
    assert parse_unicode_string(image.bytes(), 0, allow_nul=True) == "A\x00"
    image.put(0x20, b"\x00\xd8A\x00")
    with pytest.raises(ParseError, match="utf-16"):
        read_unicode_string(image.bytes(), 0)
    image.put(0x20, "AB".encode("utf-16-le"))
    assert parse_unicode_string(image.bytes(), 0, min_length=3) is None
    assert parse_unicode_string(image.bytes(), 0, max_bytes=2) is None


def test_options_relax_checks():
    image = _device_image()
    image.put(BASE + 4, b"\xcc\xcc\xcc\xcc")  # stack garbage in the padding
    assert parse_unicode_string(image.bytes(), 0, base=BASE) is None
    assert parse_unicode_string(image.bytes(), 0, base=BASE, check_padding=False) == UNICODE_STRING_DEVICE_TEXT
    odd = Image(0, 0x40).put(0, struct.pack("<HHIQ", 4, 4, 0, 0x21)).put(0x21, "Hi".encode("utf-16-le"))
    assert parse_unicode_string(odd.bytes(), 0) is None
    assert parse_unicode_string(odd.bytes(), 0, require_aligned_buffer=False) == "Hi"


def test_empty_strings():
    empty = struct.pack("<HHIQ", 0, 0, 0, 0)
    assert parse_unicode_string(empty, 0) is None
    result = read_unicode_string(empty, 0, min_length=0)
    assert result.value == "" and result.data_start == 0 and result.data_length == 0
    assert read_ansi_string(empty, 0, min_length=0).value == ""


def test_truncated_structures():
    image = _device_image().bytes()
    for size in range(16):
        assert parse_unicode_string(image[:size], 0, base=BASE) is None
    assert parse_unicode_string(image, -1, base=BASE) is None
    assert parse_unicode_string(image, len(image), base=BASE) is None


def test_ansi_encoding_option():
    image = Image(0, 0x40).put(0, struct.pack("<HHIQ", 6, 6, 0, 0x20)).put(0x20, "Привет".encode("cp1251"))
    assert parse_ansi_string(image.bytes(), 0) == "Ïðèâåò"
    assert parse_ansi_string(image.bytes(), 0, encoding="cp1251") == "Привет"
    with pytest.raises(ValueError):
        read_ansi_string(image.bytes(), 0, encoding="utf-16-le")


def test_argument_errors():
    with pytest.raises(ValueError):
        read_unicode_string(b"", 0, ptrsize=2)
    with pytest.raises(TypeError):
        read_unicode_string(b"", "0")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_unicode_string(b"", 0, check_padding=None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        build_unicode_string("x", buffer_address=-1)
    with pytest.raises(ValueError):
        build_unicode_string("x", buffer_address=2 ** 32, ptrsize=4)
    with pytest.raises(ValueError):
        build_unicode_string("x" * 40000, buffer_address=0)
    with pytest.raises(ValueError):
        build_unicode_string("abc", buffer_address=0, maximum_length=2)
    with pytest.raises(ValueError):
        build_ansi_string("x", buffer_address=0, encoding="utf-16-le")
    with pytest.raises(TypeError):
        build_ansi_string("x", buffer_address=0, terminator="no")  # type: ignore[arg-type]


def test_round_trips():
    rng = random.Random(42)
    alphabet = "abcXYZ019 \\:.\u00e9\u4e2d\U0001F600"
    for _ in range(400):
        ptrsize = rng.choice((4, 8))
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 40)))
        base = rng.choice((0, 0x400000, 0x7FFE0000))
        buffer_offset = 0x40 + 2 * rng.randint(0, 8)
        terminator = rng.random() < 0.7
        header, buffer = build_unicode_string(text, buffer_address=base + buffer_offset, ptrsize=ptrsize,
                                              terminator=terminator)
        image = Image(base, 0x200).put(base, header).put(base + buffer_offset, buffer)
        assert read_unicode_string(image.bytes(), 0, ptrsize=ptrsize, base=base).value == text
        ansi = "".join(rng.choice("abcXYZ019 \\:.") for _ in range(rng.randint(1, 40)))
        header, buffer = build_ansi_string(ansi, buffer_address=base + 0x41, ptrsize=ptrsize, terminator=terminator,
                                           maximum_length=len(ansi) + 7)
        image = Image(base, 0x200).put(base, header).put(base + 0x41, buffer)
        result = read_ansi_string(image.bytes(), 0, ptrsize=ptrsize, base=base)
        assert result.value == ansi and result.detail("maximum_length") == len(ansi) + 7
