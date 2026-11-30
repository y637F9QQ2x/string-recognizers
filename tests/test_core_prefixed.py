import random

import pytest

from string_recognizers.core.errors import ParseError
from string_recognizers.core.prefixed import (build_prefixed, parse_u8_prefixed, parse_u16_prefixed,
                                              parse_u32_prefixed, read_prefixed)


def test_known_layouts():
    assert parse_u8_prefixed(b"\x05Hello", 0) == "Hello"
    assert parse_u16_prefixed(b"\x05\x00Hello", 0) == "Hello"
    assert parse_u16_prefixed(b"\x00\x05Hello", 0, byteorder="big") == "Hello"  # Java-style modified length
    assert parse_u32_prefixed(b"\x05\x00\x00\x00Hello", 0) == "Hello"
    assert parse_u32_prefixed(b"\x00\x00\x00\x05Hello", 0, byteorder="big") == "Hello"
    utf16 = "Hi!".encode("utf-16-le")
    assert parse_u16_prefixed(b"\x06\x00" + utf16, 0, encoding="utf-16-le") == "Hi!"
    assert parse_u16_prefixed(b"\x03\x00" + utf16, 0, encoding="utf-16-le", length_units="code_units") == "Hi!"
    assert parse_u8_prefixed(b"\x04\xc3\xa9t\xc3\xa9"[:0] + b"\x05caf\xc3\xa9", 0) == "café"
    assert parse_u8_prefixed(b"\x04caf\xe9", 0, encoding="cp1252") == "café"


def test_result_geometry():
    data = b"\xaa" + b"\x03\x00abc\x00"
    result = read_prefixed(data, 1, 2, base=0x100, require_terminator=True)
    assert result.kind == "u16-prefixed"
    assert (result.start, result.anchor, result.data_start, result.end) == (0x101, 0x101, 0x103, 0x107)
    assert result.detail("prefix") == 3 and result.detail("terminated") is True
    plain = read_prefixed(data, 1, 2)
    assert plain.end == 6 and plain.detail("terminated") is False


@pytest.mark.parametrize("data, kwargs, message", [
    (b"\x05abc", {}, "outside"),
    (b"\x03abc", {"require_terminator": True}, "outside"),
    (b"\x03abcX", {"require_terminator": True}, "terminator"),
    (b"\x03a\x00b", {}, "embedded NUL"),
    (b"\x02\xff\xfe", {}, "not valid utf-8"),
    (b"\x03abc", {"encoding": "utf-16-le"}, "whole number"),
    (b"\x03abc", {"min_length": 4}, "at least 4"),
    (b"\x03abc", {"max_bytes": 2}, "cap"),
    (b"", {}, "outside"),
])
def test_validation(data, kwargs, message):
    with pytest.raises(ParseError, match=message):
        read_prefixed(data, 0, 1, **kwargs)


def test_utf16_terminator_is_a_full_code_unit():
    data = b"\x02\x00" + "A".encode("utf-16-le") + b"\x00"
    assert parse_u16_prefixed(data, 0, encoding="utf-16-le", require_terminator=True) is None
    assert parse_u16_prefixed(data + b"\x00", 0, encoding="utf-16-le", require_terminator=True) == "A"


def test_argument_errors():
    with pytest.raises(ValueError):
        read_prefixed(b"\x00", 0, 3)
    with pytest.raises(TypeError):
        read_prefixed(b"\x00", 0, "1")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        read_prefixed(b"\x00", 0, 1, length_units="chars")
    with pytest.raises(ValueError):
        read_prefixed(b"\x00", 0, 1, byteorder="native")
    with pytest.raises(ValueError):
        read_prefixed(b"\x00", 0, 1, encoding="base64")
    with pytest.raises(ValueError):
        build_prefixed("x" * 256, 1)
    with pytest.raises(ValueError):
        build_prefixed("x", 3)


def test_builder_layouts():
    assert build_prefixed("Hi", 1) == b"\x02Hi"
    assert build_prefixed("Hi", 2, byteorder="big") == b"\x00\x02Hi"
    assert build_prefixed("Hi", 4, terminator=True) == b"\x02\x00\x00\x00Hi\x00"
    assert build_prefixed("Hi", 2, encoding="utf-16-le", length_units="code_units") == b"\x02\x00H\x00i\x00"
    assert build_prefixed("Hi", 2, encoding="utf-32-be", terminator=True) == (
        b"\x08\x00" + "Hi".encode("utf-32-be") + b"\x00" * 4)
    assert len(build_prefixed("x" * 255, 1)) == 256


def test_round_trips():
    rng = random.Random(42)
    alphabet = "abcXYZ019 .é中\U0001F600"
    encodings = ("utf-8", "utf-16-le", "utf-16-be", "utf-32-le")
    for _ in range(600):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 30)))
        width = rng.choice((1, 2, 4))
        encoding = rng.choice(encodings)
        byteorder = rng.choice(("little", "big"))
        units = rng.choice(("bytes", "code_units"))
        terminator = rng.random() < 0.5
        try:
            blob = build_prefixed(text, width, encoding=encoding, byteorder=byteorder, length_units=units,
                                  terminator=terminator)
        except ValueError:
            assert width == 1  # too long for an 8-bit prefix
            continue
        result = read_prefixed(blob, 0, width, encoding=encoding, byteorder=byteorder, length_units=units,
                               min_length=0, require_terminator=terminator)
        assert result.value == text and result.end == len(blob)
