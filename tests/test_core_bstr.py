import random

import pytest

from _fixtures import BSTR_CAFE_CHINESE, BSTR_EMPTY, BSTR_HELLO, BSTR_ODD_BINARY
from string_recognizers.core.bstr import build_bstr, parse_bstr, read_bstr
from string_recognizers.core.errors import ParseError


def test_sysallocstring_vectors():
    assert parse_bstr(BSTR_HELLO, 0) == "Hello"
    assert parse_bstr(BSTR_CAFE_CHINESE, 0) == "café 中文"
    assert parse_bstr(BSTR_EMPTY, 0) is None  # min_length 1
    assert read_bstr(BSTR_EMPTY, 0, min_length=0).value == ""
    assert build_bstr("Hello") == BSTR_HELLO
    assert build_bstr("café 中文") == BSTR_CAFE_CHINESE
    assert build_bstr("") == BSTR_EMPTY


def test_odd_byte_length_is_binary_not_text():
    with pytest.raises(ParseError, match="odd"):
        read_bstr(BSTR_ODD_BINARY, 0)


def test_result_geometry_and_pointer_mode():
    image = b"\xcc" * 4 + BSTR_HELLO + b"\xcc"
    result = read_bstr(image, 4, base=0x1000)
    assert (result.start, result.anchor, result.data_start, result.end) == (0x1004, 0x1008, 0x1008, 0x1014)
    assert result.data_length == 10 and result.detail("byte_length") == 10 and result.detail("terminated") is True
    same = read_bstr(image, 8, at_chars=True, base=0x1000)
    assert same == result
    assert parse_bstr(image, 2, at_chars=True) is None  # prefix would start before the buffer


@pytest.mark.parametrize("blob, message", [
    (bytes.fromhex("0a000000 4800 6500 6c00 6c00 6f00 4100"), "terminator"),
    (bytes.fromhex("0a000000 4800 6500 6c00"), "outside"),
    (bytes.fromhex("04000000 0000 4100 0000"), "embedded NUL"),
    (bytes.fromhex("04000000 00d8 4100 0000"), "not valid utf-16-le"),
    (bytes.fromhex("feffffff"), "cap"),
    (bytes.fromhex("0000"), "outside"),
])
def test_validation(blob, message):
    with pytest.raises(ParseError, match=message):
        read_bstr(blob, 0)


def test_options():
    unterminated = bytes.fromhex("04000000 4800 6900")
    assert parse_bstr(unterminated, 0) is None
    result = read_bstr(unterminated, 0, require_terminator=False)
    assert result.value == "Hi" and result.detail("terminated") is False and result.end == 8
    assert parse_bstr(bytes.fromhex("04000000 0000 4100 0000"), 0, allow_nul=True) == "\x00A"
    assert parse_bstr(BSTR_HELLO, 0, max_bytes=8) is None
    assert parse_bstr(BSTR_HELLO, 0, min_length=6) is None
    with pytest.raises(TypeError):
        read_bstr(BSTR_HELLO, 0, at_chars="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        read_bstr(BSTR_HELLO, 0, max_bytes=-2)


def test_round_trips():
    rng = random.Random(42)
    alphabet = "abcXYZ019 \té中Ж\U0001F600"
    for _ in range(400):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 50)))
        blob = build_bstr(text)
        assert read_bstr(blob, 0, min_length=0).value == text
        padded = bytes(rng.randrange(256) for _ in range(rng.randint(0, 8)))
        assert read_bstr(padded + blob, len(padded) + 4, at_chars=True, min_length=0).value == text
