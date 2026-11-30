import random
import struct

import pytest

from _fixtures import (DELPHI_ANSI_METHOD_X64, DELPHI_ANSI_SET_X64, DELPHI_UNICODE_FALSE_X64, DELPHI_UNICODE_INF_X86,
                       DELPHI_UNICODE_TRUE_X64, SHORT_SYSTEM, SHORT_TCOMPONENT, SHORT_TOBJECT)
from string_recognizers.core import delphi
from string_recognizers.core.delphi import (build_ansi_string, build_short_string, build_unicode_string,
                                            parse_ansi_string, parse_short_string, parse_unicode_string,
                                            read_ansi_string, read_short_string, read_unicode_string)
from string_recognizers.core.errors import ParseError


# --------------------------------------------------------------------------- known answers from real binaries


@pytest.mark.parametrize("blob, text, ptrsize", [
    (DELPHI_UNICODE_TRUE_X64, "True", 8), (DELPHI_UNICODE_FALSE_X64, "False", 8), (DELPHI_UNICODE_INF_X86, "+Inf", 4),
])
def test_unicode_literals_from_compiled_delphi(blob, text, ptrsize):
    assert parse_unicode_string(blob, 12, ptrsize) == text
    result = read_unicode_string(blob, 12, ptrsize, base=0x401000)
    assert result.kind == "delphi-unicode" and result.value == text
    assert (result.start, result.anchor, result.data_start) == (0x401000, 0x40100C, 0x40100C)
    assert result.end == 0x401000 + len(blob)
    assert result.data_length == 2 * len(text)
    assert result.detail("refcount") == -1 and result.detail("codepage") == 1200
    assert parse_ansi_string(blob, 12, ptrsize) is None  # the header says UnicodeString


@pytest.mark.parametrize("blob, text", [(DELPHI_ANSI_SET_X64, "[Set]"), (DELPHI_ANSI_METHOD_X64, "[Method]")])
def test_ansi_literals_from_compiled_delphi(blob, text):
    for ptrsize in (4, 8):
        assert parse_ansi_string(blob, 12, ptrsize) == text
    result = read_ansi_string(blob, 12, 8)
    assert result.encoding == "cp1252" and result.detail("codepage") == 1252 and result.detail("header") == "2009"
    assert (result.start, result.end, result.data_length) == (0, len(blob), len(text))
    assert parse_unicode_string(blob, 12, 8) is None


@pytest.mark.parametrize("blob, text", [(SHORT_TOBJECT, "TObject"), (SHORT_SYSTEM, "System"),
                                        (SHORT_TCOMPONENT, "TComponent")])
def test_short_strings_from_rtti(blob, text):
    assert parse_short_string(blob, 0) == text
    result = read_short_string(blob + b"\x01\x02", 0, base=0x500)
    assert (result.start, result.end, result.data_start, result.data_length) == (0x500, 0x500 + len(blob), 0x501,
                                                                                  len(text))
    assert result.anchor == 0x500 and result.detail("length") == len(text)


# --------------------------------------------------------------------------- hand-built layouts


def test_ansi_codepage_selects_codec():
    utf8, offset = build_ansi_string("Grüße", codepage=65001)
    assert utf8[:4] == bytes.fromhex("e9fd 0100")
    assert parse_ansi_string(utf8, offset, 4) == "Grüße"
    cyr, offset = build_ansi_string("Привет", codepage=1251)
    result = read_ansi_string(cyr, offset, 4)
    assert result.value == "Привет" and result.encoding == "cp1251"


def test_system_codepage_uses_encoding_argument():
    blob, offset = build_ansi_string("café", codepage=0, encoding="cp1252")
    assert read_ansi_string(blob, offset, 4).encoding == "cp1252"
    assert read_ansi_string(blob, offset, 4, encoding="cp1251").value == "cafй"
    raw, offset = build_ansi_string("abc", codepage=0xFFFF, encoding="latin-1")
    assert read_ansi_string(raw, offset, 8).detail("codepage") == 0xFFFF


def test_legacy_header_32_bit_only():
    blob, offset = build_ansi_string("Legacy", legacy=True)
    assert offset == 8
    result = read_ansi_string(blob, offset, 4)
    assert result.value == "Legacy" and result.detail("header") == "legacy" and result.start == 0
    assert parse_ansi_string(blob, offset, 8) is None  # 64-bit Delphi always has the 2009+ header
    assert parse_ansi_string(blob, offset, 4, require_header=True) is None
    padded = b"\x00" * 4 + blob  # garbage (not a header) in front of a legacy string
    assert read_ansi_string(padded, offset + 4, 4).detail("header") == "legacy"


def test_unknown_header_codepage_is_treated_as_legacy():
    blob = struct.pack("<HHiI", 4242, 1, -1, 3) + b"abc\x00"
    result = read_ansi_string(blob, 12, 4)
    assert result.detail("header") == "legacy" and result.start == 4
    assert parse_ansi_string(blob, 12, 8) is None


def test_heap_strings_and_refcounts():
    blob, offset = build_unicode_string("heap", refcount=3)
    assert parse_unicode_string(blob, offset, 4) == "heap"
    assert parse_unicode_string(blob, offset, 4, constant_only=True) is None
    blob, offset = build_ansi_string("heap", refcount=0)
    assert parse_ansi_string(blob, offset, 4) == "heap"
    assert parse_ansi_string(blob, offset, 4, constant_only=True) is None
    bad = bytearray(blob)
    bad[4:8] = struct.pack("<i", -2)
    assert parse_ansi_string(bytes(bad), offset, 4) is None


@pytest.mark.parametrize("mutate, message", [
    (lambda b: b.__setitem__(slice(8, 12), struct.pack("<i", 0)), "not positive"),
    (lambda b: b.__setitem__(slice(8, 12), struct.pack("<i", -5)), "not positive"),
    (lambda b: b.__setitem__(slice(8, 12), struct.pack("<i", 99)), "outside"),
    (lambda b: b.__setitem__(-1, 0x41), "not NUL-terminated"),
    (lambda b: b.__setitem__(13, 0), "embedded NUL"),
])
def test_ansi_validation(mutate, message):
    blob = bytearray(build_ansi_string("Hello")[0])
    mutate(blob)
    with pytest.raises(ParseError, match=message):
        read_ansi_string(bytes(blob), 12, 4)


@pytest.mark.parametrize("mutate, message", [
    (lambda b: b.__setitem__(slice(0, 2), struct.pack("<H", 1252)), "not a UnicodeString header"),
    (lambda b: b.__setitem__(slice(2, 4), struct.pack("<H", 1)), "not a UnicodeString header"),
    (lambda b: b.__setitem__(slice(8, 12), struct.pack("<i", 0)), "not positive"),
    (lambda b: b.__setitem__(slice(8, 12), struct.pack("<i", 50)), "outside"),
    (lambda b: b.__setitem__(-2, 0x41), "not NUL-terminated"),
    (lambda b: b.__setitem__(slice(12, 14), b"\x00\x00"), "embedded NUL"),
    (lambda b: b.__setitem__(slice(12, 14), b"\x00\xd8"), "not valid utf-16-le"),
])
def test_unicode_validation(mutate, message):
    blob = bytearray(build_unicode_string("Hello")[0])
    mutate(blob)
    with pytest.raises(ParseError, match=message):
        read_unicode_string(bytes(blob), 12, 4)


def test_caps_and_minimum_length():
    blob, offset = build_unicode_string("x" * 100)
    assert parse_unicode_string(blob, offset, 4, max_bytes=199) is None
    assert parse_unicode_string(blob, offset, 4, max_bytes=200) == "x" * 100
    assert parse_unicode_string(blob, offset, 4, min_length=101) is None
    blob, offset = build_ansi_string("y" * 100)
    assert parse_ansi_string(blob, offset, 4, max_bytes=99) is None
    assert parse_ansi_string(blob, offset, 4, min_length=101) is None
    assert parse_short_string(b"\x02ab", 0, min_length=3) is None
    assert parse_short_string(b"\x00", 0) is None
    assert read_short_string(b"\x00", 0, min_length=0).value == ""


def test_embedded_nul_option():
    blob = struct.pack("<HHiI", 1252, 1, -1, 3) + b"a\x00b\x00"
    assert parse_ansi_string(blob, 12, 4) is None
    assert parse_ansi_string(blob, 12, 4, allow_nul=True) == "a\x00b"
    unicode = struct.pack("<HHiI", 1200, 2, -1, 2) + "a\x00".encode("utf-16-le") + b"\x00\x00"
    assert parse_unicode_string(unicode, 12, 4) is None
    assert parse_unicode_string(unicode, 12, 4, allow_nul=True) == "a\x00"
    assert parse_short_string(b"\x03a\x00b", 0) is None
    assert parse_short_string(b"\x03a\x00b", 0, allow_nul=True) == "a\x00b"


def test_truncated_and_misplaced_inputs_return_none():
    blob = DELPHI_UNICODE_TRUE_X64
    for size in range(len(blob)):
        assert parse_unicode_string(blob[:size], 12, 8) is None
    for offset in (-4, 0, 4, 8, 11, 13, len(blob), 10 ** 9):
        assert parse_unicode_string(blob, offset, 8) is None
        assert parse_ansi_string(blob, offset, 8) is None
    assert parse_short_string(b"\x05abc", 0) is None
    assert parse_short_string(b"", 0) is None
    assert parse_short_string(b"\x01a", -1) is None


def test_short_string_encoding():
    raw = build_short_string("Grüße")
    assert parse_short_string(raw, 0) == "Grüße"
    assert parse_short_string(b"\x02\xe9t", 0) is None  # not UTF-8
    assert parse_short_string(b"\x02\xe9t", 0, encoding="cp1252") == "ét"
    with pytest.raises(ValueError):
        read_short_string(raw, 0, encoding="utf-16-le")


def test_argument_errors():
    blob = DELPHI_ANSI_SET_X64
    with pytest.raises(ValueError):
        parse_ansi_string(blob, 12, 2)
    with pytest.raises(ValueError):
        parse_unicode_string(blob, 12, 16)
    with pytest.raises(TypeError):
        parse_ansi_string(blob, 12.0, 4)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        parse_ansi_string("text", 12, 4)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        read_ansi_string(blob, 12, 4, encoding="utf-16-le")
    with pytest.raises(TypeError):
        read_ansi_string(blob, 12, 4, constant_only=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        read_unicode_string(blob, 12, 4, base=-1)
    with pytest.raises(ValueError):
        read_unicode_string(blob, 12, 4, max_bytes=-1)
    with pytest.raises(TypeError):
        parse_short_string(blob, 0, unknown_option=True)


def test_builder_errors():
    with pytest.raises(ValueError, match="nil"):
        build_ansi_string("")
    with pytest.raises(ValueError, match="nil"):
        build_unicode_string("")
    with pytest.raises(ValueError, match="32-bit"):
        build_ansi_string("x", 8, legacy=True)
    with pytest.raises(ValueError, match="pass encoding"):
        build_ansi_string("x", codepage=0)
    with pytest.raises(ValueError, match="no single-byte codec"):
        build_ansi_string("x", codepage=1200)
    with pytest.raises(ValueError):
        build_ansi_string("x", codepage=70000)
    with pytest.raises(ValueError):
        build_ansi_string("x", refcount=-2)
    with pytest.raises(ValueError):
        build_unicode_string("x", refcount=2 ** 31)
    with pytest.raises(ValueError, match="255"):
        build_short_string("x" * 256)
    with pytest.raises(ValueError):
        build_ansi_string("中", codepage=1252)
    assert len(build_short_string("x" * 255)) == 256


def test_build_layout_matches_compiler_output():
    assert build_unicode_string("True", 8) == (DELPHI_UNICODE_TRUE_X64, 12)
    assert build_unicode_string("+Inf", 4) == (DELPHI_UNICODE_INF_X86, 12)
    assert build_ansi_string("[Set]", 8) == (DELPHI_ANSI_SET_X64, 12)
    assert build_short_string("TObject") == SHORT_TOBJECT


def test_round_trips_with_random_text():
    rng = random.Random(42)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,:;-_/\\éü中文\U0001F600"
    latin = "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789éüß"
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 40)))
        ptrsize = rng.choice((4, 8))
        blob, offset = build_unicode_string(text, ptrsize, refcount=rng.choice((-1, 0, 7)))
        assert parse_unicode_string(blob, offset, ptrsize) == text
        utf8, offset = build_ansi_string(text, ptrsize, codepage=65001)
        assert parse_ansi_string(utf8, offset, ptrsize) == text
        ansi_text = "".join(rng.choice(latin) for _ in range(rng.randint(1, 40)))
        legacy = ptrsize == 4 and rng.random() < 0.5
        blob, offset = build_ansi_string(ansi_text, ptrsize, legacy=legacy)
        assert parse_ansi_string(blob, offset, ptrsize) == ansi_text
        short = build_short_string(text[:60] if len(text.encode()) <= 255 else "x")
        assert parse_short_string(short, 0) == (text[:60] if len(text.encode()) <= 255 else "x")


def test_kind_constants():
    assert (delphi.KIND_SHORT, delphi.KIND_ANSI, delphi.KIND_UNICODE) == ("delphi-short", "delphi-ansi",
                                                                          "delphi-unicode")
    assert delphi.HEADER_SIZE == 12 and delphi.LEGACY_HEADER_SIZE == 8
