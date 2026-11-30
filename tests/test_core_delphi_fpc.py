"""Code pages in Delphi headers, big-endian headers and the 64-bit Free Pascal layouts."""

import random
import struct

import pytest

from string_recognizers.core import delphi
from string_recognizers.core.delphi import (build_ansi_string, build_fpc_string, build_unicode_string,
                                            parse_fpc_string, read_ansi_string, read_fpc_string, read_unicode_string)
from string_recognizers.core.encodings import (ALLOWED_ENCODINGS, CODEPAGES, WINDOWS_CODEPAGE_IDS, codepage_encoding,
                                               normalize_encoding)
from string_recognizers.core.errors import ParseError

# --------------------------------------------------------------------------- code pages


@pytest.mark.parametrize("codepage, codec, text", [
    (28592, "iso8859-2", "Zażółć gęślą jaźń"), (28595, "iso8859-5", "Привет"), (28597, "iso8859-7", "Καλημέρα"),
    (28605, "iso8859-15", "€uro"), (51932, "euc_jp", "日本語"), (1361, "johab", "한국어"), (21866, "koi8-u", "Привіт"),
    (10007, "mac-cyrillic", "Привет"), (852, "cp852", "Příliš"), (866, "cp866", "Привет"), (720, "cp720", "مرحبا"),
    (737, "cp737", "Γεια"), (775, "cp775", "Ąčę"), (857, "cp857", "Türkçe"), (858, "cp858", "€uro"),
    (862, "cp862", "שלום"), (869, "cp869", "Γεια"), (20932, "euc_jp", "日本"), (50220, "iso2022_jp", "日本"),
    (52936, "hz", "中文"), (54936, "gb18030", "中文"), (37, "cp037", "EBCDIC"),
])
def test_every_mapped_codepage_decodes_its_header(codepage, codec, text):
    assert codepage_encoding(codepage) == codec and codec in ALLOWED_ENCODINGS
    blob, offset = build_ansi_string(text, 8, codepage=codepage)
    result = read_ansi_string(blob, offset, 8)
    assert result.value == text and result.encoding == codec
    assert result.detail("header") == "2009" and result.detail("codepage_known") is True


def test_codepage_tables_are_consistent():
    for codepage, codec in CODEPAGES.items():
        assert normalize_encoding(codec) == codec and codepage in WINDOWS_CODEPAGE_IDS
    assert 65000 not in CODEPAGES and 65000 in WINDOWS_CODEPAGE_IDS  # UTF-7 is refused as a codec


def test_windows_codepage_without_codec_keeps_the_header():
    blob, offset = build_ansi_string("Header kept", 8, codepage=20290, encoding="cp1252")  # IBM EBCDIC Japanese
    result = read_ansi_string(blob, offset, 8)
    assert result.value == "Header kept" and result.encoding == "cp1252" and result.start == 0
    assert result.detail("codepage") == 20290 and result.detail("codepage_known") is False
    assert read_ansi_string(blob, offset, 8, encoding="cp1251").encoding == "cp1251"  # the fallback codec
    legacy = read_ansi_string(blob, offset, 4)
    assert legacy.detail("header") == "2009"  # also on 32-bit views: no longer misread as a legacy string


def test_wide_codepages_are_never_ansi_headers():
    for codepage in (1201, 12000, 12001):
        blob = struct.pack("<HHiI", codepage, 1, -1, 3) + b"abc\x00"
        assert read_ansi_string(blob, 12, 4).detail("header") == "legacy"
        with pytest.raises(ParseError, match="no Delphi 2009"):
            read_ansi_string(blob, 12, 8)


def test_system_codepages_report_a_known_codec():
    blob, offset = build_ansi_string("cp_acp", codepage=0, encoding="cp1251")
    result = read_ansi_string(blob, offset, 4, encoding="cp1251")
    assert result.detail("codepage_known") is True and result.encoding == "cp1251"


# --------------------------------------------------------------------------- big-endian Delphi / Free Pascal 32-bit


def test_big_endian_headers():
    blob, offset = build_unicode_string("Big endian", byteorder="big")
    assert blob[:4] == bytes.fromhex("04b0 0002")
    result = read_unicode_string(blob, offset, 4, byteorder="big")
    assert result.value == "Big endian" and result.encoding == "utf-16-be" and result.detail("byteorder") == "big"
    with pytest.raises(ParseError):
        read_unicode_string(blob, offset, 4)  # little-endian reading sees a different header
    ansi, offset = build_ansi_string("ansi be", codepage=1252, byteorder="big")
    assert read_ansi_string(ansi, offset, 4, byteorder="big").detail("byteorder") == "big"
    legacy, offset = build_ansi_string("legacy be", legacy=True, byteorder="big")
    assert read_ansi_string(legacy, offset, 4, byteorder="big").value == "legacy be"
    with pytest.raises(ValueError):
        read_ansi_string(ansi, offset, 4, byteorder="middle")
    with pytest.raises(ValueError):
        build_unicode_string("x", byteorder="native")


# --------------------------------------------------------------------------- Free Pascal, 64-bit


def test_fpc_ansi_literal_layout():
    blob, offset = build_fpc_string("Hello FPC")
    assert offset == 24 and len(blob) == 24 + 9 + 1
    assert blob[:24] == struct.pack("<HHIqq", 65001, 1, 0, -1, 9)
    result = read_fpc_string(blob, offset, base=0x1000)
    assert (result.kind, result.value, result.encoding) == ("delphi-ansi", "Hello FPC", "utf-8")
    assert (result.start, result.anchor, result.end) == (0x1000, 0x1018, 0x1000 + len(blob))
    assert dict(result.details) == {"refcount": -1, "codepage": 65001, "header": "fpc64", "codepage_known": True}


def test_fpc_unicode_legacy_and_heap_strings():
    wide, offset = build_fpc_string("Unicode FPC", unicode=True)
    result = read_fpc_string(wide, offset)
    assert result.kind == "delphi-unicode" and result.data_length == 22 and result.encoding == "utf-16-le"
    assert result.end - result.start == 24 + 22 + 2
    legacy, offset = build_fpc_string("pre 2.7", legacy=True, codepage=1252)
    assert offset == 16
    old = read_fpc_string(legacy, offset, encoding="cp1251", legacy=True)
    assert old.detail("header") == "fpc64-legacy" and old.detail("codepage") is None and old.encoding == "cp1251"
    with pytest.raises(ParseError, match="no room"):
        read_fpc_string(legacy, offset)  # a 24-byte header does not fit in front of the characters
    heap, offset = build_fpc_string("heap", refcount=2)
    assert parse_fpc_string(heap, offset) == "heap"
    assert parse_fpc_string(heap, offset, constant_only=True) is None
    acp, offset = build_fpc_string("cp acp", codepage=0, encoding="cp1252")
    assert read_fpc_string(acp, offset, encoding="cp1250").encoding == "cp1250"
    unknown, offset = build_fpc_string("odd cp", codepage=20290, encoding="cp1252")
    assert read_fpc_string(unknown, offset).detail("codepage_known") is False
    be, offset = build_fpc_string("Big FPC", unicode=True, byteorder="big")
    assert read_fpc_string(be, offset, byteorder="big").encoding == "utf-16-be"


@pytest.mark.parametrize("mutate, message", [
    (lambda b: struct.pack_into("<q", b, 16, 0), "not positive"),
    (lambda b: struct.pack_into("<q", b, 16, 99), "outside"),
    (lambda b: struct.pack_into("<q", b, 8, -2), "negative"),
    (lambda b: struct.pack_into("<HH", b, 0, 1252, 3), "not a Free Pascal string header"),
    (lambda b: struct.pack_into("<HH", b, 0, 4242, 1), "not a Free Pascal string header"),
    (lambda b: b.__setitem__(-1, 0x41), "not NUL-terminated"),
    (lambda b: b.__setitem__(26, 0), "embedded NUL"),
    (lambda b: b.__setitem__(24, 0xFF), "not valid utf-8"),
])
def test_fpc_validation(mutate, message):
    blob = bytearray(build_fpc_string("Hello")[0])
    mutate(blob)
    with pytest.raises(ParseError, match=message):
        read_fpc_string(bytes(blob), 24)


def test_fpc_caps_and_arguments():
    blob, offset = build_fpc_string("x" * 50, unicode=True)
    assert parse_fpc_string(blob, offset, max_bytes=99) is None
    assert parse_fpc_string(blob, offset, max_bytes=100) == "x" * 50
    assert parse_fpc_string(blob, offset, min_length=51) is None
    assert parse_fpc_string(blob, 8) is None  # too close to the start
    with pytest.raises(ValueError):
        read_fpc_string(blob, offset, encoding="utf-16-le")
    with pytest.raises(TypeError):
        read_fpc_string(blob, offset, legacy=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="AnsiStrings only"):
        build_fpc_string("x", unicode=True, legacy=True)
    with pytest.raises(ValueError, match="nil"):
        build_fpc_string("")
    with pytest.raises(ValueError, match="pass encoding"):
        build_fpc_string("x", codepage=0)
    with pytest.raises(ValueError):
        build_fpc_string("x", refcount=-3)
    with pytest.raises(ValueError):
        build_fpc_string("x", codepage=0x10000)
    assert delphi.FPC64_HEADER_SIZE == 24 and delphi.FPC64_LEGACY_HEADER_SIZE == 16


def test_fpc_round_trips():
    rng = random.Random(42)
    alphabet = "abcXYZ 019éü中\U0001F600"
    for _ in range(200):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 30)))
        unicode = rng.random() < 0.5
        order = rng.choice(("little", "big"))
        refcount = rng.choice((-1, 0, 5))
        blob, offset = build_fpc_string(text, unicode=unicode, refcount=refcount, byteorder=order)
        assert read_fpc_string(blob, offset, byteorder=order).value == text
