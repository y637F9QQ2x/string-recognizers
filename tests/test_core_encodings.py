import pytest

from string_recognizers.core.encodings import (ALLOWED_ENCODINGS, CODEPAGES, code_unit_size, codepage_encoding, decode,
                                               encode, normalize_encoding)
from string_recognizers.core.errors import ParseError


@pytest.mark.parametrize("alias, canonical", [
    ("latin-1", "iso8859-1"), ("LATIN1", "iso8859-1"), ("utf8", "utf-8"), ("UTF-16LE", "utf-16-le"),
    ("cp936", "gbk"), ("windows-1252", "cp1252"), ("euc-jp", "euc_jp"), ("macroman", "mac-roman"),
])
def test_aliases_normalize(alias, canonical):
    assert normalize_encoding(alias) == canonical


@pytest.mark.parametrize("name", ["utf-16", "utf-32", "zlib_codec", "base64", "rot13", "hex", "idna", "utf-7",
                                  "unicode_escape", "utf-8-sig", "punycode"])
def test_non_text_or_bom_codecs_are_refused(name):
    with pytest.raises(ValueError, match="not supported"):
        normalize_encoding(name)


def test_unknown_and_non_string_encodings():
    with pytest.raises(ValueError, match="unknown"):
        normalize_encoding("no-such-codec")
    with pytest.raises(TypeError):
        normalize_encoding(1252)


def test_every_allowed_encoding_is_canonical_and_decodes_ascii():
    for name in ALLOWED_ENCODINGS:
        assert normalize_encoding(name) == name
        unit = code_unit_size(name)
        assert unit in (1, 2, 4)
        assert decode(encode("Abc", name), name) == "Abc"


def test_code_unit_sizes():
    assert code_unit_size("utf-16-be") == 2
    assert code_unit_size("utf-32-le") == 4
    assert code_unit_size("cp932") == 1


def test_codepages():
    assert codepage_encoding(1252) == "cp1252"
    assert codepage_encoding(65001) == "utf-8"
    assert codepage_encoding(1200) == "utf-16-le"
    assert codepage_encoding(936) == "gbk"
    assert codepage_encoding(0) is None and codepage_encoding(424242) is None
    assert set(CODEPAGES.values()) <= ALLOWED_ENCODINGS
    with pytest.raises(TypeError):
        CODEPAGES[1] = "x"  # type: ignore[index]


def test_decode_errors_become_parse_errors():
    with pytest.raises(ParseError, match="not valid utf-8"):
        decode(b"\xff", "utf-8")
    with pytest.raises(ParseError, match="cp1252"):
        decode(b"\x81", "cp1252")
    with pytest.raises(ParseError):
        decode(b"\x00\xd8\x41\x00", "utf-16-le")  # lone high surrogate


def test_encode_errors_are_value_errors():
    assert encode("中", "utf-8") == b"\xe4\xb8\xad"
    with pytest.raises(ValueError, match="cannot be encoded"):
        encode("中", "cp1252")
    with pytest.raises(TypeError):
        encode(b"bytes", "utf-8")  # type: ignore[arg-type]
