import pytest

from string_recognizers.core import scoring
from string_recognizers.core.scoring import (MAX_TEXT_BYTES, is_plausible_string, is_plausible_text, is_printable_char,
                                             printable_ratio, score_text, script_groups, script_of)


def test_printable_chars():
    for ch in "A ~\t\n\r\u00e9\u4e2d\u3000\u00a0":
        assert is_printable_char(ch), repr(ch)
    for ch in "\x00\x07\x7f\u200b\ue000\ud800":
        assert not is_printable_char(ch), repr(ch)


def test_printable_ratio():
    assert printable_ratio("") == 0.0
    assert printable_ratio("abcd") == 1.0
    assert printable_ratio("ab\x00\x01") == 0.5
    assert printable_ratio("\u4e2d\u6587") == 1.0
    with pytest.raises(TypeError):
        printable_ratio(b"abc")  # type: ignore[arg-type]


def test_scripts():
    assert script_of("a") == "LATIN"
    assert script_of("\u00e9") == "LATIN"
    assert script_of("1") is None
    assert script_of("\u3042") == "CJK"  # hiragana
    assert script_of("\u30a2") == "CJK"  # katakana
    assert script_of("\u4e2d") == "CJK"
    assert script_of("\uff21") == "CJK"  # fullwidth A
    assert script_of("\u0416") == "CYRILLIC"
    assert script_groups("") == frozenset()
    assert script_groups("123 !") == frozenset()
    assert script_groups("abc") == {"LATIN"}
    assert script_groups("日本語のテキスト") == {"CJK"}
    assert script_groups("Привет мир, hello") == {"CYRILLIC", "LATIN"}
    assert script_groups("Ωmega Жук 中") == {"GREEK", "LATIN", "CYRILLIC", "CJK"}


@pytest.mark.parametrize("text", ["Hello, World!", "C:\\Windows\\System32\\kernel32.dll", "%s: %d\n",
                                  "日本語のテキスト", "Привет мир", "SELECT * FROM users", "abcd"])
def test_plausible_texts(text):
    assert is_plausible_text(text)


@pytest.mark.parametrize("text, reason", [
    ("abc", "too short"), ("", "empty"), ("ab\x00\x01\x02\x03\x04cd", "controls"), ("----", "no alnum"),
    ("Ωmega Жук 中", "four scripts"), ("\ue000\ue001\ue002\ue003", "private use"),
])
def test_implausible_texts(text, reason):
    assert not is_plausible_text(text), reason


def test_plausible_text_options():
    assert is_plausible_text("ab", min_length=2)
    assert is_plausible_text("----", require_alnum=False)
    assert is_plausible_text("Ωmega Жук 中", max_scripts=0)
    assert is_plausible_text("ab\x00cd", min_printable_ratio=0.5)
    assert not is_plausible_text("", min_length=0)
    with pytest.raises(TypeError):
        is_plausible_text(b"abcd")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        is_plausible_text("abcd", max_scripts=-1)
    with pytest.raises(ValueError):
        is_plausible_text("abcd", min_printable_ratio=2)
    with pytest.raises(TypeError):
        is_plausible_text("abcd", require_alnum=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        is_plausible_text("abcd", min_length=-1)


def test_plausible_string_decodes_and_strips_terminators():
    assert is_plausible_string(b"Hello\x00", "ascii")
    assert is_plausible_string(b"Hello\x00\x00\x00", "utf-8")
    assert is_plausible_string("Hello".encode("utf-16-le") + b"\x00\x00", "utf-16-le")
    assert is_plausible_string("中文字符串".encode("utf-16-le"), "utf-16-le")
    assert is_plausible_string(bytearray(b"Hello"), "cp1252")
    assert not is_plausible_string(b"Hello\x00", "ascii", strip_terminator=False)
    assert not is_plausible_string(b"Hel\xfflo", "utf-8")  # invalid encoding
    assert not is_plausible_string(b"Hello", "utf-16-le")  # odd length
    assert not is_plausible_string(b"\x00\x00\x00\x00", "utf-16-le")
    assert not is_plausible_string(b"Hi", "ascii")  # minimum length
    assert is_plausible_string(b"Hi", "ascii", min_length=2)


def test_plausible_string_rejects_oversized_input_without_decoding(monkeypatch):
    monkeypatch.setattr(scoring, "MAX_TEXT_BYTES", 8)
    assert not scoring.is_plausible_string(b"A" * 9, "ascii")
    assert scoring.is_plausible_string(b"A" * 8, "ascii")
    assert MAX_TEXT_BYTES == 16 * 1024 * 1024


def test_plausible_string_argument_errors():
    with pytest.raises(ValueError):
        is_plausible_string(b"abcd", "zlib_codec")
    with pytest.raises(TypeError):
        is_plausible_string("abcd", "ascii")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        is_plausible_string(b"abcd", "ascii", strip_terminator="yes")  # type: ignore[arg-type]


def test_score_text_is_deterministic_and_ranks_quality():
    assert score_text("") == 0.0
    good = score_text("A readable sentence")
    assert 0 < good <= 1
    assert score_text("A readable sentence") == good
    assert score_text("ab\x00\x01") < score_text("abcd")
    assert score_text("Ωmega Жук 中") < score_text("Omega Zhuk Zh")
    assert score_text("ab") < score_text("abcdefghijklmnop")
    assert score_text("Hi Жук") < score_text("Hi Zhuk")
    with pytest.raises(TypeError):
        score_text(None)  # type: ignore[arg-type]


def test_at_most_one_non_latin_script():
    assert is_plausible_text("한국어 text") and is_plausible_text("中文 text") and is_plausible_text("Ελληνικά abc")
    assert not is_plausible_text("中文한국어")  # CJK + Hangul: typical of random UTF-16 code units
    assert not is_plausible_text("Жук Ωmega")  # Cyrillic + Greek
    assert is_plausible_text("中文한국어", max_scripts=0)
