import random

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


# --------------------------------------------------------------------------- equivalence with the plain definitions


def _reference_printable_ratio(text):
    if not text:
        return 0.0
    if text.isascii() and text.isprintable():
        return 1.0
    return sum(1 for ch in text if is_printable_char(ch)) / len(text)


def _reference_script_groups(text):
    if text.isascii():
        return frozenset({"LATIN"}) if any(ch.isalpha() for ch in text) else frozenset()
    return frozenset(group for group in map(script_of, text) if group is not None)


def _reference_plausible(text, min_length, ratio, max_scripts, require_alnum):
    """is_plausible_text as plainly defined: full passes over the text, no early exits."""
    if len(text) < min_length or not text:
        return False
    if _reference_printable_ratio(text) < ratio:
        return False
    if require_alnum and not any(ch.isalnum() for ch in text):
        return False
    if max_scripts:
        scripts = _reference_script_groups(text)
        if len(scripts) > max_scripts or len(scripts - {"LATIN"}) > 1:
            return False
    return True


_POOLS = (
    [chr(c) for c in range(0x20, 0x7F)],  # printable ASCII
    [chr(c) for c in range(0x00, 0x20)] + ["\x7f"],  # C0 controls (tab, CR, LF among them) and DEL
    ["\u00a0", "\u1680", "\u2000", "\u2005", "\u200a", "\u202f", "\u205f", "\u3000"],  # Zs
    [chr(c) for c in range(0x0410, 0x0450)],  # Cyrillic
    [chr(c) for c in range(0x0391, 0x03CA) if c != 0x03A2],  # Greek
    [chr(c) for c in range(0x0531, 0x0557)] + [chr(c) for c in range(0x0561, 0x0587)],  # Armenian
    [chr(c) for c in range(0x4E00, 0x4E80)] + [chr(c) for c in range(0x3041, 0x3097)],  # CJK, Hiragana
    [chr(c) for c in range(0xAC00, 0xAC80)],  # Hangul
    [chr(c) for c in range(0x0300, 0x0370)] + ["\u200b", "\ue000", "\ud800", "\U0001f600", "\U00010400"],
    [chr(c) for c in range(0x00C0, 0x0100)] + ["0", "5", "9", "\u0660", "\uff10"],  # Latin-1 letters, digits
)


def _random_text(rng):
    pools = rng.sample(_POOLS, rng.randint(1, 4))
    weights = [rng.random() + 0.01 for _ in pools]
    length = rng.choice((rng.randint(0, 12), rng.randint(0, 64), rng.randint(100, 2000)))
    return "".join(rng.choice(rng.choices(pools, weights)[0]) for _ in range(length))


def test_early_exits_give_the_same_verdicts_as_the_plain_definitions():
    rng = random.Random(0x5C0)
    configs = 0
    for _ in range(2500):
        text = _random_text(rng)
        assert printable_ratio(text) == _reference_printable_ratio(text), repr(text)
        assert script_groups(text) == _reference_script_groups(text), repr(text)
        size = max(len(text), 1)
        ratios = (0.0, 0.5, 0.9, 1.0, rng.random(), rng.randint(0, size) / size, 0.1 * rng.randint(0, 10))
        for _ in range(4):
            min_length = rng.choice((0, 1, 4, rng.randint(0, 80)))
            ratio = rng.choice(ratios)
            max_scripts = rng.choice((0, 1, 2, 3))
            require_alnum = rng.random() < 0.7
            expected = _reference_plausible(text, min_length, ratio, max_scripts, require_alnum)
            assert is_plausible_text(text, min_length=min_length, min_printable_ratio=ratio, max_scripts=max_scripts,
                                     require_alnum=require_alnum) == expected, (text, min_length, ratio, max_scripts)
            configs += 1
        assert is_plausible_text(text) == _reference_plausible(text, 4, 0.9, 2, True), repr(text)
    assert configs == 10000


def test_rejected_long_text_is_judged_by_its_distinct_characters(monkeypatch):
    """A long text of three writing systems is rejected after a few distinct characters, not one per character."""
    calls = []
    real = scoring.script_of

    def counting(ch):
        calls.append(ch)
        return real(ch)

    monkeypatch.setattr(scoring, "script_of", counting)
    text = ("Жук" + "Ωμέγα" + "Արամ") * 10000
    assert not is_plausible_text(text)
    assert len(calls) <= 10
    calls.clear()
    assert script_groups(text) == {"CYRILLIC", "GREEK", "ARMENIAN"} and len(calls) == len(set(text))
