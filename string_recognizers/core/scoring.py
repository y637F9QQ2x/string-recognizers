"""Plausibility heuristics for decoded strings.

The structure checks of the recognizers (length fields, terminators,
reference counts) are the primary evidence; these heuristics only reject
results whose text is unlikely to be human-readable.
"""

from __future__ import annotations

import unicodedata
from collections import Counter
from types import MappingProxyType
from typing import FrozenSet, Iterator, Optional, Set

from .encodings import code_unit_size, normalize_encoding
from .errors import ParseError
from .limits import check_bool, check_min_length, check_ratio
from .reader import BytesLike, as_bytes, check_int

__all__ = [
    "DEFAULT_MAX_SCRIPTS",
    "DEFAULT_MIN_LENGTH",
    "DEFAULT_MIN_PRINTABLE_RATIO",
    "MAX_TEXT_BYTES",
    "is_plausible_string",
    "is_plausible_text",
    "is_printable_char",
    "printable_ratio",
    "score_text",
    "script_groups",
    "script_of",
]

DEFAULT_MIN_LENGTH = 4
DEFAULT_MIN_PRINTABLE_RATIO = 0.9
#: At most this many writing systems may be mixed in one plausible string (0 disables the check).
DEFAULT_MAX_SCRIPTS = 2
#: ``is_plausible_string`` returns False for larger inputs instead of decoding them.
MAX_TEXT_BYTES = 16 * 1024 * 1024

_WHITESPACE_CONTROLS = frozenset("\t\n\r")
# Unicode name prefixes that belong to one East Asian writing system.
_SCRIPT_GROUPS = MappingProxyType({
    "CJK": "CJK", "HIRAGANA": "CJK", "KATAKANA": "CJK", "IDEOGRAPHIC": "CJK", "HALFWIDTH": "CJK",
    "FULLWIDTH": "CJK", "BOPOMOFO": "CJK", "KANGXI": "CJK",
})


def is_printable_char(ch: str) -> bool:
    """Printable characters, space separators and tab / CR / LF."""
    return ch.isprintable() or ch in _WHITESPACE_CONTROLS or unicodedata.category(ch) == "Zs"


def _unprintable_counts(text: str) -> Iterator[int]:
    """How often each distinct character of ``text`` that :func:`is_printable_char` rejects occurs in it.

    The characters are counted in C (:class:`collections.Counter`), and each
    distinct one is classified once.
    """
    for ch, count in Counter(text).items():
        if not is_printable_char(ch):
            yield count


def printable_ratio(text: str) -> float:
    """Share of :func:`is_printable_char` characters (0.0 for an empty string)."""
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, not {type(text).__name__}")
    if not text:
        return 0.0
    if text.isprintable():  # one C call; is_printable_char accepts every character str.isprintable accepts
        return 1.0
    return (len(text) - sum(_unprintable_counts(text))) / len(text)


def script_of(ch: str) -> Optional[str]:
    """Writing system of a letter (first word of its Unicode name, East Asian scripts grouped), else None."""
    if not ch.isalpha():
        return None
    if ch.isascii():
        return "LATIN"
    name = unicodedata.name(ch, "")
    word = name.split(" ", 1)[0] if name else "UNKNOWN"
    return _SCRIPT_GROUPS.get(word, word)


def script_groups(text: str) -> FrozenSet[str]:
    if text.isascii():
        return frozenset({"LATIN"}) if any(ch.isalpha() for ch in text) else frozenset()
    # Each distinct character once (dict.fromkeys runs in C); the set is the same.
    return frozenset(group for group in map(script_of, dict.fromkeys(text)) if group is not None)


def score_text(text: str) -> float:
    """Deterministic quality score in [0, 1] used to rank alternative interpretations."""
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, not {type(text).__name__}")
    if not text:
        return 0.0
    ratio = printable_ratio(text)
    alnum = sum(1 for ch in text if ch.isalnum()) / len(text)
    length = min(1.0, len(text) / 16.0)
    scripts = len(script_groups(text))
    script_factor = 1.0 if scripts <= 1 else (0.8 if scripts == 2 else 0.4)
    return round(ratio * (0.5 + 0.5 * alnum) * (0.5 + 0.5 * length) * script_factor, 6)


def is_plausible_text(text: str, *, min_length: int = DEFAULT_MIN_LENGTH,
                      min_printable_ratio: float = DEFAULT_MIN_PRINTABLE_RATIO,
                      max_scripts: int = DEFAULT_MAX_SCRIPTS, require_alnum: bool = True) -> bool:
    """True when ``text`` looks like a human-readable string.

    * at least ``min_length`` characters,
    * at least ``min_printable_ratio`` of them printable,
    * at least one letter or digit (``require_alnum``),
    * letters from at most ``max_scripts`` writing systems, at most one of
      them other than Latin (``max_scripts=0`` disables both limits).
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, not {type(text).__name__}")
    check_min_length(min_length)
    ratio = check_ratio(min_printable_ratio, "min_printable_ratio")
    check_int(max_scripts, "max_scripts")
    if max_scripts < 0:
        raise ValueError("max_scripts must not be negative")
    check_bool(require_alnum, "require_alnum")
    size = len(text)
    if size < min_length or not text:
        return False
    if not text.isprintable():
        # printable_ratio(text) < ratio, decided as soon as it is certain: (size - unprintable) / size, the same
        # float expression, only falls as more unprintable characters are counted.
        unprintable = 0
        for count in _unprintable_counts(text):
            unprintable += count
            if (size - unprintable) / size < ratio:
                return False
    if require_alnum and not any(ch.isalnum() for ch in text):
        return False
    if max_scripts and not text.isascii():  # ASCII text has at most one writing system, Latin
        # Real text mixes Latin with at most one other writing system; random UTF-16 code units mostly land in
        # the CJK and Hangul blocks and mix them.  The distinct characters are looked at in order of first
        # appearance, and the first writing system too many decides.
        groups: Set[str] = set()
        others = 0
        for ch in dict.fromkeys(text):
            group = script_of(ch)
            if group is None or group in groups:
                continue
            groups.add(group)
            others += group != "LATIN"
            if len(groups) > max_scripts or others > 1:
                return False
    return True


def is_plausible_string(data: BytesLike, encoding: str, *, min_length: int = DEFAULT_MIN_LENGTH,
                        min_printable_ratio: float = DEFAULT_MIN_PRINTABLE_RATIO,
                        max_scripts: int = DEFAULT_MAX_SCRIPTS, require_alnum: bool = True,
                        strip_terminator: bool = True) -> bool:
    """True when ``data`` is valid ``encoding`` text that passes :func:`is_plausible_text`.

    Trailing NUL code units are ignored when ``strip_terminator`` is set; any
    other NUL counts as a non-printable character.  Undecodable data, data
    that is not a whole number of code units and inputs above
    :data:`MAX_TEXT_BYTES` are not plausible.
    """
    canonical = normalize_encoding(encoding)
    check_bool(strip_terminator, "strip_terminator")
    try:
        raw = as_bytes(data, limit=MAX_TEXT_BYTES, what="string data")
    except ParseError:
        return False
    unit = code_unit_size(canonical)
    if len(raw) % unit:
        return False
    if strip_terminator:
        nul = b"\x00" * unit
        end = len(raw)
        while end >= unit and raw[end - unit:end] == nul:
            end -= unit
        raw = raw[:end]
    try:
        text = raw.decode(canonical, "strict")
    except UnicodeDecodeError:
        return False
    return is_plausible_text(text, min_length=min_length, min_printable_ratio=min_printable_ratio,
                             max_scripts=max_scripts, require_alnum=require_alnum)
