"""Windows ANSI / OEM code pages for a language, and the code page a PE file's resources imply.

``ANSI_STRING``, header-less Delphi ``AnsiString`` and ``OEM_STRING`` text has
no code page of its own: it is in the code page of the system the program
was written for.  :func:`ansi_codepage_for_langid` maps a Windows language
identifier (``LANGID``) to its default ANSI code page (the
``LOCALE_IDEFAULTANSICODEPAGE`` of the language's primary locale), and
:func:`oem_codepage_for_ansi` gives the OEM code page that goes with an ANSI
one.  :func:`choose_ansi_codepage` combines the evidence of a PE file's
resources (see :mod:`.pe`).
"""

from __future__ import annotations

from collections import Counter
from types import MappingProxyType
from typing import Iterable, Optional, Tuple

from .encodings import codepage_encoding
from .reader import check_int

__all__ = [
    "ANSI_CODEPAGES",
    "ansi_codepage_for_langid",
    "choose_ansi_codepage",
    "oem_codepage_for_ansi",
]

#: The Windows ANSI code pages (plus UTF-8, the ANSI code page of Delphi on Linux and macOS).
ANSI_CODEPAGES = frozenset({874, 932, 936, 949, 950, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258, 65001})

# Primary language (LANGID & 0x3ff) -> ANSI code page.  Languages that have no ANSI code page (Unicode-only
# locales such as Armenian, Georgian or the Indic languages) are absent.
_PRIMARY = MappingProxyType({
    0x01: 1256, 0x02: 1251, 0x03: 1252, 0x04: 936, 0x05: 1250, 0x06: 1252, 0x07: 1252, 0x08: 1253, 0x09: 1252,
    0x0A: 1252, 0x0B: 1252, 0x0C: 1252, 0x0D: 1255, 0x0E: 1250, 0x0F: 1252, 0x10: 1252, 0x11: 932, 0x12: 949,
    0x13: 1252, 0x14: 1252, 0x15: 1250, 0x16: 1252, 0x17: 1252, 0x18: 1250, 0x19: 1251, 0x1A: 1250, 0x1B: 1250,
    0x1C: 1250, 0x1D: 1252, 0x1E: 874, 0x1F: 1254, 0x20: 1256, 0x21: 1252, 0x22: 1251, 0x23: 1251, 0x24: 1250,
    0x25: 1257, 0x26: 1257, 0x27: 1257, 0x28: 1251, 0x29: 1256, 0x2A: 1258, 0x2C: 1254, 0x2D: 1252, 0x2E: 1252,
    0x2F: 1251, 0x32: 1252, 0x34: 1252, 0x35: 1252, 0x36: 1252, 0x38: 1252, 0x3B: 1252, 0x3C: 1252, 0x3E: 1252,
    0x3F: 1251, 0x40: 1251, 0x41: 1252, 0x42: 1250, 0x43: 1254, 0x44: 1251, 0x50: 1251, 0x52: 1252, 0x56: 1252,
    0x62: 1252, 0x6C: 1252, 0x6D: 1251, 0x6E: 1252, 0x80: 1256, 0x83: 1252, 0x85: 1251, 0x86: 1252, 0x87: 1252,
    0x88: 1252, 0x8C: 1256, 0x91: 1252, 0x92: 1256,
})
# Full LANGIDs whose code page differs from their primary language's.
_EXACT = MappingProxyType({
    0x0404: 950, 0x0C04: 950, 0x1404: 950, 0x7C04: 950,  # Chinese (Traditional): Taiwan, Hong Kong, Macao
    0x0804: 936, 0x1004: 936, 0x0004: 936, 0x7804: 936,  # Chinese (Simplified)
    0x0C1A: 1251, 0x1C1A: 1251, 0x201A: 1251, 0x281A: 1251, 0x301A: 1251, 0x6C1A: 1251, 0x7C1A: 1251,
    0x082C: 1251,  # Azerbaijani (Cyrillic)
    0x0843: 1251,  # Uzbek (Cyrillic)
    0x0850: 1251,  # Mongolian (Cyrillic); the traditional script has no ANSI code page
})
_OEM = MappingProxyType({
    874: 874, 932: 932, 936: 936, 949: 949, 950: 950, 1250: 852, 1251: 866, 1252: 437, 1253: 737, 1254: 857,
    1255: 862, 1256: 720, 1257: 775, 1258: 1258, 65001: 65001,
})


def ansi_codepage_for_langid(langid: int) -> Optional[int]:
    """Default ANSI code page of a Windows language identifier, or ``None`` (neutral or Unicode-only)."""
    check_int(langid, "langid")
    if not 0 <= langid <= 0xFFFF:
        raise ValueError(f"langid must be a UInt16, not {langid}")
    if langid & 0x3FF == 0 and langid not in _EXACT:  # LANG_NEUTRAL, LANG_INVARIANT, process/system default
        return None
    exact = _EXACT.get(langid)
    return exact if exact is not None else _PRIMARY.get(langid & 0x3FF)


def oem_codepage_for_ansi(codepage: int) -> int:
    """The OEM code page that Windows pairs with an ANSI code page (437 when there is none)."""
    check_int(codepage, "codepage")
    return _OEM.get(codepage, 437)


def _vote(values: Iterable[int]) -> Optional[int]:
    counts = Counter(v for v in values if v in ANSI_CODEPAGES and codepage_encoding(v) is not None)
    if not counts:
        return None
    # The most frequent code page wins; ties go to a code page other than 1252 (English resources are the
    # usual default next to the localized ones), then to the lower number.
    return min(counts, key=lambda cp: (-counts[cp], cp == 1252, cp))


def choose_ansi_codepage(translations: Iterable[Tuple[int, int]] = (), entry_codepages: Iterable[int] = (),
                         langids: Iterable[int] = ()) -> Optional[int]:
    """The ANSI code page implied by a PE file's resources, or ``None`` when nothing says.

    Evidence, strongest first: the code pages of the version resource's
    ``VarFileInfo\\Translation`` pairs ``(langid, codepage)`` (a pair with the
    Unicode code page 1200 contributes its language instead), the
    ``CodePage`` fields of the resource data entries, and the languages of
    all resources.
    """
    pairs = list(translations)
    direct = _vote(cp for _lang, cp in pairs)
    if direct is not None:
        return direct
    from_lang = _vote(c for c in (ansi_codepage_for_langid(lang) for lang, _cp in pairs if 0 <= lang <= 0xFFFF)
                      if c is not None)
    if from_lang is not None:
        return from_lang
    entries = _vote(entry_codepages)
    if entries is not None:
        return entries
    return _vote(c for c in (ansi_codepage_for_langid(lang) for lang in langids if 0 <= lang <= 0xFFFF)
                 if c is not None)
