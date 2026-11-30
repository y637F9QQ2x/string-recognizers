"""The text encodings the recognizers accept, and Windows code page numbers.

Only real text codecs are accepted: bytes-to-bytes transforms (``zlib``,
``base64``), escape codecs and BOM-dependent ``utf-16`` / ``utf-32`` are
refused so that untrusted data can never select a decompressor or an
ambiguous byte order.
"""

from __future__ import annotations

import codecs
from types import MappingProxyType
from typing import Optional

from .errors import ParseError

__all__ = [
    "ALLOWED_ENCODINGS",
    "CODEPAGES",
    "WINDOWS_CODEPAGE_IDS",
    "code_unit_size",
    "codepage_encoding",
    "decode",
    "encode",
    "normalize_encoding",
]

_UNIT_SIZES = MappingProxyType({"utf-16-le": 2, "utf-16-be": 2, "utf-32-le": 4, "utf-32-be": 4})

#: Windows code page identifiers (as stored, for example, in a Delphi ``StrRec.codePage``) for which Python has
#: an exact codec.  Code pages without one (for example 10001 x-mac-japanese, 20000 CNS Taiwan) and UTF-7 (65000,
#: refused because it is not a plain text codec) are not listed.
CODEPAGES = MappingProxyType({
    37: "cp037", 437: "cp437", 500: "cp500", 708: "iso8859-6", 720: "cp720", 737: "cp737", 775: "cp775",
    850: "cp850", 852: "cp852", 855: "cp855", 857: "cp857", 858: "cp858", 860: "cp860", 861: "cp861",
    862: "cp862", 863: "cp863", 864: "cp864", 865: "cp865", 866: "cp866", 869: "cp869", 874: "cp874",
    875: "cp875", 932: "cp932", 936: "gbk", 949: "cp949", 950: "cp950", 1026: "cp1026", 1140: "cp1140",
    1200: "utf-16-le", 1201: "utf-16-be", 1250: "cp1250", 1251: "cp1251", 1252: "cp1252", 1253: "cp1253",
    1254: "cp1254", 1255: "cp1255", 1256: "cp1256", 1257: "cp1257", 1258: "cp1258", 1361: "johab",
    10000: "mac-roman", 10004: "mac-arabic", 10006: "mac-greek", 10007: "mac-cyrillic", 10010: "mac-romanian",
    10029: "mac-latin2", 10079: "mac-iceland", 10081: "mac-turkish", 10082: "mac-croatian", 12000: "utf-32-le",
    12001: "utf-32-be", 20127: "ascii", 20273: "cp273", 20424: "cp424", 20866: "koi8-r", 20932: "euc_jp",
    20936: "gb2312", 21866: "koi8-u", 28591: "iso8859-1", 28592: "iso8859-2", 28593: "iso8859-3",
    28594: "iso8859-4", 28595: "iso8859-5", 28596: "iso8859-6", 28597: "iso8859-7", 28598: "iso8859-8",
    28599: "iso8859-9", 28600: "iso8859-10", 28601: "iso8859-11", 28603: "iso8859-13", 28604: "iso8859-14",
    28605: "iso8859-15", 28606: "iso8859-16", 38598: "iso8859-8", 50220: "iso2022_jp", 50221: "iso2022_jp_ext",
    50222: "iso2022_jp", 50225: "iso2022_kr", 51932: "euc_jp", 51936: "gb2312", 51949: "euc_kr", 52936: "hz",
    54936: "gb18030", 65001: "utf-8",
})

#: Every code page identifier Windows defines (Microsoft "Code Page Identifiers"), with or without a Python codec,
#: plus the ISO-8859 identifiers of :data:`CODEPAGES`.  A Delphi header naming one of these is structurally valid
#: even when its text has to be decoded with a fallback codec.
WINDOWS_CODEPAGE_IDS = frozenset({
    37, 437, 500, 708, 709, 710, 720, 737, 775, 850, 852, 855, 857, 858, 860, 861, 862, 863, 864, 865, 866, 869,
    870, 874, 875, 932, 936, 949, 950, 1026, 1047, 1140, 1141, 1142, 1143, 1144, 1145, 1146, 1147, 1148, 1149,
    1200, 1201, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258, 1361, 10000, 10001, 10002, 10003, 10004,
    10005, 10006, 10007, 10008, 10010, 10017, 10021, 10029, 10079, 10081, 10082, 12000, 12001, 20000, 20001,
    20002, 20003, 20004, 20005, 20105, 20106, 20107, 20108, 20127, 20261, 20269, 20273, 20277, 20278, 20280,
    20284, 20285, 20290, 20297, 20420, 20423, 20424, 20833, 20838, 20866, 20871, 20880, 20905, 20924, 20932,
    20936, 20949, 21025, 21027, 21866, 28591, 28592, 28593, 28594, 28595, 28596, 28597, 28598, 28599, 28603,
    28605, 29001, 38598, 50220, 50221, 50222, 50225, 50227, 50229, 50930, 50931, 50933, 50935, 50936, 50937,
    50939, 51932, 51936, 51949, 51950, 52936, 54936, 57002, 57003, 57004, 57005, 57006, 57007, 57008, 57009,
    57010, 57011, 65000, 65001,
}) | frozenset(CODEPAGES)

#: Canonical names (as returned by ``codecs.lookup(name).name``) of the accepted codecs: every codec of
#: :data:`CODEPAGES` plus a few common aliases' targets.
ALLOWED_ENCODINGS = frozenset({
    "ascii", "iso8859-1", "utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be",
    "gbk", "gb2312", "gb18030", "big5", "shift_jis", "euc_jp", "euc_kr", "koi8-r", "mac-roman",
}) | frozenset(CODEPAGES.values())


def normalize_encoding(name: object) -> str:
    """Canonical codec name for ``name``; ``ValueError`` for codecs outside :data:`ALLOWED_ENCODINGS`."""
    if not isinstance(name, str):
        raise TypeError(f"encoding must be a str, not {type(name).__name__}")
    try:
        canonical = codecs.lookup(name).name
    except LookupError:
        raise ValueError(f"unknown encoding {name!r}") from None
    if canonical not in ALLOWED_ENCODINGS:
        raise ValueError(f"encoding {name!r} is not supported (use one of {', '.join(sorted(ALLOWED_ENCODINGS))})")
    return canonical


def code_unit_size(encoding: str) -> int:
    """Bytes per code unit: 2 for UTF-16, 4 for UTF-32, 1 for every other accepted codec."""
    return _UNIT_SIZES.get(normalize_encoding(encoding), 1)


def codepage_encoding(codepage: int) -> Optional[str]:
    """Codec for a Windows code page number, or ``None`` when it is not known."""
    return CODEPAGES.get(codepage)


def decode(raw: bytes, encoding: str, what: str = "string") -> str:
    """Strictly decode ``raw``; invalid data raises :class:`ParseError`."""
    try:
        return raw.decode(encoding, "strict")
    except UnicodeDecodeError as exc:
        raise ParseError(f"{what} is not valid {encoding}: {exc.reason} at byte {exc.start}") from None


def encode(text: str, encoding: str) -> bytes:
    """Strictly encode ``text`` (used by the builders); unencodable text raises ``ValueError``."""
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, not {type(text).__name__}")
    canonical = normalize_encoding(encoding)
    try:
        return text.encode(canonical, "strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"text cannot be encoded as {canonical}: {exc.reason}") from None
