"""Result type shared by the structure-based recognizers."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Optional, Tuple, Union

from .errors import ParseError

__all__ = ["DetailValue", "KIND_LABELS", "RecognizedString", "value_or_none"]

DetailValue = Union[int, str, bool, None]

#: Every kind a recognizer can report, with its display label.
KIND_LABELS = MappingProxyType({
    "delphi-short": "Delphi ShortString",
    "delphi-ansi": "Delphi AnsiString",
    "delphi-unicode": "Delphi UnicodeString",
    "bstr": "BSTR",
    "u8-prefixed": "8-bit length-prefixed string",
    "u16-prefixed": "16-bit length-prefixed string",
    "u32-prefixed": "32-bit length-prefixed string",
    "u64-prefixed": "64-bit length-prefixed string",
    "uleb128-prefixed": "7-bit encoded length-prefixed string",
    "unicode-string": "UNICODE_STRING",
    "ansi-string": "ANSI_STRING",
    "std-string": "std::string",
    "std-u16string": "std::wstring (2-byte) / std::u16string",
    "std-u32string": "std::wstring (4-byte) / std::u32string",
})


@dataclass(frozen=True)
class RecognizedString:
    """One recognized string.

    All positions are virtual addresses (``base`` plus the buffer offset):

    * ``start`` / ``end`` delimit the structure itself (header or length
      prefix, characters and terminator for inline strings; only the
      object for structures that point at their characters).
    * ``anchor`` is the address code normally refers to: the first character
      for Delphi strings and BSTRs, the structure start for everything else.
    * ``data_start`` / ``data_length`` locate the character bytes (without
      terminator); for pointer-based structures they may lie elsewhere.
    """

    kind: str
    value: str
    start: int
    end: int
    anchor: int
    data_start: int
    data_length: int
    encoding: str
    details: Tuple[Tuple[str, DetailValue], ...] = ()

    @property
    def label(self) -> str:
        return KIND_LABELS.get(self.kind, self.kind)

    @property
    def size(self) -> int:
        return self.end - self.start

    def detail(self, name: str, default: DetailValue = None) -> DetailValue:
        for key, value in self.details:
            if key == name:
                return value
        return default


def value_or_none(reader: Callable[..., RecognizedString], *args: Any, **kwargs: Any) -> Optional[str]:
    """Run a strict reader and return the string, or ``None`` when the bytes do not match (``ParseError``)."""
    try:
        return reader(*args, **kwargs).value
    except ParseError:
        return None
