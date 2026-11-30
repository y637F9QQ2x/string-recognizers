"""Read a mapped PE image's resource directory: string tables, languages and the version resource.

Everything is read through a :class:`~.reader.Memory` at the image base, the
way a loader maps the file (the headers at the image base, every section at
``base + RVA``).  The image is untrusted: every read is bounds-checked, the
directory walk is limited in depth, entry count and data size, revisited
directories are skipped, and every malformed structure raises
:class:`ParseError` (the public helpers return empty results instead).

References: Microsoft "PE Format" (``IMAGE_RESOURCE_DIRECTORY``,
``IMAGE_RESOURCE_DATA_ENTRY``), "STRINGTABLE resource" (16 strings per
block, each a 16-bit count of UTF-16 code units followed by the units) and
"VS_VERSIONINFO" / "Var" (``VarFileInfo\\Translation``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Set, Tuple

from .codepage import choose_ansi_codepage
from .errors import ParseError
from .limits import check_base
from .models import RecognizedString
from .reader import MAX_ADDRESS, Memory, read_exact
from .scoring import DEFAULT_MIN_PRINTABLE_RATIO, is_plausible_text

__all__ = [
    "MAX_RESOURCE_BYTES",
    "MAX_RESOURCES",
    "RT_STRING",
    "RT_VERSION",
    "ResourceEntry",
    "detect_ansi_codepage",
    "is_pe_image",
    "read_resources",
    "string_table_strings",
    "version_translations",
]

RT_STRING = 6
RT_VERSION = 16
#: At most this many resources are read from one image.
MAX_RESOURCES = 20_000
#: Resource data larger than this is not read.
MAX_RESOURCE_BYTES = 1 << 20
_MAX_ENTRIES_PER_DIRECTORY = 4096
_MAX_HEADER_OFFSET = 0x10000
_TRANSLATION_KEY = "Translation\x00".encode("utf-16-le")


@dataclass(frozen=True)
class ResourceEntry:
    """One leaf of the resource tree: ``type`` / ``name`` are IDs or names, ``rva`` locates the data."""

    type: object  # int ID or str name
    name: object
    language: int
    rva: int
    size: int
    codepage: int


def _u16(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 2], "little")


def _u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little")


def _read(memory: Memory, address: int, length: int, what: str) -> bytes:
    if address > MAX_ADDRESS:
        raise ParseError(f"{what}: address {address:#x} is outside the address space")
    return read_exact(memory, address, length, what)


def _resource_directory(memory: Memory, base: int) -> Tuple[int, int]:
    """``(RVA, size)`` of the resource directory from the PE headers at ``base``."""
    dos = _read(memory, base, 0x40, "DOS header")
    if dos[:2] != b"MZ":
        raise ParseError("no MZ signature at the image base")
    pe = _u32(dos, 0x3C)
    if pe > _MAX_HEADER_OFFSET:
        raise ParseError(f"e_lfanew {pe:#x} is implausibly large")
    header = _read(memory, base + pe, 24 + 2, "PE header")
    if header[:4] != b"PE\x00\x00":
        raise ParseError("no PE signature")
    magic = _u16(header, 24)
    if magic == 0x10B:
        count_at, directories_at = 92, 96
    elif magic == 0x20B:
        count_at, directories_at = 108, 112
    else:
        raise ParseError(f"unknown optional header magic {magic:#x}")
    optional = _read(memory, base + pe + 24, directories_at + 3 * 8, "optional header")
    if _u32(optional, count_at) < 3:
        raise ParseError("the optional header has no resource directory entry")
    return _u32(optional, directories_at + 16), _u32(optional, directories_at + 20)


def is_pe_image(memory: Memory, base: int) -> bool:
    """True when ``base`` holds mapped PE headers (an ``MZ`` header pointing at a ``PE`` signature)."""
    check_base(base)
    try:
        _resource_directory(memory, base)
    except ParseError:
        return False
    return True


def _name(memory: Memory, root: int, offset: int) -> str:
    length = _u16(_read(memory, root + offset, 2, "resource name length"), 0)
    raw = _read(memory, root + offset + 2, 2 * length, "resource name")
    return raw.decode("utf-16-le", "replace")


class _Full(Exception):
    """Raised inside the walk once :data:`MAX_RESOURCES` leaves were collected."""


def _walk(memory: Memory, root: int) -> List[ResourceEntry]:
    found: List[ResourceEntry] = []
    seen: Set[int] = set()

    def directory(offset: int, depth: int, path: Tuple[object, ...]) -> None:
        if offset in seen:
            raise ParseError(f"resource directory at {offset:#x} is visited twice")
        seen.add(offset)
        head = _read(memory, root + offset, 16, "resource directory")
        count = _u16(head, 12) + _u16(head, 14)
        if count > _MAX_ENTRIES_PER_DIRECTORY:
            raise ParseError(f"resource directory with {count} entries")
        entries = _read(memory, root + offset + 16, 8 * count, "resource directory entries")
        for index in range(count):
            name_field = _u32(entries, 8 * index)
            target = _u32(entries, 8 * index + 4)
            key: object = _name(memory, root, name_field & 0x7FFFFFFF) if name_field & 0x80000000 else name_field
            if target & 0x80000000:
                if depth >= 2:
                    raise ParseError("resource tree deeper than type / name / language")
                directory(target & 0x7FFFFFFF, depth + 1, path + (key,))
                continue
            if depth != 2:
                continue  # data outside the language level: not a standard resource
            data = _read(memory, root + target, 16, "resource data entry")
            language = key if isinstance(key, int) else 0
            found.append(ResourceEntry(path[0], path[1], language & 0xFFFF, _u32(data, 0), _u32(data, 4),
                                       _u32(data, 8)))
            if len(found) >= MAX_RESOURCES:
                raise _Full

    try:
        directory(0, 0, ())
    except _Full:
        pass
    return found


def read_resources(memory: Memory, base: int) -> List[ResourceEntry]:
    """Every resource of the PE image mapped at ``base`` (empty when there are none or the image is malformed)."""
    check_base(base)
    try:
        rva, size = _resource_directory(memory, base)
        if not rva or not size:
            return []
        return _walk(memory, base + rva)
    except ParseError:
        return []


def _resource_data(memory: Memory, base: int, entry: ResourceEntry) -> Optional[bytes]:
    if not entry.size or entry.size > MAX_RESOURCE_BYTES:
        return None
    try:
        return _read(memory, base + entry.rva, entry.size, "resource data")
    except ParseError:
        return None


def version_translations(memory: Memory, base: int,
                         resources: Optional[List[ResourceEntry]] = None) -> List[Tuple[int, int]]:
    """``(langid, codepage)`` pairs of the version resource's ``VarFileInfo\\Translation`` value."""
    entries = read_resources(memory, base) if resources is None else resources
    pairs: List[Tuple[int, int]] = []
    for entry in entries:
        if entry.type != RT_VERSION:
            continue
        data = _resource_data(memory, base, entry)
        if data is None:
            continue
        key = data.find(_TRANSLATION_KEY)
        while key >= 6 and key % 2 == 0:
            value_length = _u16(data, key - 4)  # Var.wValueLength, in bytes
            value = (key + len(_TRANSLATION_KEY) + 3) & ~3
            for at in range(value, min(value + value_length, len(data)) - 3, 4):
                pairs.append((_u16(data, at), _u16(data, at + 2)))
            key = data.find(_TRANSLATION_KEY, key + 2)
    return pairs


def detect_ansi_codepage(memory: Memory, base: int) -> Optional[int]:
    """The ANSI code page the resources of the PE image at ``base`` imply (see :func:`.choose_ansi_codepage`)."""
    resources = read_resources(memory, base)
    if not resources:
        return None
    return choose_ansi_codepage(version_translations(memory, base, resources),
                                (entry.codepage for entry in resources), (entry.language for entry in resources))


def string_table_strings(memory: Memory, base: int, *, min_length: int = 1,
                         min_printable_ratio: float = DEFAULT_MIN_PRINTABLE_RATIO,
                         resources: Optional[List[ResourceEntry]] = None) -> List[RecognizedString]:
    """Every plausible string of the image's ``RT_STRING`` tables as a ``u16-prefixed`` result.

    Each table block holds 16 strings; string ``i`` of block ``n`` has the
    ID ``(n - 1) * 16 + i``, recorded with the block's language.
    """
    entries = read_resources(memory, base) if resources is None else resources
    found: List[RecognizedString] = []
    for entry in entries:
        if entry.type != RT_STRING or not isinstance(entry.name, int) or not 1 <= entry.name <= 4096:
            continue
        data = _resource_data(memory, base, entry)
        if data is None:
            continue
        pos = 0
        for index in range(16):
            if pos + 2 > len(data):
                break
            count = _u16(data, pos)
            end = pos + 2 + 2 * count
            if end > len(data):
                break
            if count:
                try:
                    text = data[pos + 2:end].decode("utf-16-le", "strict")
                except UnicodeDecodeError:
                    text = ""
                if text and "\x00" not in text and is_plausible_text(
                        text, min_length=min_length, min_printable_ratio=min_printable_ratio, require_alnum=False):
                    start = base + entry.rva + pos
                    details = (("prefix", count), ("byteorder", "little"), ("length_units", "code_units"),
                               ("terminated", False), ("source", "rt_string"),
                               ("string_id", (entry.name - 1) * 16 + index), ("langid", entry.language))
                    found.append(RecognizedString("u16-prefixed", text, start, start + 2 + 2 * count, start,
                                                  start + 2, 2 * count, "utf-16-le", details))
            pos = end
    found.sort(key=lambda r: r.start)
    return found
