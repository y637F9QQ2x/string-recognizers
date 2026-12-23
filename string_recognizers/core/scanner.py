"""Find recognizable strings in a byte buffer, at one address, or behind one pointer.

:func:`scan` searches a buffer for the kinds enabled in :class:`ScanConfig`:

* Delphi AnsiString / UnicodeString literals -- every ``refCnt = -1``
  (``FF FF FF FF``) followed by a valid length, characters and terminator;
  with ``fpc`` also 64-bit Free Pascal literals (``Ref = -1`` as eight
  ``FF`` bytes); with ``delphi_heap`` also heap strings (``refCnt`` >= 0),
  anchored on the ``codePage`` / ``elemSize`` header fields;
* Delphi RTTI (``delphi_rtti``) -- class VMTs found by their ``vmtSelfPtr``
  (a pointer to the VMT itself), whose class name, type information,
  published fields and published methods are ShortStrings of any length;
* ``UNICODE_STRING`` / ``ANSI_STRING`` structures at pointer-aligned
  addresses whose ``Buffer`` points at readable, plausible text that is
  NUL-terminated inside ``MaximumLength`` or fills it exactly (both checks
  and the zero 64-bit padding are dropped with ``relaxed_counted``);
* BSTRs -- a 4-byte-aligned even byte length followed by that many bytes of
  UTF-16LE text and a two-byte NUL (any script), plus unaligned runs of
  UTF-16LE text with Latin-1 code units preceded by their byte length;
* Delphi ShortStrings -- RTTI-style names (identifiers, dotted unit names,
  generic instantiations) preceded by a length byte that is not itself
  printable ASCII, so lengths 32-126 are found only through RTTI or in
  chains;
* chains (``prefixed_chains``) of three or more consecutive 8-bit
  length-prefixed strings or 16-bit code-unit-count-prefixed UTF-16LE
  strings (the ``RT_STRING`` table format);
* ``std::basic_string`` objects at pointer-aligned addresses.

Every candidate must also pass :func:`~.scoring.is_plausible_text`; the
UTF-16 text of scanned BSTRs and ``UNICODE_STRING`` s must not be
single-byte data read two bytes at a time (:func:`misread_ascii`).  When
results overlap, the higher-priority kind wins (order of :data:`PRIORITY`).

One scan collects at most ``4 * max_results`` candidates and
:data:`MAX_SCAN_CHARS` characters of text; a scan that reaches either cap
stops and reports itself truncated.  Following pointers has a budget of its
own, :data:`MAX_SCAN_FOLLOWED_BYTES` (or four times the input, if that is
more), for the bytes read behind pointers for text the scan judges: a
``UNICODE_STRING`` / ``ANSI_STRING`` or ``std::string`` none of whose text
reaches the plausibility test (not terminated, unreadable, not valid in its
encoding, an embedded NUL) costs none of it.  A scan that reaches the budget
stops following pointers but still runs the passes over the data itself,
and reports itself ``follow_limited`` (and truncated).  Cancellation is
polled by position and by all bytes read behind pointers (every
:data:`_CANCEL_BYTES`).  ``UNICODE_STRING`` / ``ANSI_STRING`` structures
that share a buffer read and judge it once per kind.  Regular expressions
never run over the whole buffer in one call: each call covers at most
:data:`_REGEX_WINDOW` start positions (plus what the longest match needs),
so the GIL is released regularly; the results are exactly those of one call
over the whole buffer.
"""

from __future__ import annotations

import codecs
import dataclasses
import re
import struct
from bisect import bisect_left
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from . import bstr, delphi, prefixed, stdstring, winstructs
from .encodings import CODEPAGES, code_unit_size, normalize_encoding
from .errors import ParseError
from .limits import (HARD_MAX_BYTES, check_base, check_bool, check_byteorder, check_min_length, check_offset,
                     check_ptrsize, check_ratio)
from .models import RecognizedString
from .reader import MAX_ADDRESS, ByteReader, BytesLike, FlatMemory, Memory, check_int, read_exact
from .scoring import DEFAULT_MAX_SCRIPTS, is_plausible_text, score_text

__all__ = [
    "MAX_SCAN_CHARS",
    "MAX_SCAN_FOLLOWED_BYTES",
    "MAX_SCAN_REJECTED_BYTES",
    "PRIORITY",
    "ScanConfig",
    "ScanOutcome",
    "recognize_at",
    "recognize_pointer",
    "resolve_overlaps",
    "misread_ascii",
    "result_origin",
    "scan",
]

#: Overlap resolution and ranking order (earlier wins).
PRIORITY = ("delphi-unicode", "delphi-ansi", "unicode-string", "ansi-string", "bstr", "std-string", "std-u16string",
            "std-u32string", "delphi-short", "u32-prefixed", "u16-prefixed", "u8-prefixed", "u64-prefixed",
            "uleb128-prefixed")
_RANK = MappingProxyType({kind: index for index, kind in enumerate(PRIORITY)})
_CANCEL_EVERY = 4096
#: RTTI scans also poll for cancellation after this many VMTs found.
_RTTI_CANCEL_EVERY = 64
#: Characters of text one scan collects at most (the scan stops there and reports itself truncated).
MAX_SCAN_CHARS = 64 << 20
#: Bytes one scan reads behind pointers for text it judges, or :data:`_FOLLOWED_FACTOR` times its input if that is
#: more (the scan then follows no more pointers and reports itself ``follow_limited``): what it reads for a
#: ``UNICODE_STRING`` / ``ANSI_STRING`` or for the ``std::string`` objects at one position some of whose text
#: decodes cleanly and goes on to the plausibility test, and every read of the RTTI pass.  Reads for a structure
#: none of whose text gets that far (not terminated, unreadable, not valid in its encoding, an embedded NUL) do
#: not count.  Judging text is the costly part (16 MiB of it takes a fraction of a second).  Real binaries judge
#: little: at most 0.7 MiB per 4 MiB window in a check of 60 large Windows DLLs with every kind enabled, while the
#: structures they reject unjudged read up to 17 GiB per window in memory-dump mode, at a few GiB per second.
MAX_SCAN_FOLLOWED_BYTES = 16 << 20
#: The budget is raised to this many times the input when that is more.
_FOLLOWED_FACTOR = 4
#: Cancellation is also polled at the first read behind a pointer and then after every this many bytes read.
_CANCEL_BYTES = 1 << 20
#: Bytes of text the BSTR pass, the length-prefixed chain pass, the ``UNICODE_STRING`` / ``ANSI_STRING`` pass, the
#: ``std::string`` pass and the Delphi heap-string pass may each read and decode in full for candidates they do not
#: keep, or :data:`_REJECTED_FACTOR` times the input if that is more; the pass then stops and the scan reports
#: itself ``work_limited`` (and truncated).  Every candidate can be read over up to ``max_string_bytes``, so
#: without a budget crafted data (a large length before every short text run) costs that much per few bytes of
#: input: hours per 4 MiB window.  Text whose first :data:`_PROBE_BYTES` bytes already hold a NUL or are not valid
#: in its encoding (or, for ``std::string`` and Delphi heap strings, that is not NUL-terminated) is rejected from
#: those bytes alone and does not count.
MAX_SCAN_REJECTED_BYTES = 256 << 20
#: The rejected-text budget is raised to this many times the input when that is more.
_REJECTED_FACTOR = 64
#: A BSTR, ``UNICODE_STRING`` or ``ANSI_STRING`` text longer than this is first checked on its first this many
#: bytes; when they already hold a NUL or are not valid in the encoding, the whole text is not decoded (and the
#: text behind a ``UNICODE_STRING`` / ``ANSI_STRING`` is not even read past those bytes).
_PROBE_BYTES = 64
#: Verdicts one scan keeps for ``UNICODE_STRING`` / ``ANSI_STRING`` buffers (emptied when full).
_VERDICT_CACHE_MAX = 1 << 16
#: One scan collects at most this many times ``max_results`` candidates (before overlaps are resolved).
_RAW_RESULTS_FACTOR = 4
#: Start positions one regular-expression call examines; the GIL is held for a whole call.
_REGEX_WINDOW = 1 << 18
_LITERAL_REFCOUNT = b"\xff\xff\xff\xff"
_FPC_LITERAL_REFCOUNT = b"\xff" * 8
_FF_RUN = re.compile(rb"\xff+")
_LATIN1_UTF16_UNIT = rb"(?:[\x09\x0a\x0d\x20-\x7e\xa0-\xff]\x00)"
_EVEN_BYTE = b"[" + b"".join(re.escape(bytes((value,))) for value in range(0, 256, 2)) + b"]"
# RTTI-style names: identifiers, dotted unit names and generic instantiations (TList<System.Integer>).
_IDENTIFIER_RUN = rb"[A-Za-z_@][0-9A-Za-z_.<>,@$]{%d,}"
_IDENTIFIER_TAIL = re.compile(rb"[0-9A-Za-z_.<>,@$]*")  # the repeated part of _IDENTIFIER_RUN
#: Heap reference counts above this are not believed.
MAX_HEAP_REFCOUNT = 1 << 20
#: A chain needs at least this many consecutive length-prefixed strings.
MIN_CHAIN = 3
_MAX_CHAIN = 4096
_TEXT_RUN = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]*")  # a chain spanning only this is plain text, not a chain
# The same for 16-bit chains: UTF-16 text whose characters (a space is 0x0020) are read as code-unit counts.
_TEXT_RUN16 = re.compile(rb"(?:[\x09\x0a\x0d\x20-\x7e]\x00)*")
_TEXT_RUNS = MappingProxyType({1: _TEXT_RUN, 2: _TEXT_RUN16})
# A blind ShortString made only of these letters inside code is a run of x86-64 push instructions and REX
# prefixes (``UVWATAUA`` = push rbp, rsi, rdi, r12, r13), not a Delphi name.
_PUSH_RUN = re.compile(rb"[APQRSTUVW]+")
_MAX_RTTI_ENTRIES = 1024
#: This interpreter stores integers little-endian (a memoryview cast then reads little-endian slots directly).
_LITTLE_HOST = struct.pack("=H", 1) == b"\x01\x00"
# Delphi VMT slot offsets (relative to the VMT pointer): self pointer, type info, field table, method table,
# class name.  32-bit: Delphi 2009 and later, Delphi 2007 and earlier.  64-bit: the layout of current compilers
# (vmtSelfPtr = -200, seen in Delphi 11/12 executables) and the 22-slot layout of the first 64-bit compilers.
_VMT_LAYOUTS = MappingProxyType({
    4: ((-88, -72, -68, -64, -56), (-76, -60, -56, -52, -44)),
    8: ((-200, -168, -160, -152, -136), (-176, -144, -136, -128, -112)),
})
_TK_CLASS = 7  # TTypeKind.tkClass
_PLAUSIBLE_TYPE_KINDS = range(0, 23)


class _Cancelled(Exception):
    pass


class _Exhausted(Exception):
    """Raised by :class:`_Sink` once a scan collected more candidates or text than it may keep."""


class _FollowLimit(Exception):
    """Raised by :class:`_MeteredMemory` instead of a read past its budget."""


class _WorkLimit(Exception):
    """Raised by :class:`_Budget` once a pass decoded more text for candidates it did not keep than it may."""


class _Budget:
    """Bytes of text one pass may still read and decode in full for candidates it does not keep (see
    :data:`MAX_SCAN_REJECTED_BYTES`); :meth:`spend` raises :class:`_WorkLimit` once they are used up, and polls
    ``cancel`` after every :data:`_CANCEL_BYTES` spent (raising :class:`_Cancelled`)."""

    __slots__ = ("left", "cancel", "next_poll")

    def __init__(self, size: int, cancel: Callable[[], bool]) -> None:
        self.left = size
        self.cancel = cancel
        self.next_poll = size - _CANCEL_BYTES

    def spend(self, nbytes: int) -> None:
        self.left -= nbytes
        if self.left < 0:
            raise _WorkLimit
        if self.left < self.next_poll:
            self.next_poll = self.left - _CANCEL_BYTES
            if self.cancel():
                raise _Cancelled


class _Sink(list):  # type: ignore[type-arg]
    """The candidates one scan collects; raises :class:`_Exhausted` past ``max_count`` or ``max_chars``."""

    def __init__(self, max_count: int, max_chars: int) -> None:
        super().__init__()
        self.max_count = max_count
        self.max_chars = max_chars
        self.chars = 0

    def append(self, item: RecognizedString) -> None:
        super().append(item)
        self.chars += len(item.value)
        if len(self) > self.max_count or self.chars > self.max_chars:
            raise _Exhausted

    def extend(self, items: Iterable[RecognizedString]) -> None:
        for item in items:
            self.append(item)

    def __iadd__(self, items: Iterable[RecognizedString]) -> "_Sink":  # type: ignore[override]
        self.extend(items)
        return self


class _MeteredMemory:
    """The :class:`~.reader.Memory` a scan follows pointers through.

    It counts the bytes asked for twice: in ``total`` (every read) and in
    ``judged``, from which a pass takes back (:meth:`refund`) what it read
    for a structure none of whose text it judged.  It polls ``cancel`` at
    the first read and after every :data:`_CANCEL_BYTES` of ``total``
    (raising :class:`_Cancelled`), and instead of a read that would take
    ``judged`` past ``budget`` it sets ``limited`` and raises
    :class:`_FollowLimit`.  Neither is a :class:`ParseError`, so the
    parsers' own error handling lets both through to :func:`scan`.
    """

    __slots__ = ("memory", "budget", "cancel", "total", "judged", "next_poll", "limited")

    def __init__(self, memory: Memory, budget: int, cancel: Callable[[], bool]) -> None:
        self.memory = memory
        self.budget = budget
        self.cancel = cancel
        self.total = 0
        self.judged = 0
        self.next_poll = 0
        self.limited = False

    def read(self, address: int, length: int) -> bytes:
        # read_exact asks for 1 to MAX_READ_BYTES bytes
        if self.judged + length > self.budget:
            self.limited = True
            raise _FollowLimit
        self.total += length
        self.judged += length
        if self.total > self.next_poll:
            self.next_poll = self.total + _CANCEL_BYTES
            if self.cancel():
                raise _Cancelled
        return self.memory.read(address, length)

    def refund(self, mark: int) -> None:
        """Take back what was read since ``judged`` was ``mark``: none of the structure's text was judged."""
        self.judged = mark


def _windowed(pattern: "re.Pattern[bytes]", data: bytes, longest: int) -> Iterator["re.Match[bytes]"]:
    """``pattern.finditer(data)`` for a pattern whose matches (lookarounds included) see at most ``longest``
    bytes, from calls that each cover :data:`_REGEX_WINDOW` start positions and see ``longest - 1`` bytes past
    them -- so every match is found exactly as one call over the whole buffer finds it."""
    size = len(data)
    position = 0
    while position < size:
        window = position + _REGEX_WINDOW
        if window >= size:
            yield from pattern.finditer(data, position)
            return
        resume = window
        for match in pattern.finditer(data, position, window + longest - 1):
            if match.start() >= window:
                break  # found again, whole, by the next window
            yield match
            resume = max(window, match.end())
        position = resume


def _runs(found: "re.Pattern[bytes]", run: "re.Pattern[bytes]", data: bytes, width: int,
          min_units: int) -> Iterator[Tuple[int, int]]:
    """``(start, end)`` of every match ``found.finditer(data)`` yields, from calls that each examine about
    :data:`_REGEX_WINDOW` bytes.

    ``found`` matches ``min_units`` or more ``width``-byte units (after a
    head that is itself a unit) as greedily as ``run`` (any number of
    units), so a match is a maximal run.  A match ending less than one unit
    before the end of a window may go on: it is followed window by window
    with ``run``.  A match that starts less than ``min_units`` units before
    the end of a window is not seen in it, so the next window starts there.
    Anything else is exactly what one call over the whole buffer finds.
    """
    shortest = width * min_units
    window = max(_REGEX_WINDOW, shortest + 1)
    size = len(data)
    position = 0
    while position < size:
        end = position + window
        if end >= size:
            for match in found.finditer(data, position):
                yield match.span()
            return
        resume = max(position, end - shortest + 1)
        for match in found.finditer(data, position, end):
            start, stop = match.span()
            if stop + width > end:
                while True:  # the run reaches the end of the window: follow it
                    limit = min(size, stop + window)
                    followed = run.match(data, stop, limit)
                    stop = followed.end() if followed is not None else stop
                    if stop + width <= limit or limit >= size:
                        break
                yield start, stop
                resume = stop
                break
            yield start, stop
            resume = max(stop, end - shortest + 1)
        position = resume


def _check_char_sizes(value: object) -> Tuple[int, ...]:
    if not isinstance(value, tuple) or not value:
        raise TypeError("std_char_sizes must be a non-empty tuple of character sizes")
    for size in value:
        check_int(size, "std_char_sizes item")
        if size not in stdstring.CHAR_SIZES:
            raise ValueError(f"std_char_sizes items must be 1, 2 or 4, not {size}")
    if len(set(value)) != len(value):
        raise ValueError("std_char_sizes has duplicates")
    return value


@dataclass(frozen=True)
class ScanConfig:
    """What to look for and how strict to be."""

    delphi: bool = True
    windows_structs: bool = True
    bstr: bool = False
    short_strings: bool = False
    std_strings: bool = False
    ptrsize: int = 8
    std_compiler: str = "msvc"
    min_length: int = 4
    min_printable_ratio: float = 0.9
    max_scripts: int = DEFAULT_MAX_SCRIPTS
    max_string_bytes: int = 64 * 1024
    max_results: int = 100_000
    ansi_encoding: str = "cp1252"
    short_encoding: str = "utf-8"
    #: Byte order of the target (``std::string`` fields, Delphi / Free Pascal headers, length prefixes).
    byteorder: str = "little"
    #: Also look for 64-bit Free Pascal string headers.
    fpc: bool = False
    #: Also scan for Delphi heap strings (``refCnt`` >= 0), as found in memory dumps.
    delphi_heap: bool = False
    #: Follow Delphi class VMTs to their RTTI names.
    delphi_rtti: bool = False
    #: Scan for chains of consecutive length-prefixed strings.
    prefixed_chains: bool = False
    #: Memory-dump mode for scanned ``UNICODE_STRING`` / ``ANSI_STRING``: accept nonzero 64-bit padding and
    #: buffers without a NUL after the text (stack or heap copies).
    relaxed_counted: bool = False
    #: Character sizes of the ``std::basic_string`` objects to look for.
    std_char_sizes: Tuple[int, ...] = (1,)
    #: Codec of ``OEM_STRING`` text (the decompiler recognizer uses it for pointers typed ``OEM_STRING*``).
    oem_encoding: str = "cp437"

    def __post_init__(self) -> None:
        for name in ("delphi", "windows_structs", "bstr", "short_strings", "std_strings", "fpc", "delphi_heap",
                     "delphi_rtti", "prefixed_chains", "relaxed_counted"):
            check_bool(getattr(self, name), name)
        check_ptrsize(self.ptrsize)
        stdstring.expand_compiler(self.std_compiler)
        check_min_length(self.min_length)
        object.__setattr__(self, "min_printable_ratio", check_ratio(self.min_printable_ratio, "min_printable_ratio"))
        check_int(self.max_scripts, "max_scripts")
        if self.max_scripts < 0:
            raise ValueError("max_scripts must not be negative")
        check_int(self.max_string_bytes, "max_string_bytes")
        if not 1 <= self.max_string_bytes <= HARD_MAX_BYTES:
            raise ValueError(f"max_string_bytes must be between 1 and {HARD_MAX_BYTES:#x}")
        check_int(self.max_results, "max_results")
        if self.max_results < 1:
            raise ValueError("max_results must be at least 1")
        for name in ("ansi_encoding", "short_encoding", "oem_encoding"):
            canonical = normalize_encoding(getattr(self, name))
            if code_unit_size(canonical) != 1:
                raise ValueError(f"{name} must have 1-byte code units, not {canonical}")
            object.__setattr__(self, name, canonical)
        check_byteorder(self.byteorder)
        _check_char_sizes(self.std_char_sizes)

    def plausible(self, text: str, min_length: Optional[int] = None) -> bool:
        return is_plausible_text(text, min_length=self.min_length if min_length is None else min_length,
                                 min_printable_ratio=self.min_printable_ratio, max_scripts=self.max_scripts)


@dataclass(frozen=True)
class ScanOutcome:
    """What :func:`scan` found.

    ``truncated``: results may be missing, because ``capped``,
    ``follow_limited`` or ``work_limited`` is set.  ``capped``: the scan collected
    more candidates, text or results than it keeps, and dropped the rest.
    ``follow_limited``: the reads behind pointers reached their budget
    (:data:`MAX_SCAN_FOLLOWED_BYTES`), so later pointers were not followed
    (the passes over the data itself still ran).  ``work_limited``: the
    BSTR, length-prefixed chain, ``UNICODE_STRING`` / ``ANSI_STRING``,
    ``std::string`` or Delphi heap-string pass decoded its budget of text
    for candidates it did not keep (:data:`MAX_SCAN_REJECTED_BYTES`) and
    stopped.
    """

    results: Tuple[RecognizedString, ...]
    truncated: bool = False
    cancelled: bool = False
    capped: bool = False
    follow_limited: bool = False
    work_limited: bool = False


def _sort_key(result: RecognizedString) -> Tuple[int, int, int, str]:
    return (result.start, _RANK.get(result.kind, len(PRIORITY)), result.end, result.value)


def resolve_overlaps(results: Iterable[RecognizedString]) -> List[RecognizedString]:
    """Drop exact duplicates and results overlapping a higher-priority one; sorted by start address.

    Kinds are processed in :data:`PRIORITY` order; within one kind the
    lower start address wins.  ``O(n log n)``.
    """
    groups: Dict[int, Dict[Tuple[str, int, int, int], RecognizedString]] = {}
    for result in results:
        key = (result.kind, result.start, result.end, result.data_start)
        groups.setdefault(_RANK.get(result.kind, len(PRIORITY)), {}).setdefault(key, result)
    taken: List[Tuple[int, int]] = []  # disjoint (start, end) intervals of kept results, sorted
    kept: List[RecognizedString] = []
    for rank in sorted(groups):
        accepted: List[Tuple[int, int]] = []
        for result in sorted(groups[rank].values(), key=lambda r: (r.start, r.end, r.value)):
            lo, hi = result.start, max(result.end, result.start + 1)
            index = bisect_left(taken, (lo,))
            if (index < len(taken) and taken[index][0] < hi) or (index > 0 and taken[index - 1][1] > lo):
                continue  # overlaps a higher-priority result
            if accepted and accepted[-1][1] > lo:
                continue  # overlaps an earlier result of the same kind
            accepted.append((lo, hi))
            kept.append(result)
        taken = sorted(taken + accepted)  # two sorted runs: a linear merge
    kept.sort(key=_sort_key)
    return kept


def result_origin(result: RecognizedString) -> int:
    """Address of the structure a scan found ``result`` through: ``details["origin"]`` (RTTI), else ``start``."""
    origin = result.detail("origin")
    return origin if isinstance(origin, int) and not isinstance(origin, bool) else result.start


def _with_details(result: RecognizedString, *extra: Tuple[str, object]) -> RecognizedString:
    return dataclasses.replace(result, details=result.details + tuple(extra))  # type: ignore[arg-type]


# --------------------------------------------------------------------------- Delphi / Free Pascal


def _delphi_at(reader: ByteReader, chars: int, base: int, config: ScanConfig,
               literal: bool) -> Optional[RecognizedString]:
    """A literal (``refCnt = -1``; the 32-bit legacy header allowed) or a heap string (header required)."""
    limit = config.max_string_bytes
    order = config.byteorder
    try:
        return delphi._read_unicode(reader, chars, base, 1, limit, False, literal, order)
    except ParseError:
        pass
    try:
        return delphi._read_ansi(reader, chars, config.ptrsize, config.ansi_encoding, base, 1, limit, False,
                                 literal, not literal, order)
    except ParseError:
        return None


def _fpc_at(reader: ByteReader, chars: int, base: int, config: ScanConfig,
            literal: bool) -> Optional[RecognizedString]:
    for legacy in (False, True):
        try:
            return delphi._read_fpc64(reader, chars, config.ansi_encoding, base, 1, config.max_string_bytes, False,
                                      literal, legacy, config.byteorder)
        except ParseError:
            continue
    return None


def _scan_delphi(reader: ByteReader, base: int, config: ScanConfig, cancel: Callable[[], bool],
                 out: List[RecognizedString]) -> None:
    data = reader.data
    fpc = config.fpc and config.ptrsize == 8
    # Inside a run of FF bytes the length after a refCnt of -1 is all FF bytes as well (-1 as an Int32, and with
    # Free Pascal as an Int64), which every reader rejects: only the last positions of a run can start a literal.
    tail = 15 if fpc else 7
    pos = data.find(_LITERAL_REFCOUNT)
    checks = 0
    while pos >= 0:
        checks += 1
        if checks % _CANCEL_EVERY == 0 and cancel():
            raise _Cancelled
        run = _FF_RUN.match(data, pos)
        skip_to = (run.end() if run is not None else pos) - tail
        if pos < skip_to:
            pos = data.find(_LITERAL_REFCOUNT, skip_to)
            continue
        found = _delphi_at(reader, pos + 8, base, config, True)
        if found is not None and not config.plausible(found.value):
            found = None
        if found is None and fpc and data.startswith(_FPC_LITERAL_REFCOUNT, pos):
            found = _fpc_at(reader, pos + 16, base, config, True)
            if found is not None and not config.plausible(found.value):
                found = None
        if found is not None:
            out.append(found)
            pos = data.find(_LITERAL_REFCOUNT, max(found.end - base, pos + 1))
        else:
            pos = data.find(_LITERAL_REFCOUNT, pos + 1)


def _heap_header_pattern(byteorder: str) -> "re.Pattern[bytes]":
    order = "big" if byteorder == "big" else "little"
    codepages = sorted({0, 1, 2, 3, 0xFFFF} | {cp for cp, name in CODEPAGES.items() if code_unit_size(name) == 1})
    headers = [cp.to_bytes(2, order) + (1).to_bytes(2, order) for cp in codepages]
    headers.append(delphi.UNICODE_CODEPAGE.to_bytes(2, order) + (2).to_bytes(2, order))
    return re.compile(b"(?=(?:" + b"|".join(re.escape(h) for h in headers) + b"))")


def _heap_text_bytes(data: bytes, chars: int, length: int, unit: int, limit: int) -> int:
    """Bytes of text a Delphi / Free Pascal reader copies (and may decode) for ``length`` ``unit``-byte characters
    at ``chars``: 0 when it rejects the length, or the missing terminator, before it reads any text."""
    nbytes = length * unit
    end = chars + nbytes
    if length <= 0 or nbytes > limit or end + unit > len(data) or data[end:end + unit] != b"\x00" * unit:
        return 0
    return nbytes


def _scan_delphi_heap(reader: ByteReader, base: int, config: ScanConfig, cancel: Callable[[], bool],
                      out: List[RecognizedString], budget: _Budget) -> None:
    fpc = config.fpc and config.ptrsize == 8
    data = reader.data
    order = config.byteorder
    limit = config.max_string_bytes
    unicode_header = delphi.UNICODE_CODEPAGE.to_bytes(2, order) + (2).to_bytes(2, order)
    headers = _windowed(_heap_header_pattern(order), data, 4)  # every header is 4 bytes
    for count, match in enumerate(headers, 1):
        if count % _CANCEL_EVERY == 0 and cancel():
            raise _Cancelled
        header = match.start()
        chars = header + delphi.HEADER_SIZE
        unit = 2 if data[header:header + 4] == unicode_header else 1
        length = int.from_bytes(data[header + 8:header + 12], order, signed=True)  # what the readers check
        cost = _heap_text_bytes(data, chars, length, unit, limit)
        candidates: List[Optional[RecognizedString]] = []
        # A text whose first bytes already hold a NUL (or, as UTF-16, are not valid) is rejected whole all the
        # same: it is not read.
        if cost > _PROBE_BYTES and _head_rejected(data[chars:chars + _PROBE_BYTES],
                                                  delphi._utf16(order) if unit == 2 else "latin-1"):
            cost = 0
        else:
            candidates.append(_delphi_at(reader, chars, base, config, False))
        if fpc:
            fpc_chars = header + delphi.FPC64_HEADER_SIZE
            fpc_length = int.from_bytes(data[header + 16:header + 24], order, signed=True)
            cost += _heap_text_bytes(data, fpc_chars, fpc_length, unit, limit)  # the 24-byte header
            cost += _heap_text_bytes(data, fpc_chars, fpc_length, 1, limit)  # the legacy 16-byte header
            candidates.append(_fpc_at(reader, fpc_chars, base, config, False))
        kept = False
        for found in candidates:
            if found is None or found.start != base + header:
                continue
            refcount = found.detail("refcount")
            if not isinstance(refcount, int) or refcount >= MAX_HEAP_REFCOUNT:
                continue
            if config.plausible(found.value):
                out.append(found)
                kept = True
                break
        if not kept and cost:
            budget.spend(cost)  # text read (and perhaps decoded) in full for no result


def _uint_at(memory: Memory, address: int, width: int, byteorder: str = "little") -> Optional[int]:
    try:  # read_exact refuses negative and out-of-range addresses with ParseError
        return int.from_bytes(read_exact(memory, address, width), byteorder)
    except ParseError:
        return None


def _short_at(memory: Memory, address: int, config: ScanConfig, origin: int,
              role: str) -> Optional[RecognizedString]:
    first = _try_read(memory, address, 1)
    if not first or not first[0]:
        return None
    window = _try_read(memory, address, 1 + first[0])
    if window is None:
        return None
    try:
        result = delphi._read_short(ByteReader(window), 0, config.short_encoding, address, 1, False)
    except ParseError:
        return None
    text = result.value
    if not (text[0].isalpha() or text[0] in "_@") or any(ch.isspace() or not ch.isprintable() for ch in text):
        return None  # RTTI names are identifiers (letters, digits, '_', '.', generic brackets)
    if not config.plausible(text, 1):
        return None
    return _with_details(result, ("source", "rtti"), ("role", role), ("origin", origin))


def _rtti_table_names(memory: Memory, table: int, p: int, config: ScanConfig, origin: int,
                      fields: bool) -> List[RecognizedString]:
    """ShortString names of a published field table (``fields``) or method table at ``table``."""
    out: List[RecognizedString] = []
    order = config.byteorder
    count = _uint_at(memory, table, 2, order)
    if not count or count > _MAX_RTTI_ENTRIES:
        return out
    pos = table + 2 + (p if fields else 0)  # field tables have a class-table pointer after the count
    for _ in range(count):
        if fields:
            name_at = pos + 6  # FieldOffset (UInt32), TypeIndex (UInt16)
            name = _short_at(memory, name_at, config, origin, "field")
            length = _uint_at(memory, name_at, 1)
            if name is None or length is None:
                break
            out.append(name)
            pos = name_at + 1 + length
        else:
            size = _uint_at(memory, pos, 2, order)  # entry size, including itself
            name = _short_at(memory, pos + 2 + p, config, origin, "method")
            if size is None or name is None or size < 2 + p + 1 + (name.end - name.start - 1):
                break
            out.append(name)
            pos += size
    return out


def _rtti_from_vmt(memory: Memory, vmt: int, layout: Tuple[int, ...], config: ScanConfig, origin: int,
                   visited: Set[Tuple[int, bool]]) -> List[RecognizedString]:
    """The RTTI names of the VMT at ``vmt``; a field or method table in ``visited`` was walked already."""
    p = config.ptrsize
    _self_ptr, type_info, field_table, method_table, class_name = layout
    order = config.byteorder
    name_ptr = _uint_at(memory, vmt + class_name, p, order)
    if not name_ptr:
        return []
    name = _short_at(memory, name_ptr, config, origin, "class name")
    if name is None:
        return []
    out = [name]
    info = _uint_at(memory, vmt + type_info, p, order)
    if info and _uint_at(memory, info, 1) == _TK_CLASS:
        type_name = _short_at(memory, info + 1, config, origin, "type name")
        if type_name is not None:
            out.append(type_name)
    for offset, fields in ((field_table, True), (method_table, False)):
        table = _uint_at(memory, vmt + offset, p, order)
        # A table several VMTs share is walked for the first (lowest) of them only: the names it yields for the
        # others are the same strings, which overlap resolution would drop again.
        if table and (table, fields) not in visited:
            visited.add((table, fields))
            out += _rtti_table_names(memory, table, p, config, origin, fields)
    return out


def _fpc_vmt_names(memory: Memory, vmt: int, config: ScanConfig, origin: int) -> List[RecognizedString]:
    """Free Pascal VMT: ``InstanceSize``, ``-InstanceSize``, ``Parent``, ``ClassName`` (PShortString), ..."""
    p = config.ptrsize
    name_ptr = _uint_at(memory, vmt + 3 * p, p, config.byteorder)
    if not name_ptr:
        return []
    name = _short_at(memory, name_ptr, config, origin, "class name")
    return [] if name is None else [name]


def _scan_rtti(reader: ByteReader, base: int, config: ScanConfig, memory: Memory, cancel: Callable[[], bool],
               out: List[RecognizedString]) -> None:
    p = config.ptrsize
    endian = ">" if config.byteorder == "big" else "<"  # Free Pascal targets big-endian CPUs, too
    first = (-base) % p
    count = max(0, (reader.size - first) // p)
    if not count:
        return
    code = "Q" if p == 8 else "I"
    values: Sequence[int]
    if endian == "<" and _LITTLE_HOST and struct.calcsize(code) == p:
        # A view of the window, read one value at a time: unpacking it all would make one int object per slot
        # (about 40 MiB for a 4 MiB 32-bit window).
        values = memoryview(reader.data)[first:first + count * p].cast(code)
    else:
        values = struct.unpack_from(f"{endian}{count}{code}", reader.data, first)
    layouts = {-layout[0]: layout for layout in _VMT_LAYOUTS[p]}
    origin_base = base + first
    mask = (1 << (8 * p)) - 1
    visited: Set[Tuple[int, bool]] = set()
    hits = 0
    for index, value in enumerate(values):
        if index % (_CANCEL_EVERY * 64) == 0 and index and cancel():
            raise _Cancelled
        slot = origin_base + p * index
        layout = layouts.get(value - slot)
        if layout is not None:
            hits += 1
            if hits % _RTTI_CANCEL_EVERY == 0 and cancel():
                raise _Cancelled
            out += _rtti_from_vmt(memory, value, layout, config, slot, visited)
        elif config.fpc and 0 < value < 1 << 24 and index + 1 < count and (value + values[index + 1]) & mask == 0:
            hits += 1
            if hits % _RTTI_CANCEL_EVERY == 0 and cancel():
                raise _Cancelled
            out += _fpc_vmt_names(memory, slot, config, slot)


# --------------------------------------------------------------------------- Windows structures, BSTR


def misread_ascii(text: str) -> bool:
    """True for "UTF-16" text that is really single-byte data read two bytes at a time.

    Such text consists of CJK Extension A characters (code units 0x34xx-0x4Dxx: two ASCII bytes such as "4"
    and "M"), which real text practically never uses, or of characters whose two bytes are both printable
    ASCII.  Kana (0x3040-0x30FF) and Latin-1 characters are not counted: real Japanese and European text has
    them in abundance.  Text whose every second character is the same Latin-1 character while the others are
    not (``"紀G素G"``: the little-endian pointers 0x00477D00, 0x00477D20) is an array of numbers, too.
    """
    odd = set(text[1::2])
    if len(text) >= 4 and len(odd) == 1 and ord(text[1]) < 0x100 and all(ord(ch) >= 0x100 for ch in text[0::2]):
        return True
    considered = pairs = 0
    for ch in text:
        code = ord(ch)
        if 0x3400 <= code <= 0x4DBF:
            return True
        if code < 0x100 or 0x3040 <= code <= 0x30FF:
            continue
        considered += 1
        if 0x20 <= code & 0xFF <= 0x7E and 0x20 <= code >> 8 <= 0x7E:
            pairs += 1
    return considered >= 2 and 4 * pairs >= 3 * considered


#: Text (``None``: rejected) of a ``UNICODE_STRING`` / ``ANSI_STRING`` buffer by (kind, Buffer, Length).
_Verdicts = Dict[Tuple[str, int, int], Optional[str]]


def _head_rejected(head: bytes, encoding: str) -> bool:
    """Whether ``head``, the first bytes of a text, already holds a NUL or is not valid in ``encoding``.

    It is decoded incrementally (an incomplete character at its end is not
    an error), so a text whose head is rejected fails to decode, or holds a
    NUL, when it is read whole: reading it whole would only raise
    :class:`ParseError`.
    """
    try:
        text = codecs.getincrementaldecoder(encoding)("strict").decode(head, False)
    except UnicodeDecodeError:
        return True
    return "\x00" in text


class _HeadChecked:
    """The memory one ``UNICODE_STRING`` / ``ANSI_STRING`` text is read through.

    For a text longer than :data:`_PROBE_BYTES` only its first
    :data:`_PROBE_BYTES` bytes are read first.  When they are not all
    readable or already reject the text (see :func:`_head_rejected`), or
    when the last byte of the text is not readable, it raises
    :class:`ParseError` without reading the rest: the text would be
    rejected whole all the same.  So a structure whose text is rejected
    from those bytes costs at most two small reads, not a read of up to
    64 KiB.
    ``decoded`` counts the bytes of text read whole (also when a read stops
    short at an unreadable byte inside the text), which the caller charges
    to the rejected-text budget when the structure is not kept.
    """

    __slots__ = ("memory", "encoding", "decoded")

    def __init__(self, memory: Memory, encoding: str) -> None:
        self.memory = memory
        self.encoding = encoding
        self.decoded = 0

    def read(self, address: int, length: int) -> bytes:
        if length > _PROBE_BYTES:
            head = self.memory.read(address, _PROBE_BYTES)
            # Memory.read stops at the first unreadable byte, so a short head means a short whole read.
            if not isinstance(head, (bytes, bytearray, memoryview)) or len(head) != _PROBE_BYTES:
                raise ParseError("the first bytes of the text are not readable")
            if _head_rejected(bytes(head), self.encoding):
                raise ParseError("the first bytes of the text hold a NUL or are not valid in its encoding")
            # Nor can a text whose last byte is unreadable be read whole.
            tail = self.memory.read(address + length - 1, 1)
            if not isinstance(tail, (bytes, bytearray, memoryview)) or len(tail) != 1:
                raise ParseError("the last byte of the text is not readable")
        raw = self.memory.read(address, length)
        if isinstance(raw, (bytes, bytearray, memoryview)):
            self.decoded += len(raw)  # a short read (an unreadable byte inside the text) counts as well
        return raw


class _HeapTextChecked(_HeadChecked):
    """The memory the ``std::string`` pass reads heap text through: a read longer than :data:`_PROBE_BYTES` (a
    text and its ``unit``-byte NUL terminator) first checks the terminator, then the first bytes (see
    :class:`_HeadChecked`), and raises :class:`ParseError` without reading the rest when either rejects the
    text.  Shorter reads (``_Rep`` headers, short texts) pass through and do not count in ``decoded``."""

    __slots__ = ("unit",)

    def __init__(self, memory: Memory, encoding: str, unit: int) -> None:
        super().__init__(memory, encoding)
        self.unit = unit

    def read(self, address: int, length: int) -> bytes:
        if length <= _PROBE_BYTES:
            return self.memory.read(address, length)
        tail = self.memory.read(address + length - self.unit, self.unit)
        if not isinstance(tail, (bytes, bytearray, memoryview)) or bytes(tail) != b"\x00" * self.unit:
            raise ParseError("the text is not NUL-terminated at its size")
        return super().read(address, length)


def _counted_at(kind: str, encoding: str, reader: ByteReader, offset: int, base: int, config: ScanConfig,
                memory: Memory, fields: Tuple[int, int, int], limit: int, strict: bool,
                verdicts: _Verdicts) -> Tuple[Optional[RecognizedString], bool, int]:
    """The plausible ``kind`` structure at ``offset`` whose header (``fields``: Length, MaximumLength, Buffer)
    the caller checked, or ``None``; whether its text was judged (went on to the plausibility test) now; and
    how many bytes of text were read whole now only to be rejected before they were judged.

    Whether the buffer holds plausible text depends only on (kind, Buffer,
    Length), so structures that share a buffer read and judge it once;
    every structure still gets its own result.  In strict mode the
    terminator inside ``MaximumLength`` is checked first, with a 1- or
    2-byte read, before the up to 64 KiB of text.  A text is read and
    decoded whole only when its first :data:`_PROBE_BYTES`, read first, do
    not reject it (see :class:`_HeadChecked`).
    """
    length, maximum, buffer = fields
    unicode = kind == winstructs.KIND_UNICODE
    unit = 2 if unicode else 1
    # Length <= MaximumLength in whole code units (checked by the caller), so a larger maximum has room for a NUL.
    if strict and maximum != length and _try_read(memory, buffer + length, unit) != b"\x00" * unit:
        return None, False, 0  # neither filled exactly nor NUL-terminated inside MaximumLength
    key = (kind, buffer, length)
    text: Optional[str]
    judged = False
    rejected = 0
    if key in verdicts:
        text = verdicts[key]
    else:
        checked = _HeadChecked(memory, encoding)
        try:
            text = winstructs._read(kind, reader, offset, config.ptrsize, base, checked, encoding, 1, limit, False,
                                    strict, unicode).value
        except ParseError:  # unreadable, not valid in its encoding or with an embedded NUL
            text = None
            rejected = checked.decoded
        else:
            judged = True
            if not config.plausible(text) or (unicode and misread_ascii(text)):
                text = None
        if len(verdicts) >= _VERDICT_CACHE_MAX:
            verdicts.clear()
        verdicts[key] = text
    if text is None:
        return None, judged, rejected
    return (winstructs._result(kind, text, base + offset, config.ptrsize, length, maximum, buffer, encoding), judged,
            rejected)


def _scan_counted(reader: ByteReader, base: int, config: ScanConfig, memory: _MeteredMemory,
                  cancel: Callable[[], bool], bounds: Tuple[int, int], out: List[RecognizedString],
                  budget: _Budget) -> None:
    p = config.ptrsize
    size = winstructs.struct_size(p)
    unpack = struct.Struct("<HHIQ" if p == 8 else "<HHI").unpack_from
    data = reader.data
    limit = min(config.max_string_bytes, winstructs.MAX_COUNTED_BYTES)
    need = max(config.min_length, 1)
    strict = not config.relaxed_counted
    lo, hi = bounds
    verdicts: _Verdicts = {}
    for count, offset in enumerate(range((-base) % p, reader.size - size + 1, p)):
        if count % _CANCEL_EVERY == 0 and count and cancel():
            raise _Cancelled
        fields = unpack(data, offset)
        if p == 8:
            length, maximum, padding, buffer = fields
            if padding and strict:
                continue
        else:
            length, maximum, buffer = fields
        if length == 0 or length > maximum or not lo <= buffer < hi or length > limit:
            continue
        header = (length, maximum, buffer)
        result: Optional[RecognizedString] = None
        mark = memory.judged
        judged = False
        if length % 2 == 0 and maximum % 2 == 0 and buffer % 2 == 0 and length >= 2 * need:
            result, judged, rejected = _counted_at(winstructs.KIND_UNICODE, "utf-16-le", reader, offset, base,
                                                   config, memory, header, limit, strict, verdicts)
        else:
            rejected = 0
        if result is None and length >= need:
            result, ansi_judged, ansi_rejected = _counted_at(winstructs.KIND_ANSI, config.ansi_encoding, reader,
                                                             offset, base, config, memory, header, limit, strict,
                                                             verdicts)
            judged = judged or ansi_judged
            rejected += ansi_rejected
        if result is not None:
            out.append(result)
        elif not judged:
            memory.refund(mark)  # no text of this structure was judged: what it read does not count
            if rejected:
                budget.spend(rejected)  # but text it decoded in full only to reject it counts against this budget


def _text_rejected(data: bytes, start: int, nbytes: int) -> bool:
    """Whether the first :data:`_PROBE_BYTES` of the ``nbytes`` of UTF-16LE text at ``start`` already hold a NUL
    or invalid UTF-16 (see :func:`_head_rejected`), so that :func:`bstr._read` would reject the whole text."""
    return nbytes > _PROBE_BYTES and _head_rejected(data[start:start + _PROBE_BYTES], "utf-16-le")


def _scan_bstr(reader: ByteReader, base: int, config: ScanConfig, cancel: Callable[[], bool],
               out: List[RecognizedString], budget: _Budget) -> None:
    need = max(config.min_length, 1)
    data = reader.data
    # Fast path: unaligned runs of Latin-1 UTF-16 text, preceded by their byte length.
    pattern = re.compile(_LATIN1_UTF16_UNIT + b"{%d,}" % need)
    unit_run = re.compile(_LATIN1_UTF16_UNIT + b"*")
    for count, (start, _end) in enumerate(_runs(pattern, unit_run, data, 2, need), 1):
        if count % _CANCEL_EVERY == 0 and cancel():
            raise _Cancelled
        if start < 4:
            continue
        nbytes = int.from_bytes(data[start - 4:start], "little")
        end = start + nbytes
        if nbytes % 2 or nbytes > config.max_string_bytes or data[end:end + 2] != b"\x00\x00":
            continue  # bstr._read rejects the length (or the missing terminator) before reading any text
        if _text_rejected(data, start, nbytes):
            continue
        try:
            result = bstr._read(reader, start - 4, False, base, 1, config.max_string_bytes, False, True)
        except ParseError:  # not valid UTF-16 or an embedded NUL past the probe
            budget.spend(nbytes)
            continue
        if config.plausible(result.value):
            out.append(result)
        else:
            budget.spend(result.data_length)
    # Structural pass: a 4-byte-aligned even length whose terminator lies exactly at the end (any script).
    limit = config.max_string_bytes
    high = b"[\\x00-\\xff]\\x00\\x00" if limit <= 0xFFFF else b"[\\x00-\\xff][\\x00-\\xff]\\x00"
    anchor = re.compile(b"(?=" + _EVEN_BYTE + high + b"(?!\\x00\\x00))", re.S)
    alignment = (-base) % 4
    # The anchor sees 6 bytes: the 4-byte length and the 2 bytes its negative lookahead checks.
    for count, match in enumerate(_windowed(anchor, data, 6), 1):
        if count % _CANCEL_EVERY == 0 and cancel():
            raise _Cancelled
        prefix = match.start()
        if prefix % 4 != alignment:
            continue
        nbytes = int.from_bytes(data[prefix:prefix + 4], "little")
        end = prefix + 4 + nbytes
        if not 2 * need <= nbytes <= limit or data[end:end + 2] != b"\x00\x00":
            continue
        if _text_rejected(data, prefix + 4, nbytes):
            continue
        try:
            result = bstr._read(reader, prefix, False, base, 1, limit, False, True)
        except ParseError:  # not valid UTF-16 or an embedded NUL past the probe
            budget.spend(nbytes)
            continue
        if config.plausible(result.value) and not misread_ascii(result.value):
            out.append(result)
        else:
            budget.spend(nbytes)


# --------------------------------------------------------------------------- ShortStrings and chains


def _in_ranges(address: int, ranges: Tuple[Tuple[int, int], ...]) -> bool:
    return any(lo <= address < hi for lo, hi in ranges)


def _scan_short(reader: ByteReader, base: int, config: ScanConfig, cancel: Callable[[], bool],
                out: List[RecognizedString], code_ranges: Tuple[Tuple[int, int], ...] = ()) -> None:
    need = max(config.min_length, 1)
    pattern = re.compile(_IDENTIFIER_RUN % (need - 1))
    data = reader.data
    for count, (start, end) in enumerate(_runs(pattern, _IDENTIFIER_TAIL, data, 1, need), 1):
        if count % _CANCEL_EVERY == 0 and cancel():
            raise _Cancelled
        if start == 0:
            continue
        length = data[start - 1]
        if length < need or length > end - start or 0x20 <= length <= 0x7E:
            continue
        if code_ranges and _PUSH_RUN.fullmatch(data, start, start + length) and \
                _in_ranges(base + start - 1, code_ranges):
            continue  # push / REX prologue bytes in code, not a name
        try:
            result = delphi._read_short(reader, start - 1, config.short_encoding, base, 1, False)
        except ParseError:  # pragma: no cover - ASCII identifiers always decode
            continue
        if config.plausible(result.value):
            out.append(result)


def _chain_text_bytes(data: bytes, pos: int, width: int, limit: int) -> int:
    """Bytes of text :func:`prefixed._read` reads and decodes in full for the chain entry whose ``width``-byte
    prefix (a byte count for width 1, a UTF-16 code-unit count for width 2) is at ``pos``: 0 when it rejects the
    prefix or the length before it reads any text."""
    if pos < 0 or pos + width > len(data):
        return 0
    nbytes = width * int.from_bytes(data[pos:pos + width], "little")
    if nbytes > limit or pos + width + nbytes > len(data):
        return 0
    return nbytes


def _walk_chain(reader: ByteReader, pos: int, width: int, encoding: str, units: str, base: int,
                config: ScanConfig, budget: _Budget) -> Tuple[List[RecognizedString], int, int]:
    """The plausible entries (at most :data:`_MAX_CHAIN`) of the chain whose first prefix is at ``pos``, the
    offset where it ends and the bytes of text it judged.  Text decoded in full only to be rejected (an embedded
    NUL past the first :data:`_PROBE_BYTES`, invalid data) is charged to ``budget``."""
    data = reader.data
    chain: List[RecognizedString] = []
    judged = 0
    while len(chain) < _MAX_CHAIN:
        nbytes = _chain_text_bytes(data, pos, width, config.max_string_bytes)
        if nbytes > _PROBE_BYTES and _head_rejected(data[pos + width:pos + width + _PROBE_BYTES], encoding):
            break  # the whole text would be rejected all the same
        try:
            entry = prefixed._read(reader, pos, width, encoding, "little", units, base, 1, config.max_string_bytes,
                                   False, False)
        except ParseError:
            budget.spend(nbytes)
            break
        judged += entry.data_length
        if not config.plausible(entry.value, 1):
            break
        chain.append(entry)
        pos = entry.end - base
    return chain, pos, judged


def _chain_is_text(data: bytes, chain: List[RecognizedString], base: int, width: int, start: int,
                   match_start: int, pos: int, need: int) -> bool:
    """Whether the chain from ``start`` to ``pos`` is plain text split at characters read as counts.

    8-bit: the whole span is printable ASCII.  16-bit: the span is printable ASCII UTF-16LE (tabs and line breaks
    included).  A first count before the printable run (``match_start``) that is too small to stand for a string
    by itself (below ``need`` or 3, such as the ``Flags`` = 1 of a ``MESSAGE_RESOURCE_ENTRY``) is left out of the
    span, so it does not make the text after it a chain.  Counts of 9, 10 and 13 (tab, line feed, carriage return)
    are common string lengths: when the strings themselves contain no tab or line break, the span is text only if
    a count is printable and none is a carriage return (text rarely has one without a line feed after it), so a
    chain whose counts are all 9, 10 or 13 is found while a text line read from the break before it is not."""
    if width == 1:
        return _TEXT_RUNS[1].fullmatch(data, start, pos) is not None
    first = int.from_bytes(data[start:start + width], "little")
    lo = match_start if start < match_start and first < max(need, 3) else start
    if _TEXT_RUNS[2].fullmatch(data, lo, pos) is None:
        return False
    if any(control in entry.value for entry in chain for control in "\t\n\r"):
        return True
    counts = [data[entry.start - base] for entry in chain if entry.start - base >= lo]
    return 13 not in counts and any(count >= 0x20 for count in counts)


def _scan_chains(reader: ByteReader, base: int, config: ScanConfig, cancel: Callable[[], bool],
                 out: List[RecognizedString], budget: _Budget) -> None:
    need = max(config.min_length, 1)
    forms = ((1, "utf-8", "bytes", re.compile(rb"[\x20-\x7e]{%d,}" % need), re.compile(rb"[\x20-\x7e]*")),
             (2, "utf-16-le", "code_units", re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % need),
              re.compile(rb"(?:[\x20-\x7e]\x00)*")))
    for width, encoding, units, pattern, unit_run in forms:
        covered = 0
        for count, (match_start, _end) in enumerate(_runs(pattern, unit_run, reader.data, width, need), 1):
            if count % _CANCEL_EVERY == 0 and cancel():
                raise _Cancelled
            # The first length prefix usually precedes the run; a printable one (a length or code-unit count of
            # 0x20 to 0x7E) is the first unit of the run itself.
            for start in (match_start - width, match_start):
                if start < covered:
                    continue
                chain, pos, judged = _walk_chain(reader, start, width, encoding, units, base, config, budget)
                if not (len(chain) >= MIN_CHAIN and any(len(entry.value) >= need for entry in chain)) or \
                        _chain_is_text(reader.data, chain, base, width, start, match_start, pos, need):
                    budget.spend(judged)
                    continue
                out += [_with_details(entry, ("source", "chain")) for entry in chain]
                covered = pos
                while len(chain) == _MAX_CHAIN:  # the chain goes on: continue it where the cap stopped it
                    chain, pos, judged = _walk_chain(reader, pos, width, encoding, units, base, config, budget)
                    if not chain:
                        budget.spend(judged)
                        break
                    out += [_with_details(entry, ("source", "chain")) for entry in chain]
                    covered = pos
                break


def _scan_std(reader: ByteReader, base: int, config: ScanConfig, memory: _MeteredMemory,
              cancel: Callable[[], bool], out: List[RecognizedString], budget: _Budget) -> None:
    p = config.ptrsize
    layouts = stdstring.expand_compiler(config.std_compiler)
    checked = [_HeapTextChecked(memory, stdstring.char_encoding(size, config.byteorder, "utf-8"), size)
               for size in config.std_char_sizes]
    options = [stdstring._Options(base, check, "utf-8", max(config.min_length, 1), config.max_string_bytes, False,
                                  size, config.byteorder) for size, check in zip(config.std_char_sizes, checked)]
    for count, offset in enumerate(range((-base) % p, reader.size - p + 1, p)):
        if count % _CANCEL_EVERY == 0 and count and cancel():
            raise _Cancelled
        mark = memory.judged
        for check in checked:
            check.decoded = 0
        judged = found = False
        for opts in options:
            for layout in layouts:
                try:
                    result = stdstring._read_layout(reader, offset, p, layout, opts)
                except ParseError:  # no object, or its text is unreadable or not valid
                    continue
                judged = True
                if config.plausible(result.value):
                    out.append(result)
                    found = True
                    break
            if found:
                break
        if not judged:
            memory.refund(mark)  # no text at this position was judged: what it read does not count
            rejected = sum(check.decoded for check in checked)
            if rejected:
                budget.spend(rejected)  # but heap text it read in full only to reject it counts against this budget


def _check_ranges(ranges: Sequence[Tuple[int, int]]) -> Tuple[Tuple[int, int], ...]:
    """``ranges`` as a tuple of ``(start, end)`` int pairs (``TypeError`` for anything else)."""
    if isinstance(ranges, (str, bytes)):
        raise TypeError("code_ranges must be a sequence of (start, end) pairs")
    checked = []
    for item in ranges:
        if not (isinstance(item, tuple) and len(item) == 2):
            raise TypeError("code_ranges must be a sequence of (start, end) pairs")
        checked.append((check_int(item[0], "code range start"), check_int(item[1], "code range end")))
    return tuple(checked)


def scan(data: BytesLike, *, base: int = 0, config: Optional[ScanConfig] = None, memory: Optional[Memory] = None,
         should_cancel: Optional[Callable[[], bool]] = None,
         pointer_range: Optional[Tuple[int, int]] = None, raw: bool = False,
         code_ranges: Sequence[Tuple[int, int]] = ()) -> ScanOutcome:
    """Search ``data`` (mapped at ``base``) for every kind enabled in ``config``.

    Pointers (``UNICODE_STRING.Buffer``, heap ``std::string`` data, RTTI
    names) are followed through ``memory`` (default: ``data`` itself).
    ``pointer_range`` (``(start, end)``) is where ``Buffer`` pointers can
    point: by default the data itself when ``memory`` is not given, anywhere
    otherwise; values outside it are rejected without a read.
    ``should_cancel`` is polled regularly, also by the bytes read behind
    pointers; a cancelled scan returns what it found so far.  A scan that
    collects ``4 * max_results`` candidates or :data:`MAX_SCAN_CHARS`
    characters of text stops there and is ``capped``, as is one with more
    than ``max_results`` results.  A scan that would read more than
    :data:`MAX_SCAN_FOLLOWED_BYTES` (or four times ``data``, if that is
    more) behind pointers for text it judges follows no more pointers and is
    ``follow_limited``; the passes over the data itself still run.  A BSTR,
    chain, ``UNICODE_STRING`` / ``ANSI_STRING``, ``std::string`` or Delphi
    heap-string pass that reads and decodes more than
    :data:`MAX_SCAN_REJECTED_BYTES` (or 64 times ``data``, if that is more)
    of text for candidates it does not keep stops there, and the scan is
    ``work_limited``.  Any of these makes it
    ``truncated``.  With ``raw`` the results are every candidate collected,
    before overlaps are resolved and ``max_results`` applies (for a caller
    that resolves the candidates of several scans together).
    ``code_ranges`` (``(start, end)`` address pairs) are executable memory:
    the ShortString pass skips names there that are only x86-64 push and
    REX prefix bytes (``UVWATAUA``).
    """
    config = config if config is not None else ScanConfig()
    if not isinstance(config, ScanConfig):
        raise TypeError("config must be a ScanConfig")
    check_base(base)
    reader = ByteReader(data)
    if pointer_range is None:
        pointer_range = (1, MAX_ADDRESS + 1) if memory is not None else (max(base, 1), base + reader.size)
    elif not (isinstance(pointer_range, tuple) and len(pointer_range) == 2):
        raise TypeError("pointer_range must be a (start, end) tuple")
    code = _check_ranges(code_ranges)
    cancel = should_cancel if should_cancel is not None else (lambda: False)
    source = _MeteredMemory(memory if memory is not None else FlatMemory(reader.data, base),
                            max(MAX_SCAN_FOLLOWED_BYTES, _FOLLOWED_FACTOR * reader.size), cancel)
    found = _Sink(_RAW_RESULTS_FACTOR * config.max_results, MAX_SCAN_CHARS)
    rejected = max(MAX_SCAN_REJECTED_BYTES, _REJECTED_FACTOR * reader.size)
    work_limited = False

    def budgeted(run: Callable[[_Budget], None]) -> None:
        nonlocal work_limited
        try:
            run(_Budget(rejected, cancel))
        except _WorkLimit:
            work_limited = True  # this pass stops here; what it found is kept

    cancelled = capped = False
    try:
        if config.delphi:
            _scan_delphi(reader, base, config, cancel, found)
        if config.delphi_heap:
            budgeted(lambda budget: _scan_delphi_heap(reader, base, config, cancel, found, budget))
        if config.delphi_rtti:
            _follow(source, lambda: _scan_rtti(reader, base, config, source, cancel, found))
        if config.windows_structs:
            budgeted(lambda budget: _follow(source, lambda: _scan_counted(reader, base, config, source, cancel,
                                                                          pointer_range, found, budget)))
        if config.bstr:
            budgeted(lambda budget: _scan_bstr(reader, base, config, cancel, found, budget))
        if config.std_strings:
            budgeted(lambda budget: _follow(source, lambda: _scan_std(reader, base, config, source, cancel, found,
                                                                      budget)))
        if config.short_strings:
            _scan_short(reader, base, config, cancel, found, code)
        if config.prefixed_chains:
            budgeted(lambda budget: _scan_chains(reader, base, config, cancel, found, budget))
    except _Cancelled:
        cancelled = True
    except _Exhausted:
        capped = True
    truncated = capped or source.limited or work_limited
    if raw:
        return ScanOutcome(tuple(found), truncated, cancelled, capped, source.limited, work_limited)
    results = resolve_overlaps(found)
    capped = capped or len(results) > config.max_results
    return ScanOutcome(tuple(results[:config.max_results]), capped or truncated, cancelled, capped,
                       source.limited, work_limited)


def _follow(source: _MeteredMemory, run: Callable[[], None]) -> None:
    """``run`` a pass that follows pointers through ``source``, unless ``source`` reached its budget; a pass that
    reaches it stops there (what it found is kept), and the passes after it follow no pointers."""
    if source.limited:
        return
    try:
        run()
    except _FollowLimit:
        pass  # source.limited is set


# --------------------------------------------------------------------------- one address


def _cross_width(attempt: Callable[[], RecognizedString], ptrsize: int) -> Callable[[], RecognizedString]:
    def run() -> RecognizedString:
        return _with_details(attempt(), ("pointer_size", 8 * ptrsize))
    return run


def _attempts(reader: ByteReader, offset: int, base: int, config: ScanConfig, memory: Memory,
              min_length: int) -> Iterable[Callable[[], RecognizedString]]:
    p = config.ptrsize
    limit = config.max_string_bytes
    order = config.byteorder
    ansi = config.ansi_encoding
    header = delphi.HEADER_SIZE
    yield lambda: delphi._read_unicode(reader, offset, base, min_length, limit, False, False, order)
    yield lambda: delphi._read_unicode(reader, offset + header, base, min_length, limit, False, False, order)
    yield lambda: delphi._read_ansi(reader, offset, p, ansi, base, min_length, limit, False, False, False, order)
    yield lambda: delphi._read_ansi(reader, offset + header, p, ansi, base, min_length, limit, False, False, True,
                                    order)
    if p == 4:
        yield lambda: delphi._read_ansi(reader, offset + delphi.LEGACY_HEADER_SIZE, p, ansi, base, min_length, limit,
                                        False, False, False, order)
    for legacy, size in ((False, delphi.FPC64_HEADER_SIZE), (True, delphi.FPC64_LEGACY_HEADER_SIZE)):
        for chars in (offset, offset + size):
            yield lambda chars=chars, legacy=legacy: delphi._read_fpc64(  # type: ignore[misc]
                reader, chars, ansi, base, min_length, limit, False, False, legacy, order)
    yield lambda: bstr._read(reader, offset, False, base, min_length, limit, False, True)
    yield lambda: bstr._read(reader, offset, True, base, min_length, limit, False, True)
    counted = min(limit, winstructs.MAX_COUNTED_BYTES)
    strict = not config.relaxed_counted
    for width in (p, 12 - p):
        for kind, encoding, aligned in ((winstructs.KIND_UNICODE, "utf-16-le", True),
                                        (winstructs.KIND_ANSI, ansi, False)):
            def counted_attempt(kind: str = kind, encoding: str = encoding, aligned: bool = aligned,
                                width: int = width) -> RecognizedString:
                return winstructs._read(kind, reader, offset, width, base, memory, encoding, min_length, counted,
                                        False, strict, aligned)
            yield counted_attempt if width == p else _cross_width(counted_attempt, width)
    for char_size in stdstring.CHAR_SIZES:
        std_opts = stdstring._Options(base, memory, "utf-8", min_length, limit, False, char_size, order)
        for layout in stdstring.LAYOUTS:
            yield lambda layout=layout, opts=std_opts: stdstring._read_layout(  # type: ignore[misc]
                reader, offset, p, layout, opts)
    yield lambda: delphi._read_short(reader, offset, config.short_encoding, base, min_length, False)
    orders = ("little", "big") if order == "big" else ("little",)
    for byteorder in orders:
        for width in (1, 2, 4, 8):
            yield lambda width=width, byteorder=byteorder: prefixed._read(  # type: ignore[misc]
                reader, offset, width, "utf-8", byteorder, "bytes", base, min_length, limit, False, False)
        for width in (2, 4):
            wide = "utf-16-be" if byteorder == "big" else "utf-16-le"
            for units in ("bytes", "code_units"):
                yield lambda width=width, byteorder=byteorder, wide=wide, units=units: (  # type: ignore[misc]
                    prefixed._read(reader, offset, width, wide, byteorder, units, base, min_length, limit, False,
                                   False))
    yield lambda: prefixed._read(reader, offset, 0, "utf-8", "little", "bytes", base, min_length, limit, False, False)
    yield lambda: prefixed._read(reader, offset, 0, "utf-16-le", "little", "code_units", base, min_length, limit,
                                 False, False)


def recognize_at(data: BytesLike, offset: int, *, base: int = 0, config: Optional[ScanConfig] = None,
                 memory: Optional[Memory] = None, min_length: int = 1) -> Tuple[RecognizedString, ...]:
    """Every interpretation of the bytes at ``offset``, best first.

    Tried: Delphi and 64-bit Free Pascal strings whose characters or header
    start at ``offset``, BSTRs whose prefix or first character is at
    ``offset``, ``UNICODE_STRING`` / ``ANSI_STRING`` of the configured and of
    the other pointer size, ``std::basic_string`` objects (all layouts, 1-,
    2- and 4-byte characters), a ShortString, UTF-8 strings after an 8-, 16-,
    32- or 64-bit byte count, UTF-16 strings after a 16- or 32-bit byte or
    code-unit count (both byte orders on big-endian targets) and strings
    after a ULEB128 length (.NET ``BinaryWriter``).  Results must have
    ``min_length`` characters and pass the printable-ratio test; they are
    ranked by text quality, then by :data:`PRIORITY`.
    """
    config = config if config is not None else ScanConfig()
    if not isinstance(config, ScanConfig):
        raise TypeError("config must be a ScanConfig")
    check_offset(offset)
    check_base(base)
    check_min_length(min_length)
    reader = ByteReader(data)
    source = memory if memory is not None else FlatMemory(reader.data, base)
    found: List[RecognizedString] = []
    for attempt in _attempts(reader, offset, base, config, source, min_length):
        try:
            result = attempt()
        except ParseError:
            continue
        if result.value and is_plausible_text(result.value, min_length=max(min_length, 1),
                                              min_printable_ratio=config.min_printable_ratio,
                                              max_scripts=config.max_scripts, require_alnum=False):
            found.append(result)
    unique = {}
    for result in found:
        unique.setdefault((result.kind, result.start, result.data_start, result.value), result)
    ranked = sorted(unique.values(),
                    key=lambda r: (-score_text(r.value), _RANK.get(r.kind, len(PRIORITY)), r.start, r.value))
    return tuple(ranked)


# --------------------------------------------------------------------------- one pointer


def _try_read(memory: Memory, address: int, length: int) -> Optional[bytes]:
    if address < 0:
        return None
    try:
        return read_exact(memory, address, length)
    except ParseError:
        return None


def recognize_pointer(memory: Memory, address: int, *, config: Optional[ScanConfig] = None,
                      short_strings: bool = False) -> Optional[RecognizedString]:
    """The string a constant pointer refers to, or ``None``.

    For decompiler string recognition: ``address`` may point at the first
    character of a Delphi AnsiString / UnicodeString literal (with ``fpc``
    also of a 64-bit Free Pascal one) or of a BSTR, or at a
    ``UNICODE_STRING`` / ``ANSI_STRING``; with ``short_strings`` also at a
    Delphi ShortString (which must pass the full plausibility test).  Reads
    are minimal: the 12 bytes before ``address`` and the structure at
    ``address`` first, the characters only for a matching header.
    """
    config = config if config is not None else ScanConfig()
    if not isinstance(config, ScanConfig):
        raise TypeError("config must be a ScanConfig")
    check_int(address, "address")
    check_bool(short_strings, "short_strings")
    if not 0 <= address <= MAX_ADDRESS:
        return None
    header = delphi.HEADER_SIZE
    head = _try_read(memory, address - header, header)
    if head is None:  # too close to the start of readable memory for a Delphi 2009+ header
        header = delphi.LEGACY_HEADER_SIZE
        legacy = _try_read(memory, address - header, header)
        head = None if legacy is None else b"\x00" * 4 + legacy
    found = _pointer_delphi(memory, address, head, header, config) if head is not None else None
    if found is None and config.fpc and config.ptrsize == 8:
        found = _pointer_fpc(memory, address, config)
    if found is None:
        prefix = head[8:12] if head is not None else _try_read(memory, address - 4, 4)
        found = _pointer_bstr(memory, address, prefix, config) if prefix is not None else None
    if found is None:
        found = _pointer_counted(memory, address, config)
    if found is None and short_strings:
        found = _pointer_short(memory, address, config)
    return found


def _pointer_delphi(memory: Memory, address: int, head: bytes, header: int,
                    config: ScanConfig) -> Optional[RecognizedString]:
    codepage, elem, refcount, length = struct.unpack_from(">HHiI" if config.byteorder == "big" else "<HHiI", head, 0)
    if refcount != -1 or not 0 < length <= config.max_string_bytes:
        return None
    unit = 2 if (elem, codepage) == (2, delphi.UNICODE_CODEPAGE) else 1
    window = _try_read(memory, address - header, header + unit * (length + 1))
    if window is None:
        return None
    reader = ByteReader(window)
    start = address - header
    try:
        if unit == 2:
            result = delphi._read_unicode(reader, header, start, 1, config.max_string_bytes, False, True,
                                          config.byteorder)
        else:
            result = delphi._read_ansi(reader, header, config.ptrsize, config.ansi_encoding, start, 1,
                                       config.max_string_bytes, False, True, False, config.byteorder)
    except ParseError:
        return None
    return result if config.plausible(result.value, 1) else None


def _pointer_fpc(memory: Memory, address: int, config: ScanConfig) -> Optional[RecognizedString]:
    header = delphi.FPC64_HEADER_SIZE
    head = _try_read(memory, address - header, header)
    if head is None:
        header = delphi.FPC64_LEGACY_HEADER_SIZE
        head = _try_read(memory, address - header, header)
        if head is None:
            return None
    order = config.byteorder
    if head[-16:-8] != _FPC_LITERAL_REFCOUNT:
        return None
    length = int.from_bytes(head[-8:], order, signed=True)
    if not 0 < length <= config.max_string_bytes:
        return None
    unit = 2 if header == delphi.FPC64_HEADER_SIZE and head[:4] == (
        delphi.UNICODE_CODEPAGE.to_bytes(2, order) + (2).to_bytes(2, order)) else 1
    window = _try_read(memory, address - header, header + unit * (length + 1))
    if window is None:
        return None
    for legacy in ((False, True) if header == delphi.FPC64_HEADER_SIZE else (True,)):
        offset = delphi.FPC64_LEGACY_HEADER_SIZE if legacy else header
        try:
            result = delphi._read_fpc64(ByteReader(window[header - offset:]), offset, config.ansi_encoding,
                                        address - offset, 1, config.max_string_bytes, False, True, legacy, order)
        except ParseError:
            continue
        if config.plausible(result.value, 1):
            return result
    return None


def _pointer_bstr(memory: Memory, address: int, prefix: bytes, config: ScanConfig) -> Optional[RecognizedString]:
    nbytes = int.from_bytes(prefix, "little")
    if not 0 < nbytes <= config.max_string_bytes or nbytes % 2:
        return None
    window = _try_read(memory, address - 4, 4 + nbytes + 2)
    if window is None:
        return None
    try:
        result = bstr._read(ByteReader(window), 0, False, address - 4, 1, config.max_string_bytes, False, True)
    except ParseError:
        return None
    return result if config.plausible(result.value, 1) else None


def _pointer_counted(memory: Memory, address: int, config: ScanConfig,
                     encoding: Optional[str] = None) -> Optional[RecognizedString]:
    block = _try_read(memory, address, winstructs.struct_size(config.ptrsize))
    if block is None:
        return None
    reader = ByteReader(block)
    counted = min(config.max_string_bytes, winstructs.MAX_COUNTED_BYTES)
    for kind, codec, aligned in ((winstructs.KIND_UNICODE, "utf-16-le", True),
                                 (winstructs.KIND_ANSI, encoding or config.ansi_encoding, False)):
        try:
            result = winstructs._read(kind, reader, 0, config.ptrsize, address, memory, codec, 1, counted, False,
                                      not config.relaxed_counted, aligned)
        except ParseError:
            continue
        if config.plausible(result.value, 1):
            return result
    return None


def _pointer_short(memory: Memory, address: int, config: ScanConfig) -> Optional[RecognizedString]:
    first = _try_read(memory, address, 1)
    if first is None or not first[0]:
        return None
    window = _try_read(memory, address, 1 + first[0])
    if window is None:
        return None
    try:
        result = delphi._read_short(ByteReader(window), 0, config.short_encoding, address, 1, False)
    except ParseError:
        return None
    return result if config.plausible(result.value) else None
