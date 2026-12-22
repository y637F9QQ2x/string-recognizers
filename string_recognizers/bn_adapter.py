"""Binary Ninja glue.

This module and ``plugin.py`` are the only places that import
``binaryninja``.  The adapter reads view bytes and MLIL into the core models,
writes results back (comments, data variables, structure types, tags,
metadata) and builds the decompiler :class:`~binaryninja.StringRecognizer`.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import binaryninja as bn

from .core import pe
from .core import scanner as core_scanner
from .core.errors import ParseError
from .core.models import RecognizedString
from .core.reader import MAX_READ_BYTES
from .core.report import (DataDefinition, comment_line, data_definitions, decoded_comment_line, merge_comment,
                          stack_comment_line, strip_comment)
from .core.scanner import (ScanConfig, recognize_at as core_recognize_at, recognize_pointer, resolve_overlaps,
                           result_origin, scan)
from .core.stackstring import MAX_WRITE_BYTES, MAX_WRITES, DecodedString, StackString, StackWrite
from .core.storage import (MAX_ANNOTATIONS, AnnotationIndex, NewerStateError, State, dump_state,
                           load_state as parse_state, merge_annotations_fit, replace_scan_addresses)
from .core.typefilter import pointer_target_accepted

__all__ = [
    "CHUNK_BYTES",
    "LAST_OPS_KEY",
    "LOGGER_NAME",
    "NEWER_STATE_TEXT",
    "STATE_KEY",
    "TAG_TYPE",
    "ApplySummary",
    "ClearSummary",
    "StackCollection",
    "ViewMemory",
    "ViewScan",
    "accepts_type",
    "annotate_decoded",
    "apply_results",
    "apply_stack_strings",
    "apply_stack_strings_many",
    "ask_choice",
    "ask_save_filename",
    "ask_text",
    "ask_text_default",
    "ask_yes_no",
    "clear_annotations",
    "collect_stack_writes",
    "collect_stack_writes_detailed",
    "default_std_compiler",
    "detect_ansi_codepage",
    "detect_free_pascal",
    "function_il",
    "has_stored_state",
    "is_big_endian",
    "is_pe",
    "load_last_ops",
    "load_state",
    "log",
    "make_hlil_recognizer",
    "operand_targets",
    "pointer_at",
    "pointer_size",
    "pointer_string",
    "read_range",
    "recognize_at",
    "save_last_ops",
    "save_state",
    "scan_ranges",
    "scan_view",
    "set_scan_addresses",
    "show_message",
    "show_report",
    "store_scan",
    "stored_state_is_newer",
    "string_table_results",
    "string_tables",
    "string_tables_note",
    "strip_stale_scan_comments",
    "type_fingerprint",
    "ui_enabled",
    "undo_group",
    "unrecorded_text",
    "view_key",
]

LOGGER_NAME = "String Recognizers"
STATE_KEY = "string_recognizers.state"
LAST_OPS_KEY = "string_recognizers.last_ops"
TAG_TYPE = "String Recognizers"
_TAG_ICON = "\U0001F524"  # INPUT SYMBOL FOR LATIN LETTERS
#: Bytes scanned per window; windows overlap so strings crossing a boundary are still found.
CHUNK_BYTES = 4 * 1024 * 1024
_WINDOW_PREFIX = 32
_RECOGNIZE_PREFIXES = (32, 24, 16, 12, 8, 4, 0)
#: Background tasks and commands may update the stored state concurrently.
_STATE_LOCK = threading.RLock()
#: Custom string types registered for the decompiler: (key, name, literal prefix such as ``bstr"..."``).
_CUSTOM_TYPES = (
    ("delphi", "Delphi string", "delphi"),
    ("short", "Delphi ShortString", "short"),
    ("bstr", "BSTR", "bstr"),
    ("us", "UNICODE_STRING", "us"),
    ("ansi", "ANSI_STRING", "ansi"),
)
_KIND_TYPE = {
    "delphi-ansi": "delphi", "delphi-unicode": "delphi", "delphi-short": "short", "bstr": "bstr",
    "unicode-string": "us", "ansi-string": "ansi",
}
_OEM_TYPE_NAMES = frozenset({"OEM_STRING", "_OEM_STRING"})
#: Standard library behind ``std::string`` by platform family (the part of the platform name before "-").
_PLATFORM_COMPILERS = {"windows": "msvc", "linux": "libstdc++", "mac": "libc++", "ios": "libc++",
                       "freebsd": "libc++", "android": "libc++"}
_VIEW_TYPE_COMPILERS = {"PE": "msvc", "COFF": "msvc", "Mach-O": "libc++", "ELF": "libstdc++"}
_ELEMENT_BYTES = {"char": 1, "wchar16": 2, "wchar32": 4, "uint8": 1, "uint16": 2, "uint32": 4, "uint64": 8}
_FPC_SYMBOLS = ("FPC_INITIALIZEUNITS", "fpc_initializeunits", "FPC_LIBMAIN", "fpc_ansistr_assign",
                "FPC_ANSISTR_ASSIGN", "fpc_do_exit", "FPC_DO_EXIT")
_FPC_VERSION_PREFIXES = (b"FPC 2.", b"FPC 3.", b"FPC 4.")
_MAX_FPC_PROBES = 64
#: Long annotation loops poll their ``cancelled`` callback every this many items.
_CANCEL_POLL = 256
NEWER_STATE_TEXT = ("The String Recognizers state stored in this database was written by a newer version of the "
                    "plugin, so this version leaves it unchanged. Update String Recognizers to annotate this "
                    "database or to clear its annotations.")


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}.get(
        level, bn.log_info)
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:
        return False


def show_message(title: str, text: str, error: bool = False) -> None:
    icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def ask_yes_no(title: str, text: str) -> bool:
    """True when the user answers Yes (always False without a UI)."""
    if not ui_enabled():
        return False
    answer = bn.show_message_box(title, text, bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
    return answer == bn.MessageBoxButtonResult.YesButton


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    if ui_enabled():
        bv.show_markdown_report(title, markdown, plaintext)
    else:
        log("info", plaintext)


def _text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def ask_text(prompt: str, title: str) -> Optional[str]:
    """Text from ``get_text_line_input`` (which returns bytes in the real API), or ``None`` when cancelled."""
    return _text(bn.get_text_line_input(prompt, title))


def ask_text_default(prompt: str, title: str, default: str = "", help_text: str = "") -> Optional[str]:
    """A one-line text form prefilled with ``default`` (``help_text`` above it); ``None`` when cancelled."""
    entry = bn.TextLineField(prompt, default)
    fields: List[Any] = [bn.LabelField(help_text)] if help_text else []
    if not bn.get_form_input(fields + [entry], title):
        return None
    return _text(entry.result)


def ask_choice(prompt: str, title: str, choices: Sequence[str]) -> Optional[int]:
    """Index of the chosen entry of ``choices``, or ``None`` when cancelled.

    Binary Ninja encodes each choice as Latin-1 ('charmap') and fails on any
    other character, and its core reads the bytes as UTF-8, so every label is
    passed as ASCII: other characters become Python backslash escapes.
    """
    labels = [str(choice).encode("ascii", "backslashreplace").decode("ascii") for choice in choices]
    index = bn.get_choice_input(prompt, title, labels)
    if index is None or isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(choices):
        return None
    return index


def ask_save_filename(prompt: str, ext: str, default_name: str) -> Optional[str]:
    name = _text(bn.get_save_filename_input(prompt, ext, default_name))
    return name if name else None


def view_key(bv: Any) -> Tuple[Any, ...]:
    """Identity of a view that survives re-created Python wrappers of the same core object."""
    file = getattr(bv, "file", None)
    return (getattr(file, "session_id", None), str(getattr(file, "filename", "")), str(getattr(bv, "view_type", "")),
            getattr(bv, "start", None))


# --------------------------------------------------------------------------- view geometry


class ViewMemory:
    """:class:`~.core.reader.Memory` over a BinaryView; unreadable addresses read as empty."""

    __slots__ = ("bv",)

    def __init__(self, bv: Any) -> None:
        self.bv = bv

    def read(self, address: int, length: int) -> bytes:
        if length <= 0 or address < 0:
            return b""
        try:
            data = self.bv.read(address, min(length, MAX_READ_BYTES))
        except Exception:
            return b""
        return bytes(data) if isinstance(data, (bytes, bytearray)) else b""


def pointer_size(bv: Any) -> int:
    size = getattr(bv, "address_size", 8)
    return 4 if size == 4 else 8


def is_big_endian(bv: Any) -> bool:
    try:
        return bv.endianness == bn.Endianness.BigEndian
    except Exception:
        return False


def is_pe(bv: Any) -> bool:
    """True for views whose start holds mapped PE headers."""
    try:
        return pe.is_pe_image(ViewMemory(bv), int(bv.start))
    except Exception:
        return False


def detect_ansi_codepage(bv: Any) -> Optional[int]:
    """The ANSI code page a PE view's resources imply (version info, data-entry code pages, languages)."""
    try:
        return pe.detect_ansi_codepage(ViewMemory(bv), int(bv.start))
    except Exception as exc:
        log("debug", f"code page detection failed: {exc}")
        return None


def detect_free_pascal(bv: Any) -> bool:
    """True when the view has Free Pascal RTL symbols or the ``FPC x.y.z`` version string."""
    for name in _FPC_SYMBOLS:
        try:
            if bv.get_symbols_by_name(name):
                return True
        except Exception:
            break
    try:
        address = bv.find_next_data(bv.start, b"FPC ")
        for _ in range(_MAX_FPC_PROBES):
            if address is None:
                return False
            if any(ViewMemory(bv).read(address, 6) == prefix for prefix in _FPC_VERSION_PREFIXES):
                return True
            address = bv.find_next_data(address + 1, b"FPC ")
    except Exception as exc:
        log("debug", f"Free Pascal detection failed: {exc}")
    return False


def default_std_compiler(bv: Any) -> str:
    """``std::string`` layout to expect: from the platform name, else from the view type."""
    platform = getattr(bv, "platform", None)
    family = str(getattr(platform, "name", "") or "").lower().split("-", 1)[0]  # "windows-x86_64" -> "windows"
    compiler = _PLATFORM_COMPILERS.get(family)
    if compiler is not None:
        return compiler
    view_type = str(getattr(bv, "view_type", "") or "")
    return _VIEW_TYPE_COMPILERS.get(view_type, "msvc")


def scan_ranges(bv: Any, include_code: bool = True) -> List[Tuple[int, int]]:
    """Readable segments (without executable ones unless ``include_code``), merged and sorted."""
    spans: List[Tuple[int, int]] = []
    segments = list(getattr(bv, "segments", None) or [])
    if not segments:
        if bv.end > bv.start:
            spans.append((bv.start, bv.end))
    for segment in segments:
        if not segment.readable or (segment.executable and not include_code) or segment.end <= segment.start:
            continue
        spans.append((segment.start, segment.end))
    spans.sort()
    merged: List[Tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def code_ranges(bv: Any) -> List[Tuple[int, int]]:
    """Executable segments of the view, sorted (empty when the view has no segment list or it fails)."""
    try:
        segments = list(getattr(bv, "segments", None) or [])
        return sorted((int(s.start), int(s.end)) for s in segments
                      if getattr(s, "executable", False) and s.end > s.start)
    except Exception as exc:
        log("debug", f"executable segments could not be read: {exc}")
        return []


#: Why a scan was capped (:attr:`ViewScan.cap_reason`), as the scan report words it.
CAP_REASONS = {
    "results": "more results than the maximum",
    "kept": "more than twice the maximum results kept across windows",
    "chars": f"more than {core_scanner.MAX_SCAN_CHARS >> 20} Mi characters of text",
    "candidates": (f"a window collected more than {core_scanner._RAW_RESULTS_FACTOR} times the maximum candidates "
                   f"or {core_scanner.MAX_SCAN_CHARS >> 20} Mi characters of text"),
}


@dataclass
class ViewScan:
    results: List[RecognizedString]
    scanned: int
    total: int
    limited: bool = False  # stopped at max_bytes
    capped: bool = False  # more results than config.max_results; the rest were dropped
    cancelled: bool = False
    # A window reached its budget for reads behind pointers and followed no more of them (the other passes ran).
    follow_limited: bool = False
    # A window's UNICODE_STRING / ANSI_STRING, BSTR or chain pass reached its budget for text it rejected and
    # stopped (the other passes ran).
    work_limited: bool = False
    # Which limit capped the scan first (a CAP_REASONS key; "" when not capped).
    cap_reason: str = ""
    # Strings found before the results were cut to config.max_results (at least this many exist).
    found_count: int = 0

    @property
    def truncated(self) -> bool:
        return self.limited or self.capped or self.follow_limited or self.work_limited


def _read_window(memory: ViewMemory, address: int, length: int) -> bytes:
    """``length`` bytes at ``address`` in reads of at most ``MAX_READ_BYTES`` (fewer where the view ends)."""
    pieces: List[bytes] = []
    while length > 0:
        want = min(length, MAX_READ_BYTES)
        piece = memory.read(address, want)
        pieces.append(piece)
        if len(piece) < want:
            break
        address += want
        length -= want
    return b"".join(pieces)


def scan_view(bv: Any, config: ScanConfig, ranges: Sequence[Tuple[int, int]], *, max_bytes: int,
              progress: Optional[Callable[[int, int], None]] = None,
              cancelled: Optional[Callable[[], bool]] = None, chunk: int = CHUNK_BYTES) -> ViewScan:
    """Scan ``ranges`` of the view window by window (at most ``max_bytes`` in total).

    The scan stops (``capped``) once it kept more than twice ``max_results``
    results or more than ``scanner.MAX_SCAN_CHARS`` characters of text.  A
    window that reaches its budget for reads behind pointers stops following
    them, runs its other passes and sets ``follow_limited``; one whose
    ``UNICODE_STRING`` / ``ANSI_STRING``, BSTR or chain pass reaches its
    budget for rejected text sets ``work_limited``.

    Each window keeps the candidates found through structures in its own
    part of the view and resolves their overlaps together with the results
    already kept that reach into it, so a candidate of the 32-byte prefix
    (which belongs to the window before) cannot suppress one of its own.
    """
    memory = ViewMemory(bv)
    is_cancelled = cancelled if cancelled is not None else (lambda: False)
    total = sum(end - start for start, end in ranges)
    try:
        bounds = (max(int(bv.start), 1), int(bv.end))
    except Exception:
        bounds = None
    found: List[RecognizedString] = []
    code = tuple(code_ranges(bv))
    chars = 0
    done = 0
    limited = capped = full = followed = worked = False
    reason = ""
    for start, end in ranges:
        pos = start
        while pos < end:
            if is_cancelled():
                kept_all = resolve_overlaps(found)
                return ViewScan(kept_all, done, total, limited, capped, True, followed, worked, reason, len(kept_all))
            if done >= max_bytes:
                limited = True
                break
            keep_end = min(end, pos + chunk, pos + (max_bytes - done))
            window_start = max(start, pos - _WINDOW_PREFIX)
            window_end = min(end, keep_end + config.max_string_bytes + _WINDOW_PREFIX)
            data = _read_window(memory, window_start, window_end - window_start)
            outcome = scan(data, base=window_start, config=config, memory=memory, should_cancel=is_cancelled,
                           pointer_range=bounds, raw=True,
                           code_ranges=tuple(r for r in code if r[0] < window_end and r[1] > window_start))
            # A candidate belongs to the window that holds the structure it was found through.
            own = [r for r in outcome.results if pos <= result_origin(r) < keep_end]
            mine = {id(r) for r in own}
            carried = [r for r in found if max(r.end, r.start + 1) > window_start]
            kept = [r for r in resolve_overlaps(carried + own) if id(r) in mine]
            found.extend(kept)
            chars += sum(len(r.value) for r in kept)
            if not reason:
                reason = "candidates" if outcome.capped else "results" if len(kept) > config.max_results else ""
            capped = capped or outcome.capped or len(kept) > config.max_results
            followed = followed or outcome.follow_limited
            worked = worked or outcome.work_limited
            done += keep_end - pos
            if progress is not None:
                progress(done, total)
            if outcome.cancelled:
                kept_all = resolve_overlaps(found)
                return ViewScan(kept_all, done, total, limited, capped, True, followed, worked, reason, len(kept_all))
            pos = keep_end
            if len(found) > 2 * config.max_results or chars > core_scanner.MAX_SCAN_CHARS:
                reason = reason or ("kept" if len(found) > 2 * config.max_results else "chars")
                capped = full = True
                break
        if limited or full:
            break
    results = resolve_overlaps(found)
    found_count = len(results)
    if len(results) > config.max_results:
        results = results[:config.max_results]
        capped = True
        reason = reason or "results"
    return ViewScan(results, done, total, limited, capped, False, followed, worked, reason, found_count)


def cap_text(scan: ViewScan, max_results: int, found: int = 0) -> str:
    """The scan report's ``Results`` line for a capped scan: the cap, the limit that stopped it and the count.

    ``found`` is a count of strings found that may exceed :attr:`ViewScan.found_count` (string tables added).
    """
    text = f"capped at {max_results}; later strings were dropped"
    reason = CAP_REASONS.get(scan.cap_reason)
    if reason:
        text += f" (stopped by: {reason})"
    count = max(scan.found_count, found, len(scan.results))
    return text + f"; at least {count} strings were found"


def string_table_results(bv: Any, config: ScanConfig) -> List[RecognizedString]:
    """The strings of a PE view's ``RT_STRING`` resources (empty for other views)."""
    try:
        return pe.string_table_strings(ViewMemory(bv), int(bv.start), min_length=1,
                                       min_printable_ratio=config.min_printable_ratio)
    except Exception as exc:
        log("debug", f"string tables could not be read: {exc}")
        return []


def string_tables(bv: Any, config: ScanConfig) -> pe.StringTables:
    """The strings of a PE view's ``RT_STRING`` resources, with the blocks a cap left unread (empty for other
    views)."""
    try:
        return pe.string_tables(ViewMemory(bv), int(bv.start), min_length=1,
                                min_printable_ratio=config.min_printable_ratio)
    except Exception as exc:
        log("debug", f"string tables could not be read: {exc}")
        return pe.StringTables(())


def string_tables_note(tables: pe.StringTables) -> str:
    """What a scan report says about string table data that a cap left unread ("" when nothing was left out)."""
    parts = []
    if tables.skipped:
        parts.append(f"at least {tables.skipped} RT_STRING blocks were not read (a block larger than "
                     f"{pe.MAX_RESOURCE_BYTES >> 20} MiB, or past {pe._MAX_STRING_TABLE_BYTES >> 20} MiB of string "
                     "table data per image), so their strings are missing")
    if tables.walk_limited:
        parts.append(f"the resource directory walk stopped at its cap ({pe.MAX_RESOURCES} resources), so later "
                     "string tables were not examined")
    return "; ".join(parts)


def recognize_at(bv: Any, address: int, config: ScanConfig) -> Tuple[RecognizedString, ...]:
    """Every string interpretation of the bytes at ``address`` (best first)."""
    memory = ViewMemory(bv)
    window = config.max_string_bytes + 64
    for prefix in _RECOGNIZE_PREFIXES:
        lo = address - prefix
        if lo < 0:
            continue
        data = memory.read(lo, prefix + window)
        if len(data) > prefix:
            return core_recognize_at(data, prefix, base=lo, config=config, memory=memory)
    return ()


def pointer_string(bv: Any, value: int, config: ScanConfig, short_strings: bool = False) -> Optional[RecognizedString]:
    return recognize_pointer(ViewMemory(bv), value, config=config, short_strings=short_strings)


def pointer_at(bv: Any, address: int) -> Optional[int]:
    """The pointer-sized value stored at ``address`` when it points into a readable segment, else ``None``."""
    size = pointer_size(bv)
    raw = ViewMemory(bv).read(address, size)
    if len(raw) != size:
        return None
    value = int.from_bytes(raw, "big" if is_big_endian(bv) else "little")
    try:
        segment = bv.get_segment_at(value)
    except Exception:
        return None
    return value if value and segment is not None and segment.readable else None


def read_range(bv: Any, start: int, length: int, limit: int) -> bytes:
    return ViewMemory(bv).read(start, min(length, limit))


def operand_targets(bv: Any, address: int) -> List[int]:
    """Constants and pointers the instruction at ``address`` references (empty outside functions)."""
    targets: List[int] = []
    try:
        functions = bv.get_functions_containing(address) or []
    except Exception:
        return targets
    for func in functions:
        try:
            references = func.get_constants_referenced_by(address)
        except Exception:
            continue
        mask = (1 << (8 * pointer_size(bv))) - 1
        for reference in references:
            value = getattr(reference, "value", None)
            if not isinstance(value, int) or isinstance(value, bool):
                continue
            value &= mask  # BNConstantReference.value is a signed c_longlong: high-half addresses arrive negative
            if value and value not in targets:
                targets.append(value)
    return targets


# --------------------------------------------------------------------------- stack writes (MLIL)


@dataclass
class StackCollection:
    writes: List[StackWrite] = field(default_factory=list)
    skipped: int = 0  # IL instructions that could not be interpreted
    writable_loads: int = 0  # loads from writable memory (not constants) that were ignored
    capped: bool = False
    cancelled: bool = False


def _stack_offset(var: Any) -> Optional[int]:
    if var is None or getattr(var, "source_type", None) != bn.VariableSourceType.StackVariableSourceType:
        return None
    storage = getattr(var, "storage", None)
    return storage if isinstance(storage, int) else None


def _frame_offset(expr: Any) -> Optional[int]:
    """The stack frame offset MLIL data flow knows ``expr`` holds (``rax = &var_30``), if any."""
    for attribute in ("value", "possible_values"):
        try:
            known = getattr(expr, attribute, None)
        except Exception:
            continue
        if getattr(known, "type", None) == bn.RegisterValueType.StackFrameOffset:
            offset = getattr(known, "value", None)
            if isinstance(offset, int) and not isinstance(offset, bool):
                return offset
    return None


def _address_of_stack(expr: Any, ops: Any) -> Optional[int]:
    operation = getattr(expr, "operation", None)
    if operation == ops.MLIL_ADDRESS_OF:
        return _stack_offset(expr.src)
    if operation == ops.MLIL_ADDRESS_OF_FIELD:
        base = _stack_offset(expr.src)
        return None if base is None else base + expr.offset
    if operation == ops.MLIL_ADD:
        for pointer, constant in ((expr.left, expr.right), (expr.right, expr.left)):
            if getattr(constant, "operation", None) in (ops.MLIL_CONST, ops.MLIL_CONST_PTR):
                base = _address_of_stack(pointer, ops)
                if base is not None:
                    return base + constant.constant
    return _frame_offset(expr)


def _destination(instr: Any, ops: Any) -> Optional[int]:
    operation = instr.operation
    if operation == ops.MLIL_SET_VAR:
        return _stack_offset(instr.dest)
    if operation == ops.MLIL_SET_VAR_FIELD:
        base = _stack_offset(instr.dest)
        return None if base is None else base + instr.offset
    if operation == ops.MLIL_STORE:
        return _address_of_stack(instr.dest, ops)
    if operation == getattr(ops, "MLIL_STORE_STRUCT", None):
        base = _address_of_stack(instr.dest, ops)
        return None if base is None else base + instr.offset
    return None


class _WritableLoad(Exception):
    """A load from writable memory: its value can change at run time, so it is not a constant."""


def _source_bytes(bv: Any, instr: Any, ops: Any, size: int, byteorder: str) -> Optional[bytes]:
    src = instr.src
    operation = getattr(src, "operation", None)
    if operation in (ops.MLIL_CONST, ops.MLIL_CONST_PTR):
        value = src.constant
    elif operation == getattr(ops, "MLIL_CONST_DATA", None):
        data = bytes(src.constant_data.data)
        return data[:size] if len(data) >= size else None
    elif operation == ops.MLIL_LOAD and getattr(src.src, "operation", None) in (ops.MLIL_CONST_PTR, ops.MLIL_CONST):
        address = src.src.constant
        segment = bv.get_segment_at(address)
        if segment is not None and segment.writable:
            raise _WritableLoad
        data = ViewMemory(bv).read(address, size)
        return data if len(data) == size else None
    else:
        possible = getattr(src, "value", None)
        if getattr(possible, "type", None) not in (bn.RegisterValueType.ConstantValue,
                                                   bn.RegisterValueType.ConstantPointerValue):
            return None
        value = possible.value
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    return (value & ((1 << (8 * size)) - 1)).to_bytes(size, byteorder)


def function_il(func: Any) -> Tuple[Any, str]:
    """``(MLIL, "")``, or ``(None, reason)`` when the function has no usable MLIL."""
    try:
        if getattr(func, "analysis_skipped", False):
            return None, "analysis was skipped for this function (it is too large or excluded by a setting)"
    except Exception:
        pass
    try:
        il = func.mlil
    except Exception as exc:
        return None, f"MLIL could not be generated ({exc})"
    if il is None:
        return None, "MLIL is not available for this function"
    return il, ""


def collect_stack_writes(bv: Any, func: Any) -> List[StackWrite]:
    """Constant writes into the function's stack frame, in MLIL instruction order."""
    return collect_stack_writes_detailed(bv, func).writes


def collect_stack_writes_detailed(bv: Any, func: Any, *, il: Any = None,
                                  cancelled: Optional[Callable[[], bool]] = None) -> StackCollection:
    """:func:`collect_stack_writes` with the counts of what was skipped; ``cancelled`` is polled."""
    outcome = StackCollection()
    if il is None:
        il, _reason = function_il(func)
        if il is None:
            return outcome
    ops = bn.MediumLevelILOperation
    byteorder = "big" if is_big_endian(bv) else "little"
    for count, instr in enumerate(il.instructions):
        if cancelled is not None and count % 256 == 0 and cancelled():
            outcome.cancelled = True
            break
        try:
            offset = _destination(instr, ops)
            if offset is None:
                continue
            size = instr.size
            if not isinstance(size, int) or not 1 <= size <= MAX_WRITE_BYTES:
                continue
            data = _source_bytes(bv, instr, ops, size, byteorder)
            if data is None:
                continue
            outcome.writes.append(StackWrite(offset, data, instr.address))
        except _WritableLoad:
            outcome.writable_loads += 1
            continue
        except Exception:  # an unexpected IL shape must not abort the whole function
            outcome.skipped += 1
            continue
        if len(outcome.writes) >= MAX_WRITES:
            outcome.capped = True
            log("warn", f"{func.name}: stopped after {MAX_WRITES} stack writes")
            break
    if outcome.skipped:
        log("debug", f"{func.name}: skipped {outcome.skipped} MLIL instructions that could not be interpreted")
    if outcome.writable_loads:
        log("debug", f"{func.name}: ignored {outcome.writable_loads} loads from writable memory (not constants)")
    return outcome


# --------------------------------------------------------------------------- annotations and state


@dataclass
class ApplySummary:
    comments: int = 0
    data_vars: int = 0  # data variables defined (arrays, integers and structures)
    structures: int = 0  # of which typed as structures
    skipped_data_vars: int = 0  # not defined: inside a function, over user data, or no type available
    tags: int = 0
    errors: int = 0
    unrecorded: int = 0  # annotations made but left out of the full annotation index
    cancelled: bool = False  # stopped early; what was done is recorded
    addresses: List[int] = field(default_factory=list)
    defined: List[Tuple[int, str]] = field(default_factory=list)
    types: List[Tuple[str, str]] = field(default_factory=list)  # (name, fingerprint) of structure types defined


@dataclass
class ClearSummary:
    comments: int = 0
    data_vars: int = 0
    kept_data_vars: int = 0  # changed since the plugin defined them, so left alone
    tags: int = 0
    types: int = 0  # structure types removed
    types_in_use: List[str] = field(default_factory=list)  # kept: something else still uses them
    types_changed: List[str] = field(default_factory=list)  # kept: changed since the plugin defined them
    types_failed: List[str] = field(default_factory=list)  # kept: Binary Ninja refused to remove them
    incomplete: bool = False  # the index missed annotations, so some were not removed
    cancelled: bool = False  # stopped early; what was not removed yet stays recorded


def undo_group(bv: Any) -> Any:
    """One undo step for the changes made inside the ``with`` block (a no-op without the API)."""
    transaction = getattr(bv, "undoable_transaction", None)
    return transaction() if transaction is not None else contextlib.nullcontext()


def _maybe_undo_group(bv: Any, transaction: bool) -> Any:
    return undo_group(bv) if transaction else contextlib.nullcontext()


def _poll(cancelled: Optional[Callable[[], bool]], count: int) -> bool:
    """True when ``cancelled`` (polled every :data:`_CANCEL_POLL` items) asks to stop."""
    return cancelled is not None and count % _CANCEL_POLL == 0 and bool(cancelled())


def _definition_bytes(definition: DataDefinition) -> int:
    if definition.element == "struct":
        return max(definition.size, 1)
    return _ELEMENT_BYTES.get(definition.element, 1) * max(definition.count, 1)


def type_fingerprint(type_obj: Any) -> str:
    """A short digest of a type's class, width and members, to tell later whether someone changed it."""
    parts = [str(getattr(type_obj, "type_class", "")), str(getattr(type_obj, "width", ""))]
    try:
        members = list(getattr(type_obj, "members", None) or ())
    except Exception:
        members = []
    if members:
        parts.extend(f"{getattr(m, 'offset', '')}:{getattr(m, 'name', '')}:{getattr(m, 'type', '')}" for m in members)
    else:
        parts.append(str(type_obj))
    return hashlib.sha256("\n".join(parts).encode("utf-8", "replace")).hexdigest()[:32]


def _struct_type(bv: Any, definition: DataDefinition, cache: Dict[str, Any],
                 defined: Optional[List[Tuple[str, str]]] = None) -> Any:
    """A named type reference to ``definition.type_name``, defining or importing the type when needed.

    Types defined here (not found in the view or its type libraries) are
    appended to ``defined`` as ``(name, fingerprint)``.
    """
    name = definition.type_name
    if name in cache:
        return cache[name]
    result = None
    try:
        existing = bv.get_type_by_name(name)
        if existing is None:
            try:
                bv.import_library_type(name)
            except Exception:
                pass
            existing = bv.get_type_by_name(name)
        if existing is None:
            # parse_type_string reads one type: the declaration without its closing ';'
            bv.define_user_type(name, definition.declaration.rstrip().rstrip(";"))
            existing = bv.get_type_by_name(name)
            if existing is not None and defined is not None:
                defined.append((name, type_fingerprint(existing)))
        width = getattr(existing, "width", None)
        if existing is not None and (not width or width == definition.size):
            result = bn.Type.named_type_from_registered_type(bv, name)
        elif existing is not None:
            log("debug", f"type {name} is {width} bytes, not {definition.size}; not applied")
    except Exception as exc:
        log("debug", f"type {name} could not be defined: {exc}")
    cache[name] = result
    return result


def _bn_type(definition: DataDefinition, bv: Any = None, cache: Optional[Dict[str, Any]] = None,
             defined: Optional[List[Tuple[str, str]]] = None) -> Any:
    element = definition.element
    if element == "struct":
        return None if bv is None else _struct_type(bv, definition, cache if cache is not None else {}, defined)
    if element == "char":
        base = bn.Type.char()
    elif element == "wchar16":
        base = bn.Type.wide_char(2)
    elif element == "wchar32":
        base = bn.Type.wide_char(4)
    else:
        base = bn.Type.int(int(element[4:]) // 8, False)
        if definition.count == 1:
            return base
    return bn.Type.array(base, definition.count)


def _can_define(bv: Any, definition: DataDefinition) -> bool:
    last = definition.address + _definition_bytes(definition) - 1
    if bv.get_functions_containing(definition.address) or bv.get_functions_containing(last):
        return False
    existing = bv.get_data_var_at(definition.address)
    return existing is None or bool(getattr(existing, "auto_discovered", False))


def _read_state(bv: Any, quiet: bool = False) -> Tuple[State, bool]:
    """``(stored state, written by a newer version)``; an absent, unreadable or newer state reads as empty."""
    try:
        raw = bv.query_metadata(STATE_KEY)
    except KeyError:
        return State(), False
    except Exception as exc:
        if not quiet:
            log("warn", f"could not read stored state: {exc}")
        return State(), False
    if not isinstance(raw, str):
        if not quiet:
            log("warn", "ignoring stored state of unexpected type")
        return State(), False
    try:
        return parse_state(raw), False
    except NewerStateError as exc:
        if not quiet:
            log("warn", f"the stored state was written by a newer String Recognizers and is not used: {exc}")
        return State(), True
    except ParseError as exc:
        if not quiet:
            log("warn", f"ignoring corrupt stored state: {exc}")
        return State(), False


def has_stored_state(bv: Any) -> bool:
    """Whether the database holds a stored state document; it is not parsed (parsing is the costly part)."""
    try:
        return isinstance(bv.query_metadata(STATE_KEY), str)
    except Exception:
        return False


def load_state(bv: Any) -> State:
    """The stored plugin state, or an empty one when absent, unreadable or written by a newer version."""
    return _read_state(bv)[0]


def stored_state_is_newer(bv: Any) -> bool:
    """True when a newer version of the plugin wrote this database's state (this version must not change it)."""
    return _read_state(bv, quiet=True)[1]


def _load_for_update(bv: Any) -> State:
    """The stored state, to change and save again; raises ParseError when a newer version wrote it."""
    state, newer = _read_state(bv)
    if newer:
        raise ParseError(NEWER_STATE_TEXT)
    return state


def _write_state(bv: Any, state: State) -> None:
    bv.store_metadata(STATE_KEY, dump_state(state))


def save_state(bv: Any, state: State) -> None:
    """Store ``state`` (at most ``MAX_DOCUMENT_CHARS`` characters; results that do not fit are left out).

    Raises ParseError instead of overwriting a state a newer version of the plugin wrote.
    """
    if stored_state_is_newer(bv):
        raise ParseError(NEWER_STATE_TEXT)
    _write_state(bv, state)


def load_last_ops(bv: Any) -> str:
    """The decode operations entered last in this database ("" when none)."""
    try:
        value = bv.query_metadata(LAST_OPS_KEY)
    except Exception:
        return ""
    return value[:4096] if isinstance(value, str) else ""


def save_last_ops(bv: Any, text: str) -> None:
    try:
        bv.store_metadata(LAST_OPS_KEY, text[:4096])
    except Exception as exc:
        log("debug", f"could not remember the operations: {exc}")


def unrecorded_text(count: int) -> str:
    """What to tell the user when ``count`` annotations did not fit in the annotation index."""
    return (f"The annotation index of this database is full (at most {MAX_ANNOTATIONS} entries), so {count} "
            "annotations were made but not recorded. 'Clear Annotations...' cannot remove those; remove them by "
            "hand or undo the command.")


def _remember(bv: Any, data: Sequence[int] = (), function: Sequence[Tuple[int, int]] = (),
              data_vars: Sequence[Tuple[int, str]] = (), tags: Sequence[int] = (),
              types: Sequence[Tuple[str, str]] = (), notify: bool = True) -> int:
    """Record annotations in the index; returns how many did not fit (logged, and shown when ``notify``).

    A state a newer version of the plugin wrote is left unchanged (logged and shown; nothing counts as dropped).
    """
    with _STATE_LOCK:
        try:
            state = _load_for_update(bv)
        except ParseError:
            state = None
        if state is not None:
            annotations, dropped = merge_annotations_fit(state.annotations, data, function, data_vars, tags, types)
            _write_state(bv, dataclasses.replace(state, annotations=annotations))
    if state is None:
        log("warn", NEWER_STATE_TEXT)
        if ui_enabled():
            show_message(LOGGER_NAME, NEWER_STATE_TEXT)
        return 0
    if dropped:
        text = unrecorded_text(dropped)
        log("warn", text)
        if notify and ui_enabled():
            show_message(LOGGER_NAME, text)
    return dropped


def store_scan(bv: Any, results: Sequence[RecognizedString], info: Sequence[Tuple[str, str]],
               truncated: bool) -> None:
    """Replace the stored scan result; the annotation index is kept (ParseError for a newer state)."""
    with _STATE_LOCK:
        state = _load_for_update(bv)
        _write_state(bv, State(tuple(results), state.annotations, tuple(info), truncated))


def set_scan_addresses(bv: Any, addresses: Iterable[int], keep_previous: bool = False) -> None:
    """Record which commented addresses the last annotating scan produced.

    ``keep_previous`` adds them to the recorded ones instead (when the
    annotated results are only part of a scan, the rest still counts).
    Raises ParseError for a state a newer version wrote.
    """
    with _STATE_LOCK:
        state = _load_for_update(bv)
        scan = set(addresses) | (set(state.annotations.scan) if keep_previous else set())
        _write_state(bv, dataclasses.replace(state, annotations=replace_scan_addresses(state.annotations, scan)))


def strip_stale_scan_comments(bv: Any, keep: Iterable[int], *, transaction: bool = True) -> int:
    """Remove the plugin's lines at addresses the last scan commented but ``keep`` does not contain.

    The stored state is only read, so the state lock is not held while the
    comments change.  ``transaction=False`` leaves the undo step to the caller.
    """
    keep_set = set(keep)
    removed = 0
    with _STATE_LOCK:
        state = load_state(bv)
    with _maybe_undo_group(bv, transaction):
        for address in state.annotations.scan:
            if address in keep_set:
                continue
            try:
                existing = bv.get_comment_at(address)
                stripped = strip_comment(existing)
                if stripped != existing:
                    bv.set_comment_at(address, stripped)
                    removed += 1
            except Exception as exc:
                log("debug", f"comment at {address:#x} could not be cleaned: {exc}")
    return removed


def _ensure_tag_type(bv: Any) -> bool:
    try:
        if bv.get_tag_type(TAG_TYPE) is None:
            bv.create_tag_type(TAG_TYPE, _TAG_ICON)
        return True
    except Exception as exc:
        log("debug", f"tag type could not be created: {exc}")
        return False


def apply_results(bv: Any, results: Sequence[RecognizedString], *, comments: bool = True,
                  define_types: bool = True, structures: bool = False, tags: bool = False,
                  ptrsize: Optional[int] = None, transaction: bool = True,
                  cancelled: Optional[Callable[[], bool]] = None) -> ApplySummary:
    """Comment every result at its anchor, define data variables and tag the anchors (in one undo step).

    ``structures`` also types the structures (Delphi headers, ``UNICODE_STRING``
    / ``ANSI_STRING``, ``std::string`` objects) when ``define_types`` is set.
    Annotations that do not fit in the annotation index are counted in
    ``unrecorded`` (the caller tells the user).  ``transaction=False`` leaves
    the undo step to the caller.  ``cancelled`` is polled every
    :data:`_CANCEL_POLL` items; when it returns true the work stops,
    ``summary.cancelled`` is set and what was done is recorded.
    """
    summary = ApplySummary()
    lines: Dict[int, List[str]] = {}
    for result in results:
        lines.setdefault(result.anchor, []).append(comment_line(result))
    p = ptrsize if ptrsize is not None else pointer_size(bv)
    memory = ViewMemory(bv)
    cache: Dict[str, Any] = {}
    tagged: List[int] = []
    with _maybe_undo_group(bv, transaction):
        if comments:
            for count, address in enumerate(sorted(lines)):
                if _poll(cancelled, count):
                    summary.cancelled = True
                    break
                try:
                    existing = bv.get_comment_at(address)
                    merged = merge_comment(existing, lines[address])
                    if merged != existing:
                        bv.set_comment_at(address, merged)
                        summary.comments += 1
                    summary.addresses.append(address)
                except Exception as exc:
                    summary.errors += 1
                    log("debug", f"comment at {address:#x} failed: {exc}")
        if define_types and not summary.cancelled:
            for count, result in enumerate(results):
                if _poll(cancelled, count):
                    summary.cancelled = True
                    break
                for definition in data_definitions(result, ptrsize=p if structures else None, memory=memory):
                    try:
                        if not _can_define(bv, definition):
                            summary.skipped_data_vars += 1
                            continue
                        var_type = _bn_type(definition, bv, cache, summary.types)
                        if var_type is None:
                            summary.skipped_data_vars += 1
                            continue
                        var = bv.define_user_data_var(definition.address, var_type)
                        summary.data_vars += 1
                        summary.structures += definition.element == "struct"
                        defined_type = getattr(var, "type", None) if var is not None else None
                        summary.defined.append((definition.address, str(var_type if defined_type is None
                                                                          else defined_type)))
                    except Exception as exc:
                        summary.errors += 1
                        log("debug", f"data variable at {definition.address:#x} failed: {exc}")
        if tags and lines and not summary.cancelled and _ensure_tag_type(bv):
            for count, address in enumerate(sorted(lines)):
                if _poll(cancelled, count):
                    summary.cancelled = True
                    break
                try:
                    bv.add_tag(address, TAG_TYPE, lines[address][0][len("[SR] "):], True)
                    tagged.append(address)
                except Exception as exc:
                    summary.errors += 1
                    log("debug", f"tag at {address:#x} failed: {exc}")
            summary.tags = len(tagged)
    if summary.addresses or summary.defined or tagged or summary.types:
        summary.unrecorded = _remember(bv, data=summary.addresses, data_vars=summary.defined, tags=tagged,
                                       types=summary.types, notify=False)
    return summary


def apply_stack_strings(bv: Any, func: Any, strings: Sequence[StackString]) -> int:
    """Comment each stack string at the first instruction that writes it; returns comments changed."""
    return apply_stack_strings_many(bv, [(func, strings)])


def apply_stack_strings_many(bv: Any, found: Sequence[Tuple[Any, Sequence[StackString]]]) -> int:
    """:func:`apply_stack_strings` for several functions in one undo step."""
    return annotate_stack_strings(bv, found).changed


@dataclass
class StackAnnotation:
    """What :func:`annotate_stack_strings` did."""
    changed: int = 0  # comments changed
    functions: int = 0  # functions annotated (all of ``found`` unless cancelled)
    cancelled: bool = False


def annotate_stack_strings(bv: Any, found: Sequence[Tuple[Any, Sequence[StackString]]], *,
                           progress: Optional[Callable[[int, int], None]] = None,
                           cancelled: Optional[Callable[[], bool]] = None) -> StackAnnotation:
    """Comment the stack strings of several functions in one undo step, function by function.

    ``progress(done, total)`` is called after each function; ``cancelled`` is
    polled before each one, and when it returns true the work stops there.
    What was written is recorded in the annotation index either way.
    """
    outcome = StackAnnotation()
    remembered: List[Tuple[int, int]] = []
    with undo_group(bv):
        for index, (func, strings) in enumerate(found):
            if cancelled is not None and cancelled():
                outcome.cancelled = True
                break
            lines: Dict[int, List[str]] = {}
            for item in strings:
                lines.setdefault(item.address, []).append(stack_comment_line(item))
            for address in sorted(lines):
                existing = func.get_comment_at(address)
                merged = merge_comment(existing, lines[address])
                if merged != existing:
                    func.set_comment_at(address, merged)
                    outcome.changed += 1
                remembered.append((func.start, address))
            outcome.functions += 1
            if progress is not None:
                progress(index + 1, len(found))
    if remembered:
        _remember(bv, function=remembered)
    return outcome


def annotate_decoded(bv: Any, start: int, strings: Sequence[DecodedString], operations: str) -> int:
    """Comment every decoded string at its own address (``start + offset``); returns comments changed."""
    lines: Dict[int, List[str]] = {}
    for item in strings:
        lines.setdefault(start + item.offset, []).append(decoded_comment_line(item.value, operations))
    changed = 0
    with undo_group(bv):
        for address in sorted(lines):
            existing = bv.get_comment_at(address)
            merged = merge_comment(existing, lines[address])
            if merged != existing:
                bv.set_comment_at(address, merged)
                changed += 1
    if lines:
        _remember(bv, data=sorted(lines))
    return changed


def _type_in_use(bv: Any, name: str, vanished: Iterable[int]) -> bool:
    """True when a data variable, code or another type still refers to the type ``name``.

    References at ``vanished`` (addresses of the plugin's data variables that
    are gone) are ignored when no data variable is there any more, in case
    the reference lists have not caught up yet.  Errors count as "in use".
    """
    gone = set(vanished)
    try:
        for address in bv.get_data_refs_for_type(name):
            if address in gone and bv.get_data_var_at(address) is None:
                continue
            return True
        for _reference in bv.get_code_refs_for_type(name):
            return True
        for reference in bv.get_type_refs_for_type(name):
            other = str(getattr(reference, "name", ""))
            if other == name or bv.get_type_by_name(other) is None:
                continue
            return True
    except Exception as exc:
        log("debug", f"references to type {name} could not be read: {exc}")
        return True
    return False


def _remove_types(bv: Any, types: Sequence[Tuple[str, str]], vanished: Iterable[int],
                  summary: ClearSummary) -> Tuple[Tuple[str, str], ...]:
    """Remove the plugin's unchanged, unused structure types; returns those to try again later."""
    gone = list(vanished)
    pending = list(types)
    progress = True
    while pending and progress:  # a type another removed type referred to becomes unused in a later round
        progress = False
        for item in list(pending):
            name, fingerprint = item
            try:
                existing = bv.get_type_by_name(name)
                if existing is not None and type_fingerprint(existing) != fingerprint:
                    summary.types_changed.append(name)
                    pending.remove(item)
                    continue
                if existing is not None:
                    if _type_in_use(bv, name, gone):
                        continue
                    bv.undefine_user_type(name)
                    summary.types += 1
                pending.remove(item)
                progress = True
            except Exception as exc:
                log("warn", f"type {name} could not be removed: {exc}")
                summary.types_failed.append(name)
                pending.remove(item)
    summary.types_in_use.extend(name for name, _fingerprint in pending)
    kept = set(summary.types_in_use) | set(summary.types_failed)  # tried again by the next cleanup
    return tuple(item for item in types if item[0] in kept)


def clear_annotations(bv: Any, *, data_vars: bool = True, tags: bool = True,
                      cancelled: Optional[Callable[[], bool]] = None) -> ClearSummary:
    """Remove the plugin's comment lines, and (optionally) its unchanged data variables, structure types and tags.

    Structure types go with the data variables: a type the plugin defined is
    removed when it is unchanged and nothing uses it any more.  ``cancelled``
    is polled every :data:`_CANCEL_POLL` items; when it returns true the work
    stops, ``summary.cancelled`` is set and everything not removed yet stays
    in the annotation index, so that a later cleanup removes it.  Raises
    ParseError for a state a newer version of the plugin wrote.
    """
    summary = ClearSummary()
    with _STATE_LOCK:
        state = _load_for_update(bv)
        index = state.annotations
        summary.incomplete = index.incomplete
        data_done = function_done = vars_done = tags_done = 0
        kept_vars: Tuple[Tuple[int, str], ...] = index.data_vars
        kept_types: Tuple[Tuple[str, str], ...] = index.types
        kept_tags: Tuple[int, ...] = index.tags

        def stop(count: int) -> bool:
            if _poll(cancelled, count):
                summary.cancelled = True
            return summary.cancelled

        with undo_group(bv):
            for address in index.data:
                if stop(data_done):
                    break
                existing = bv.get_comment_at(address)
                stripped = strip_comment(existing)
                if stripped != existing:
                    bv.set_comment_at(address, stripped)
                    summary.comments += 1
                data_done += 1
            for start, address in index.function:
                if stop(function_done):
                    break
                function_done += 1
                func = bv.get_function_at(start)
                if func is None:
                    continue
                existing = func.get_comment_at(address)
                stripped = strip_comment(existing)
                if stripped != existing:
                    func.set_comment_at(address, stripped)
                    summary.comments += 1
            if data_vars and not summary.cancelled:
                for address, type_text in index.data_vars:
                    if stop(vars_done):
                        break
                    vars_done += 1
                    var = bv.get_data_var_at(address)
                    if var is None:
                        continue
                    if str(var.type) != type_text or getattr(var, "auto_discovered", False):
                        summary.kept_data_vars += 1
                        continue
                    bv.undefine_user_data_var(address)
                    summary.data_vars += 1
                kept_vars = index.data_vars[vars_done:]
                if not summary.cancelled:
                    vanished = [address for address, _type_text in index.data_vars
                                if bv.get_data_var_at(address) is None]
                    kept_types = _remove_types(bv, index.types, vanished, summary)
            if tags and not summary.cancelled:
                for address in index.tags:
                    if stop(tags_done):
                        break
                    tags_done += 1
                    try:
                        bv.remove_user_data_tags_of_type(address, TAG_TYPE)
                        summary.tags += 1
                    except Exception as exc:
                        log("debug", f"tags at {address:#x} could not be removed: {exc}")
                kept_tags = index.tags[tags_done:]
        if summary.cancelled:
            data = index.data[data_done:]
            remaining = set(data)
            cleared = AnnotationIndex(data, index.function[function_done:], kept_vars, kept_tags,
                                      tuple(a for a in index.scan if a in remaining), kept_types, index.incomplete)
        else:
            cleared = AnnotationIndex((), (), kept_vars, kept_tags, (), kept_types)
        _write_state(bv, dataclasses.replace(state, annotations=cleared))
    return summary


# --------------------------------------------------------------------------- decompiler string recognizer


def _target_descriptor(target: Any) -> Tuple[str, int, Optional[str]]:
    classes = bn.TypeClass
    type_class = target.type_class
    if type_class == classes.VoidTypeClass:
        return "void", 0, None
    if type_class == classes.WideCharTypeClass:
        return "wide_char", int(target.width), None
    if type_class == classes.IntegerTypeClass:
        return "integer", int(target.width), None
    if type_class == classes.NamedTypeReferenceClass:
        return "named_reference", int(target.width or 0), str(target.name)
    if type_class == classes.StructureTypeClass:
        registered = target.registered_name
        return "structure", int(target.width), None if registered is None else str(registered.name)
    return "other", 0, None


def accepts_type(expr_type: Any) -> bool:
    """True for pointer types whose target can be string data (see :mod:`.core.typefilter`)."""
    try:
        if expr_type is None or expr_type.type_class != bn.TypeClass.PointerTypeClass:
            return False
        return pointer_target_accepted(*_target_descriptor(expr_type.target))
    except Exception:
        return False


def accepts_integer_type(expr_type: Any) -> bool:
    """True for 4- and 8-byte integer types (Delphi passes string literals to RTL helpers as integers)."""
    try:
        return (expr_type is not None and expr_type.type_class == bn.TypeClass.IntegerTypeClass
                and int(expr_type.width) in (4, 8))
    except Exception:
        return False


def _is_oem_pointer(expr_type: Any) -> bool:
    try:
        kind, _width, name = _target_descriptor(expr_type.target)
    except Exception:
        return False
    return kind in ("structure", "named_reference") and name is not None and name.strip() in _OEM_TYPE_NAMES


def _derived(result: RecognizedString, custom_types: Dict[str, Any]) -> Any:
    location = bn.DerivedStringLocation(bn.DerivedStringLocationType.DataBackedStringLocation, result.data_start,
                                        result.data_length)
    return bn.DerivedString(result.value, location, custom_types.get(_KIND_TYPE.get(result.kind, "")))


def make_hlil_recognizer(enabled: Callable[[Any], bool], config_for: Callable[[Any], ScanConfig],
                         short_strings_for: Callable[[Any], bool],
                         integers_for: Callable[[Any], bool] = lambda view: False) -> Optional[Any]:
    """A ``StringRecognizer`` instance (not yet registered), or ``None`` when the API lacks string recognizers."""
    base_class = getattr(bn, "StringRecognizer", None)
    if base_class is None or not hasattr(bn, "CustomStringType") or not hasattr(bn, "DerivedString"):
        return None
    custom_types = {key: bn.CustomStringType.register(name, prefix) for key, name, prefix in _CUSTOM_TYPES}

    class StringRecognizersRecognizer(base_class):  # type: ignore[misc, valid-type]
        recognizer_name = "string_recognizers"

        def is_valid_for_type(self, func: Any, type: Any) -> bool:  # noqa: A002 - name fixed by the API
            if accepts_type(type):
                return True
            if not accepts_integer_type(type):
                return False
            try:  # integer constants only when that is enabled for the function's view
                return bool(integers_for(func.view))
            except Exception:
                return True  # recognize_constant checks again

        def recognize_constant_pointer(self, instr: Any, type: Any, val: int) -> Optional[Any]:  # noqa: A002
            view = instr.function.view
            if not enabled(view):
                return None
            config = config_for(view)
            if _is_oem_pointer(type):
                config = dataclasses.replace(config, ansi_encoding=config.oem_encoding)
            address = val & ((1 << (8 * pointer_size(view))) - 1)  # val is a signed c_longlong in the core API
            result = pointer_string(view, address, config, short_strings_for(view))
            return None if result is None else _derived(result, custom_types)

        def recognize_constant(self, instr: Any, type: Any, val: int) -> Optional[Any]:  # noqa: A002
            view = instr.function.view
            if not enabled(view) or not integers_for(view) or not accepts_integer_type(type):
                return None
            size = pointer_size(view)
            if int(type.width) != size:
                return None
            address = val & ((1 << (8 * size)) - 1)
            segment = view.get_segment_at(address)
            if segment is None or not segment.readable:
                return None
            result = pointer_string(view, address, config_for(view), short_strings_for(view))
            return None if result is None else _derived(result, custom_types)

    return StringRecognizersRecognizer()
