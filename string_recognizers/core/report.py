"""Comment lines, Markdown / plain-text / CSV / JSON reports, and data-variable plans for recognized strings."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .encodings import code_unit_size
from .models import KIND_LABELS, RecognizedString
from .reader import Memory, check_int
from .stackstring import BlockDecoding, DecodedString, StackString, format_opcodes
from .typedefs import counted_string_type, delphi_header_type, std_layout_of, std_string_type

__all__ = [
    "DETAIL_LABELS",
    "LINK_PREFIX",
    "MARKER",
    "MAX_COMMENT_TEXT",
    "MAX_REPORT_ROWS",
    "DataDefinition",
    "auto_decoded_markdown",
    "comment_line",
    "data_definitions",
    "decoded_comment_line",
    "decoded_markdown",
    "escape_text",
    "format_size",
    "format_stack_offset",
    "hex_preview",
    "is_marker_line",
    "iter_results_csv",
    "iter_results_json",
    "link",
    "md_escape",
    "merge_comment",
    "recognition_markdown",
    "results_csv",
    "results_json",
    "results_markdown",
    "results_plaintext",
    "stack_comment_line",
    "stack_markdown",
    "strip_comment",
]

#: Every comment line written by the plugin starts with this marker, so later runs can replace or remove it.
MARKER = "[SR] "
MAX_COMMENT_TEXT = 160
MAX_REPORT_ROWS = 5000
#: Report links of this form navigate Binary Ninja to the address when clicked.
LINK_PREFIX = "binaryninja://?expr="
_REPORT_TEXT = 200
_ESCAPES = MappingProxyType({"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"})
_MD_SPECIAL = frozenset("\\`*_[]<>|#&")
#: Readable names of the ``details`` keys.
DETAIL_LABELS = MappingProxyType({
    "refcount": "Reference count", "codepage": "Code page", "codepage_known": "Code page has a codec",
    "header": "Header layout", "byte_length": "Byte length", "terminated": "NUL-terminated",
    "length": "Length field", "maximum_length": "MaximumLength", "buffer": "Buffer", "layout": "Layout",
    "size": "Size (characters)", "capacity": "Capacity (characters)", "proxy": "Container proxy",
    "prefix": "Length prefix", "prefix_bytes": "Prefix bytes", "byteorder": "Byte order",
    "length_units": "Length counts", "source": "Found through", "string_id": "String ID", "langid": "Language ID",
    "role": "RTTI role", "origin": "Found from", "pointer_size": "Pointer width (bits)",
    "char_size": "Character size (bytes)", "truncated": "Text truncated in storage",
})
_HEX_DETAILS = frozenset({"buffer", "proxy", "origin", "langid"})
_CSV_COLUMNS = ("address", "kind", "label", "start", "end", "data_start", "data_length", "encoding", "text",
                "details")
#: Spreadsheet programs evaluate a cell that starts with one of these as a formula (CWE-1236).
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def escape_text(text: str, limit: int = MAX_COMMENT_TEXT) -> str:
    """C-style escaped ``text`` (quotes, backslashes, controls, non-printables), cut to ``limit`` characters."""
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, not {type(text).__name__}")
    check_int(limit, "limit")
    if limit < 4:
        raise ValueError("limit must be at least 4")
    pieces: List[str] = []
    total = 0
    for ch in text:
        piece = _ESCAPES.get(ch)
        if piece is None:
            if ch.isprintable():
                piece = ch
            else:
                code = ord(ch)
                piece = f"\\x{code:02x}" if code < 0x100 else (f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
        pieces.append(piece)
        total += len(piece)
        if total > limit:
            break
    if total <= limit:
        return "".join(pieces)
    kept: List[str] = []
    used = 0
    for piece in pieces:  # never cut an escape sequence in half
        if used + len(piece) > limit - 3:
            break
        kept.append(piece)
        used += len(piece)
    return "".join(kept) + "..."


def comment_line(result: RecognizedString) -> str:
    return f'{MARKER}{result.label}: "{escape_text(result.value)}"'


def format_stack_offset(offset: int) -> str:
    return f"-{-offset:#x}" if offset < 0 else f"+{offset:#x}"


def stack_comment_line(item: StackString) -> str:
    kind = "decoded stack string" if item.decoded else "stack string"
    where = f"stack {format_stack_offset(item.offset)}" + (", overwritten later" if item.overwritten else "")
    return f'{MARKER}{kind} ({where}): "{escape_text(item.value)}"'


def decoded_comment_line(value: str, operations: str) -> str:
    return f'{MARKER}decoded ({operations}): "{escape_text(value)}"'


def is_marker_line(line: str) -> bool:
    return line.startswith(MARKER)


def merge_comment(existing: Optional[str], lines: Sequence[str]) -> str:
    """Keep the user's comment lines, replace earlier plugin lines with ``lines`` (duplicates dropped)."""
    kept = [line for line in (existing or "").splitlines() if not is_marker_line(line)]
    added: List[str] = []
    for line in lines:
        if line not in added:
            added.append(line)
    return "\n".join(kept + added)


def strip_comment(existing: Optional[str]) -> str:
    """The comment without the plugin's lines."""
    return "\n".join(line for line in (existing or "").splitlines() if not is_marker_line(line))


def md_escape(text: str) -> str:
    """Escape Markdown and HTML metacharacters for a report table cell."""
    out = []
    for ch in text:
        if ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch in _MD_SPECIAL:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def link(address: int) -> str:
    """A Markdown link that navigates Binary Ninja to ``address``."""
    return f"[`{address:#x}`]({LINK_PREFIX}{address:#x})"


def hex_preview(data: bytes, limit: int = 64) -> str:
    shown = data[:limit].hex(" ")
    return shown + (" ..." if len(data) > limit else "")


def format_size(size: int) -> str:
    """``"3.6 MiB (0x3a2000 bytes)"``: a readable size with the exact hex byte count."""
    check_int(size, "size")
    if size < 1024:
        return f"{size} bytes ({size:#x})"
    for unit, scale in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if size >= scale:
            return f"{size / scale:.1f} {unit} ({size:#x} bytes)"
    raise AssertionError("unreachable")  # pragma: no cover


def _context(lines: List[str], context: Sequence[str]) -> None:
    for item in context:
        lines.append(f"- {md_escape(item)}")
    if context:
        lines.append("")


def results_markdown(results: Sequence[RecognizedString], *, title: str, context: Sequence[str] = (),
                     more_hint: str = "") -> str:
    """Kind counts and one row per string; addresses are links.  ``more_hint`` follows the truncation note."""
    lines = [f"# {md_escape(title)}", ""]
    _context(lines, context)
    if not results:
        lines.append("No strings were recognized.")
        return "\n".join(lines) + "\n"
    counts = Counter(r.kind for r in results)
    lines += ["| Kind | Count |", "| --- | ---: |"]
    for kind in sorted(counts, key=lambda k: (-counts[k], k)):
        lines.append(f"| {md_escape(KIND_LABELS.get(kind, kind))} | {counts[kind]} |")
    lines += ["", "| Address | Kind | Text bytes | Text |", "| --- | --- | ---: | --- |"]
    for result in results[:MAX_REPORT_ROWS]:
        lines.append(f"| {link(result.anchor)} | {md_escape(result.label)} | {result.data_length} | "
                     f"{md_escape(escape_text(result.value, _REPORT_TEXT))} |")
    if len(results) > MAX_REPORT_ROWS:
        lines += ["", f"{len(results) - MAX_REPORT_ROWS} more results are not shown.{md_escape(more_hint)}"]
    return "\n".join(lines) + "\n"


def results_plaintext(results: Sequence[RecognizedString], *, title: str, context: Sequence[str] = (),
                      more_hint: str = "") -> str:
    lines = [title, "=" * len(title)]
    lines += list(context)
    lines.append(f"{len(results)} strings")
    for result in results[:MAX_REPORT_ROWS]:
        lines.append(f'{result.anchor:#x}  {result.label}  "{escape_text(result.value, _REPORT_TEXT)}"')
    if len(results) > MAX_REPORT_ROWS:
        lines.append(f"{len(results) - MAX_REPORT_ROWS} more results are not shown.{more_hint}")
    return "\n".join(lines) + "\n"


def _detail_value(key: str, value: object) -> str:
    if isinstance(value, int) and not isinstance(value, bool) and key in _HEX_DETAILS:
        return f"{value:#x}"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return "none" if value is None else str(value)


def recognition_markdown(address: int, results: Sequence[RecognizedString], *, context: Sequence[str] = ()) -> str:
    """Every interpretation of the bytes at one address, with the structure fields."""
    lines = [f"# Strings at {address:#x}", ""]
    _context(lines, context)
    if not results:
        lines.append("No string layout matched.")
        return "\n".join(lines) + "\n"
    for index, result in enumerate(results, 1):
        lines.append(f"## {index}. {md_escape(result.label)}")
        lines.append("")
        lines.append(f"- Text: {md_escape(escape_text(result.value, _REPORT_TEXT))}")
        lines.append(f"- Structure: {link(result.start)}, {result.size} bytes (up to `{result.end:#x}`, exclusive)")
        lines.append(f"- Characters: {link(result.data_start)}, {result.data_length} bytes of {result.encoding}")
        for key, value in result.details:
            label = DETAIL_LABELS.get(key, key)
            lines.append(f"- {md_escape(label)}: {md_escape(_detail_value(key, value))}")
        lines.append("")
    return "\n".join(lines)


def stack_markdown(strings: Sequence[StackString], *, title: str, context: Sequence[str] = (),
                   empty: str = "No stack strings were found.", show_function: Optional[Dict[int, str]] = None) -> str:
    """One row per stack string; ``show_function`` maps instruction addresses to function names (sweeps)."""
    lines = [f"# {md_escape(title)}", ""]
    _context(lines, context)
    if not strings:
        lines.append(md_escape(empty))
        return "\n".join(lines) + "\n"
    head = "| Function " if show_function is not None else ""
    lines += [f"{head}| Instruction | Stack offset | Encoding | Text | Notes |",
              f"{'| --- ' if show_function is not None else ''}| --- | --- | --- | --- | --- |"]
    for item in strings[:MAX_REPORT_ROWS]:
        notes = ", ".join(note for note, on in (("decoded", item.decoded), ("overwritten later", item.overwritten))
                          if on)
        function = ""
        if show_function is not None:
            function = f"| {md_escape(show_function.get(item.address, '?'))} "
        lines.append(f"{function}| {link(item.address)} | `{format_stack_offset(item.offset)}` | {item.encoding} | "
                     f"{md_escape(escape_text(item.value, _REPORT_TEXT))} | {notes} |")
    if len(strings) > MAX_REPORT_ROWS:
        lines += ["", f"{len(strings) - MAX_REPORT_ROWS} more stack strings are not shown."]
    return "\n".join(lines) + "\n"


def decoded_markdown(start: int, length: int, operations: str, decoded: bytes,
                     strings: Sequence[DecodedString], *, context: Sequence[str] = ()) -> str:
    """Report of one decoded byte range; every string row links to its own address."""
    lines = [f"# Decoded {length} bytes at {start:#x}", ""]
    _context(lines, context)
    lines += [f"- Operations: {md_escape(operations)}", f"- Decoded bytes: `{hex_preview(decoded)}`", ""]
    if not strings:
        lines.append("No plausible strings in the decoded bytes.")
    else:
        lines += ["| Address | Offset | Encoding | Text |", "| --- | ---: | --- | --- |"]
        for item in strings[:MAX_REPORT_ROWS]:
            lines.append(f"| {link(start + item.offset)} | +{item.offset:#x} | {item.encoding} | "
                         f"{md_escape(escape_text(item.value, _REPORT_TEXT))} |")
        if len(strings) > MAX_REPORT_ROWS:
            lines += ["", f"{len(strings) - MAX_REPORT_ROWS} more strings are not shown."]
    return "\n".join(lines) + "\n"


def auto_decoded_markdown(decodings: Sequence[BlockDecoding]) -> str:
    """Table of the decoding chosen for each stack block (appended to a stack-string report)."""
    if not decodings:
        return "\nNo stack block decoded to text with a single-key operation.\n"
    lines = ["", "## Detected decodings", "", "| Stack block | Bytes | Operations | Text bytes before / after |",
             "| --- | ---: | --- | --- |"]
    for item in decodings:
        lines.append(f"| `{format_stack_offset(item.offset)}` | {item.length} | "
                     f"{md_escape(format_opcodes(item.guess.ops))} | {item.guess.baseline} / {item.guess.coverage} |")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- exports


def _csv_field(value: object) -> str:
    text = "" if value is None else str(value)
    if any(ch in text for ch in ',"\r\n') or text != text.strip():
        return '"' + text.replace('"', '""') + '"'
    return text


def _spreadsheet_safe(text: str) -> str:
    """``text`` with a leading ``'`` when a spreadsheet program would evaluate it as a formula."""
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def iter_results_csv(results: Iterable[RecognizedString]) -> Iterator[str]:
    """:func:`results_csv` line by line (each with its CRLF), for writing a large export incrementally."""
    yield ",".join(_CSV_COLUMNS) + "\r\n"
    for r in results:
        details = json.dumps({k: v for k, v in r.details}, ensure_ascii=False, sort_keys=True)
        values = (f"{r.anchor:#x}", r.kind, r.label, f"{r.start:#x}", f"{r.end:#x}", f"{r.data_start:#x}",
                  r.data_length, r.encoding, _spreadsheet_safe(r.value), details)
        yield ",".join(_csv_field(v) for v in values) + "\r\n"


def results_csv(results: Sequence[RecognizedString]) -> str:
    """RFC 4180 CSV (CRLF line ends) with one row per result; ``details`` is a JSON object.

    The text comes from the analyzed binary: a text that starts with ``=``,
    ``+``, ``-``, ``@``, a tab or a carriage return gets a leading ``'``, so
    that spreadsheet programs show it instead of evaluating it as a formula.
    """
    return "".join(iter_results_csv(results))


def iter_results_json(results: Iterable[RecognizedString],
                      info: Sequence[Tuple[str, str]] = ()) -> Iterator[str]:
    """:func:`results_json` in pieces, for writing a large export incrementally."""
    document: Dict[str, Any] = {
        "info": {k: v for k, v in info},
        "results": [{"address": r.anchor, "kind": r.kind, "label": r.label, "start": r.start, "end": r.end,
                     "data_start": r.data_start, "data_length": r.data_length, "encoding": r.encoding,
                     "text": r.value, "details": {k: v for k, v in r.details}} for r in results],
    }
    yield from json.JSONEncoder(ensure_ascii=False, indent=1).iterencode(document)
    yield "\n"


def results_json(results: Sequence[RecognizedString], info: Sequence[Tuple[str, str]] = ()) -> str:
    """A JSON document ``{"info": {...}, "results": [...]}`` (UTF-8 text, addresses as integers)."""
    return "".join(iter_results_json(results, info))


# --------------------------------------------------------------------------- data variables


@dataclass(frozen=True)
class DataDefinition:
    """Define ``count`` elements of ``element`` at ``address``.

    ``element`` is ``char``, ``wchar16``, ``wchar32``, ``uintN`` or
    ``struct``; a structure carries its ``type_name``, its C
    ``declaration`` and its ``size`` in bytes.
    """

    address: int
    element: str
    count: int
    type_name: str = ""
    declaration: str = ""
    size: int = 0


def _struct(address: int, declaration: Optional[Tuple[str, str, int]]) -> Tuple[DataDefinition, ...]:
    if declaration is None:
        return ()
    name, source, size = declaration
    return (DataDefinition(address, "struct", 1, name, source, size),)


def _buffer_terminated(result: RecognizedString, memory: Optional[Memory], unit: int) -> bool:
    """True when a NUL follows the counted text inside ``MaximumLength``."""
    maximum = result.detail("maximum_length")
    if memory is None or not isinstance(maximum, int) or maximum < result.data_length + unit:
        return False
    try:
        tail = memory.read(result.data_start + result.data_length, unit)
    except Exception:  # a Memory implementation may fail on unreadable addresses
        return False
    return tail == b"\x00" * unit


def _std_definitions(result: RecognizedString, ptrsize: int) -> Tuple[DataDefinition, ...]:
    layout = std_layout_of(str(result.detail("layout") or ""))
    char_size = result.detail("char_size", 1)
    if layout is None or not isinstance(char_size, int):
        return ()
    name, source, size = std_string_type(layout, char_size, ptrsize)
    return (DataDefinition(result.start, "struct", 1, name, source, size),) if size == result.size else ()


def data_definitions(result: RecognizedString, *, ptrsize: Optional[int] = None,
                     memory: Optional[Memory] = None) -> Tuple[DataDefinition, ...]:
    """Data variables that describe a recognized string in a disassembler.

    Character arrays cover the text and its terminator; length prefixes get
    an unsigned integer.  With the view's ``ptrsize`` the structures are
    typed too: Delphi / Free Pascal headers, ``UNICODE_STRING`` /
    ``ANSI_STRING`` (or their fixed-width 32/64 variants) and
    ``std::basic_string`` objects.  With ``memory`` the ``Buffer`` array of
    a counted string includes the NUL that follows the text inside
    ``MaximumLength``.
    """
    kind = result.kind
    structs: Tuple[DataDefinition, ...] = ()
    if kind in ("delphi-ansi", "delphi-unicode"):
        if ptrsize is not None:
            structs = _struct(result.start, delphi_header_type(str(result.detail("header") or "")))
        if kind == "delphi-ansi":
            return structs + (DataDefinition(result.data_start, "char", result.data_length + 1),)
        return structs + (DataDefinition(result.data_start, "wchar16", result.data_length // 2 + 1),)
    if kind == "delphi-short":
        defs = [DataDefinition(result.start, "uint8", 1)]
        if result.data_length:
            defs.append(DataDefinition(result.data_start, "char", result.data_length))
        return tuple(defs)
    if kind == "bstr":
        count = result.data_length // 2 + (1 if result.detail("terminated") else 0)
        defs = [DataDefinition(result.start, "uint32", 1)]
        if count:
            defs.append(DataDefinition(result.data_start, "wchar16", count))
        return tuple(defs)
    if kind in ("u8-prefixed", "u16-prefixed", "u32-prefixed", "u64-prefixed", "uleb128-prefixed"):
        unit = code_unit_size(result.encoding)
        element = {1: "char", 2: "wchar16", 4: "wchar32"}[unit]
        count = result.data_length // unit + (1 if result.detail("terminated") else 0)
        if kind == "uleb128-prefixed":
            defs = [DataDefinition(result.start, "uint8", result.data_start - result.start)]
        else:
            width = {"u8-prefixed": 1, "u16-prefixed": 2, "u32-prefixed": 4, "u64-prefixed": 8}[kind]
            defs = [DataDefinition(result.start, f"uint{8 * width}", 1)]
        if count:
            defs.append(DataDefinition(result.data_start, element, count))
        return tuple(defs)
    if kind in ("unicode-string", "ansi-string"):
        unicode = kind == "unicode-string"
        if ptrsize is not None and result.size in (8, 16):
            structs = _struct(result.start, counted_string_type(unicode, result.size // 2, ptrsize))
        if not result.data_length:
            return structs
        unit = 2 if unicode else 1
        count = result.data_length // unit + (1 if _buffer_terminated(result, memory, unit) else 0)
        return structs + (DataDefinition(result.data_start, "wchar16" if unicode else "char", count),)
    if kind in ("std-string", "std-u16string", "std-u32string") and ptrsize is not None:
        return _std_definitions(result, ptrsize)
    return ()
