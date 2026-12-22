"""Stack strings and static evaluation of decode loops.

Three pieces:

* :func:`evaluate_decode_loop` runs a list of abstract operations over
  encoded bytes, the way a simple decode loop
  ``for (i = 0; i < n; i++) buf[i] = op_k(...op_1(buf[i], i))`` would.
  :func:`encode_bytes` applies the inverse, :func:`parse_opcodes` /
  :func:`format_opcodes` convert to and from a short text form such as
  ``"xor_const 0x5a; add 3"``.
* :func:`rank_decodings` / :func:`guess_decoding` try every single-byte key
  of the common operations and keep the ones that turn the bytes into text.
* :func:`assemble_stack_writes` turns constant writes into a stack frame
  (offset, bytes, instruction address) into contiguous byte blocks;
  :func:`assemble_stack_history` also keeps every version of a block that a
  later write overwrote, and :func:`recover_stack_strings` splits all of
  them at NUL boundaries and keeps the plausible strings.

Operations (``i`` is the byte index, every byte result is taken modulo 256):

=================  ==========  ==========================================
name               operand     effect
=================  ==========  ==========================================
``xor_const``      0-255       ``b ^ k``
``add``            0-255       ``b + k``
``sub``            0-255       ``b - k``
``rol``            0-255       rotate left by ``k % 8``
``ror``            0-255       rotate right by ``k % 8``
``not``            none        ``~b``
``xor_index``      0-255       ``b ^ (i + k)`` (``k`` defaults to 0)
``add_index``      0-255       ``b + i + k``
``sub_index``      0-255       ``b - i - k``
``xor_mul_index``  0-255       ``b ^ (k * i)``
``xor_key``        key bytes   ``b ^ key[i % len(key)]``
``add_key``        key bytes   ``b + key[i % len(key)]``
``sub_key``        key bytes   ``b - key[i % len(key)]``
``xor16``          0-0xFFFF    each little-endian 16-bit word ``w ^ k``
``add16``          0-0xFFFF    ``w + k`` (mod 65536)
``sub16``          0-0xFFFF    ``w - k`` (mod 65536)
``chain_xor``      0-255       ``b[i] ^ b[i - 1]`` of the input (``k`` before the first byte)
``running_xor``    0-255       ``b[i] ^ out[i - 1]`` (``k`` before the first byte)
=================  ==========  ==========================================

Two directives change where the index counts from: ``skip n`` leaves the
first ``n`` bytes alone and starts the index at byte ``n``; ``per_string``
restarts the index after every run of NUL bytes and leaves the NUL bytes
alone.
"""

from __future__ import annotations

import codecs
import re
import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple, Union

from .encodings import code_unit_size, normalize_encoding
from .errors import ParseError
from .limits import check_min_length, check_ratio
from .reader import MAX_ADDRESS, BytesLike, as_bytes, check_int
from .scoring import DEFAULT_MAX_SCRIPTS, DEFAULT_MIN_PRINTABLE_RATIO, is_plausible_text, is_printable_char

__all__ = [
    "DecodeCancelled",
    "DEFAULT_ENCODINGS",
    "DIRECTIVES",
    "GUESS_SAMPLE_BYTES",
    "KEY_OPCODES",
    "MAX_DECODE_BYTES",
    "MAX_KEY_BYTES",
    "MAX_OPS",
    "MAX_SNAPSHOTS",
    "MAX_STACK_BYTES",
    "MAX_WRITES",
    "MAX_WRITE_BYTES",
    "OPCODES",
    "BlockDecoding",
    "DecodeGuess",
    "DecodedString",
    "Op",
    "Recorded",
    "StackBlob",
    "StackString",
    "StackWrite",
    "assemble_stack_history",
    "assemble_stack_writes",
    "compile_opcodes",
    "decode_bytes",
    "encode_bytes",
    "evaluate_decode_loop",
    "extract_strings",
    "format_opcodes",
    "guess_decoding",
    "invert_opcodes",
    "operation_names",
    "parse_opcodes",
    "rank_decodings",
    "recover_stack_strings",
    "recover_stack_strings_auto",
    "split_at_nul",
]

Operand = Union[int, Tuple[int, ...]]
Op = Tuple[str, Operand]

#: Integer-operand operations: name -> (operand required, largest operand).
OPCODES = MappingProxyType({
    "xor_const": (True, 0xFF),
    "add": (True, 0xFF),
    "sub": (True, 0xFF),
    "rol": (True, 0xFF),
    "ror": (True, 0xFF),
    "not": (False, 0),
    "xor_index": (False, 0xFF),
    "add_index": (False, 0xFF),
    "sub_index": (False, 0xFF),
    "xor_mul_index": (True, 0xFF),
    "xor16": (True, 0xFFFF),
    "add16": (True, 0xFFFF),
    "sub16": (True, 0xFFFF),
    "chain_xor": (False, 0xFF),
    "running_xor": (False, 0xFF),
})
#: Operations whose operand is a key: a tuple of 1 to :data:`MAX_KEY_BYTES` bytes.
KEY_OPCODES = frozenset({"xor_key", "add_key", "sub_key"})
#: Directives: name -> (operand required, largest operand).
DIRECTIVES = MappingProxyType({"skip": (True, 16 * 1024 * 1024), "per_string": (False, 0)})
MAX_KEY_BYTES = 256
_ALIASES = MappingProxyType({"xor": "xor_const", "rotl": "rol", "rotr": "ror", "xor_bytes": "xor_key"})
_INDEXED = frozenset({"xor_index", "add_index", "sub_index", "xor_mul_index"})
_WORD = frozenset({"xor16", "add16", "sub16"})
_STREAM = frozenset({"chain_xor", "running_xor"})
_INVERSE = MappingProxyType({
    "xor_const": "xor_const", "add": "sub", "sub": "add", "rol": "ror", "ror": "rol", "not": "not",
    "xor_index": "xor_index", "add_index": "sub_index", "sub_index": "add_index", "xor_mul_index": "xor_mul_index",
    "xor_key": "xor_key", "add_key": "sub_key", "sub_key": "add_key", "xor16": "xor16", "add16": "sub16",
    "sub16": "add16", "chain_xor": "running_xor", "running_xor": "chain_xor",
})

MAX_OPS = 64
MAX_DECODE_BYTES = 16 * 1024 * 1024
MAX_DSL_CHARS = 4096
#: Up to this many bytes, index-dependent loops run byte by byte; longer inputs use per-residue lookup tables
#: when building them (256 entries for each index in the period) is less work than the bytes themselves.
DIRECT_LIMIT = 65536
_MAX_TABLE_PERIOD = 4096
#: Bytes (or residue tables) decoded between two polls of ``should_cancel``.
_CANCEL_BYTES = 65536
_CANCEL_TABLES = 64
#: Pseudo-operation of :func:`_fuse`: a run of index-free operations as one 256-byte lookup table.
_LOOKUP = "lookup"
MAX_WRITES = 65536
MAX_WRITE_BYTES = 64
MAX_STACK_BYTES = 1 << 20
#: At most this many overwritten block versions are kept per function.
MAX_SNAPSHOTS = 1024
#: Overwritten block versions stop being recorded once this many bytes of them were assembled.
_MAX_SNAPSHOT_BUILD_BYTES = 16 << 20
DEFAULT_ENCODINGS = ("utf-8", "utf-16-le")

_NUMBER = re.compile(r"0[xX][0-9A-Fa-f]+|[0-9]+")
_NAME = re.compile(r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?P<rest>.*)", re.S)
_PRINTABLE_BYTES = bytes(range(0x20, 0x7F)) + b"\t\n\r"
_NUL_RUNS = re.compile(b"(\x00+)")


def operation_names() -> Tuple[str, ...]:
    """Every operation and directive name the text form accepts (aliases excluded)."""
    return tuple(OPCODES) + tuple(sorted(KEY_OPCODES)) + tuple(DIRECTIVES)


def _valid_names() -> str:
    return ", ".join(operation_names())


# --------------------------------------------------------------------------- operations


def _canonical_name(name: str) -> str:
    key = name.strip().lower()
    return _ALIASES.get(key, key)


def _compile_operand(index: int, key: str, operand: object) -> Operand:
    if key in KEY_OPCODES:
        if isinstance(operand, (bytes, bytearray)):
            operand = tuple(operand)
        if not isinstance(operand, (list, tuple)) or not 1 <= len(operand) <= MAX_KEY_BYTES:
            raise ParseError(f"operation {index} ({key}): the key must be 1 to {MAX_KEY_BYTES} bytes")
        for byte in operand:
            if isinstance(byte, bool) or not isinstance(byte, int) or not 0 <= byte <= 0xFF:
                raise ParseError(f"operation {index} ({key}): key bytes must be integers 0..255")
        return tuple(operand)
    if isinstance(operand, bool) or not isinstance(operand, int):
        raise ParseError(f"operation {index} ({key}): the operand must be an int")
    maximum = (OPCODES.get(key) or DIRECTIVES[key])[1]
    if not 0 <= operand <= maximum:
        raise ParseError(f"operation {index} ({key}): operand {operand} is outside 0..{maximum}")
    return operand


def compile_opcodes(opcodes: Sequence[Tuple[str, Operand]]) -> Tuple[Op, ...]:
    """Validate and canonicalize ``opcodes``; raise :class:`ParseError` for anything malformed."""
    if isinstance(opcodes, (str, bytes, bytearray)) or not isinstance(opcodes, (list, tuple)):
        raise ParseError("opcodes must be a list of (name, operand) pairs")
    if len(opcodes) > MAX_OPS:
        raise ParseError(f"{len(opcodes)} operations exceed the cap of {MAX_OPS}")
    out: List[Op] = []
    seen_directives = set()
    for index, item in enumerate(opcodes):
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ParseError(f"operation {index}: expected a (name, operand) pair")
        name, operand = item
        if not isinstance(name, str):
            raise ParseError(f"operation {index}: the name must be a str")
        key = _canonical_name(name)
        if key not in OPCODES and key not in KEY_OPCODES and key not in DIRECTIVES:
            raise ParseError(f"operation {index}: unknown operation {name!r} (valid: {_valid_names()})")
        if key in DIRECTIVES:
            if key in seen_directives:
                raise ParseError(f"operation {index}: {key} is given twice")
            seen_directives.add(key)
        out.append((key, _compile_operand(index, key, operand)))
    return tuple(out)


def _apply(name: str, k: Operand, b: int, i: int) -> int:
    if name == "xor_const":
        return b ^ k  # type: ignore[operator]
    if name == "add":
        return (b + k) & 0xFF  # type: ignore[operator]
    if name == "sub":
        return (b - k) & 0xFF  # type: ignore[operator]
    if name == "rol":
        r = k & 7  # type: ignore[operator]
        return ((b << r) | (b >> (8 - r))) & 0xFF
    if name == "ror":
        r = k & 7  # type: ignore[operator]
        return ((b >> r) | (b << (8 - r))) & 0xFF
    if name == "not":
        return b ^ 0xFF
    if name == "xor_index":
        return b ^ ((i + k) & 0xFF)  # type: ignore[operator]
    if name == "add_index":
        return (b + i + k) & 0xFF  # type: ignore[operator]
    if name == "sub_index":
        return (b - i - k) & 0xFF  # type: ignore[operator]
    if name == "xor_mul_index":
        return b ^ ((k * i) & 0xFF)  # type: ignore[operator]
    key = k  # key operations
    byte = key[i % len(key)]  # type: ignore[index, arg-type]
    if name == "xor_key":
        return b ^ byte
    if name == "add_key":
        return (b + byte) & 0xFF
    return (b - byte) & 0xFF  # sub_key


def _table(ops: Sequence[Op], index: int) -> bytes:
    out = bytearray(256)
    for value in range(256):
        b = value
        for name, k in ops:
            b = k[b] if name == _LOOKUP else _apply(name, k, b, index)  # type: ignore[index]
        out[value] = b
    return bytes(out)


def _fuse(ops: Sequence[Op]) -> List[Op]:
    """``ops`` with every run of index-free operations replaced by one :data:`_LOOKUP` table (same result)."""
    steps: List[Op] = []
    run: List[Op] = []
    for op in ops:
        if op[0] in _INDEXED or op[0] in KEY_OPCODES:
            if run:
                steps.append((_LOOKUP, _table(run, 0)) if len(run) > 1 else run[0])
                run = []
            steps.append(op)
        else:
            run.append(op)
    if run:
        steps.append((_LOOKUP, _table(run, 0)) if len(run) > 1 else run[0])
    return steps


class DecodeCancelled(Exception):
    """Raised by :func:`decode_bytes` when its ``should_cancel`` returns True."""


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _period(ops: Sequence[Op]) -> int:
    """Smallest index period after which every operation in ``ops`` repeats (1 for index-free ones)."""
    period = 1
    for name, k in ops:
        cycle = 256 if name in _INDEXED else (len(k) if name in KEY_OPCODES else 1)  # type: ignore[arg-type]
        period = period * cycle // _gcd(period, cycle)
    return period


def _run_bytes(ops: Sequence[Op], data: bytes, cancel: Callable[[], bool]) -> bytes:
    """Byte-local operations, fused into one pass."""
    if not ops:
        return data
    period = _period(ops)
    if period == 1:
        return data.translate(_table(ops, 0))
    steps = _fuse(ops)
    out = bytearray(len(data))
    if len(data) <= DIRECT_LIMIT or period > _MAX_TABLE_PERIOD or 256 * period >= len(data):
        for i, b in enumerate(data):
            if not i % _CANCEL_BYTES and i and cancel():
                raise DecodeCancelled
            for name, k in steps:
                b = k[b] if name == _LOOKUP else _apply(name, k, b, i)  # type: ignore[index]
            out[i] = b
        return bytes(out)
    # Index-dependent operations only see i modulo the period: decode each residue class with one table.
    for residue in range(period):
        if not residue % _CANCEL_TABLES and residue and cancel():
            raise DecodeCancelled
        out[residue::period] = data[residue::period].translate(_table(steps, residue))
    return bytes(out)


def _run_words(name: str, k: int, data: bytes) -> bytes:
    count = len(data) // 2
    words = struct.unpack_from(f"<{count}H", data)
    if name == "xor16":
        changed = [w ^ k for w in words]
    elif name == "add16":
        changed = [(w + k) & 0xFFFF for w in words]
    else:
        changed = [(w - k) & 0xFFFF for w in words]
    return struct.pack(f"<{count}H", *changed) + data[2 * count:]


def _run_stream(name: str, k: int, data: bytes) -> bytes:
    out = bytearray(len(data))
    previous = k
    if name == "chain_xor":
        for i, b in enumerate(data):
            out[i] = b ^ previous
            previous = b
    else:  # running_xor
        for i, b in enumerate(data):
            previous = out[i] = b ^ previous
    return bytes(out)


def _transform(body: Sequence[Op], data: bytes, cancel: Callable[[], bool]) -> bytes:
    pending: List[Op] = []
    for name, k in body:
        if name in _WORD or name in _STREAM:
            data = _run_bytes(pending, data, cancel)
            pending = []
            if cancel():
                raise DecodeCancelled
            data = _run_words(name, k, data) if name in _WORD else _run_stream(name, k, data)  # type: ignore[arg-type]
        else:
            pending.append((name, k))
    return _run_bytes(pending, data, cancel)


def _never() -> bool:
    return False


def _run(ops: Sequence[Op], data: bytes, cancel: Callable[[], bool] = _never) -> bytes:
    body = [op for op in ops if op[0] not in DIRECTIVES]
    if not body:
        return data
    options = {name: k for name, k in ops if name in DIRECTIVES}
    skip = int(options.get("skip", 0))  # type: ignore[arg-type]
    head, tail = data[:skip], data[skip:]
    if "per_string" not in options:
        return head + _transform(body, tail, cancel)
    pieces = _NUL_RUNS.split(tail)  # text, NUL run, text, ...: the odd items are the NUL runs
    return head + b"".join(piece if index % 2 else _transform(body, piece, cancel)
                           for index, piece in enumerate(pieces))


def decode_bytes(opcodes: Sequence[Tuple[str, Operand]], data: BytesLike, *,
                 should_cancel: Optional[Callable[[], bool]] = None) -> bytes:
    """Apply ``opcodes`` to ``data``; raise :class:`ParseError` for bad opcodes or oversized data.

    ``should_cancel`` is polled while decoding; when it returns True,
    :class:`DecodeCancelled` is raised.
    """
    return _run(compile_opcodes(opcodes), as_bytes(data, limit=MAX_DECODE_BYTES, what="encoded data"),
                should_cancel if should_cancel is not None else _never)


def evaluate_decode_loop(opcodes: Sequence[Tuple[str, Operand]], initial_data: BytesLike) -> Optional[bytes]:
    """Statically evaluate a decode loop over ``initial_data``.

    Returns the decoded bytes (same length as the input; use
    :func:`split_at_nul` or :func:`extract_strings` to cut them into
    strings), or ``None`` when the operations are malformed or the data
    exceeds :data:`MAX_DECODE_BYTES`.
    """
    try:
        return decode_bytes(opcodes, initial_data)
    except ParseError:
        return None


def invert_opcodes(opcodes: Sequence[Tuple[str, Operand]]) -> Tuple[Op, ...]:
    """Operations that undo ``opcodes`` (inverse of each, in reverse order; directives are kept).

    With ``per_string`` the inverse is exact only when the operations leave
    NUL bytes in place, because the NUL runs are found in the input.
    """
    compiled = compile_opcodes(opcodes)
    directives = tuple(op for op in compiled if op[0] in DIRECTIVES)
    return tuple((_INVERSE[name], k) for name, k in reversed(compiled) if name not in DIRECTIVES) + directives


def encode_bytes(opcodes: Sequence[Tuple[str, Operand]], plaintext: BytesLike) -> bytes:
    """Bytes that ``opcodes`` decode to ``plaintext`` (the inverse of :func:`decode_bytes`)."""
    return decode_bytes(invert_opcodes(opcodes), plaintext)


# --------------------------------------------------------------------------- text form


def _split_items(text: str) -> List[str]:
    """Split at ``;`` and newlines, and at ``,`` outside parentheses, brackets and quotes."""
    items: List[str] = []
    current: List[str] = []
    depth = 0
    quote = ""
    for ch in text:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch in ";\n" or (ch == "," and depth <= 0):
            items.append("".join(current))
            current = []
            depth = 0
            continue
        current.append(ch)
    items.append("".join(current))
    return items


def _number(token: str, key: str, number: int, item: str) -> int:
    if not _NUMBER.fullmatch(token):
        raise ParseError(f"cannot parse operation {number}: {item!r}")
    if len(token) > 32:
        raise ParseError(f"operand of {key} is too long")
    return int(token, 16) if token[:2].lower() == "0x" else int(token, 10)


def _parse_operand(rest: str, key: str, number: int, item: str) -> Optional[Operand]:
    rest = rest.strip()
    if not rest:
        return None
    if rest.startswith("="):
        rest = rest[1:].strip()
        if not rest or rest[0] in "([":
            raise ParseError(f"cannot parse operation {number}: {item!r}")
    elif rest[0] in "([" or rest[-1] in ")]":
        closer = {"(": ")", "[": "]"}.get(rest[0])
        if closer is None or not rest.endswith(closer):
            raise ParseError(f"unbalanced parentheses in operation {number}: {item!r}")
        rest = rest[1:-1].strip()
    if len(rest) >= 2 and rest[0] == rest[-1] and rest[0] in "\"'":
        if key not in KEY_OPCODES:
            raise ParseError(f"operation {key} takes a number, not a quoted key")
        text = rest[1:-1]
        if not text:
            raise ParseError(f"the key of {key} is empty")
        return tuple(text.encode("latin-1") if all(ord(ch) < 256 for ch in text) else text.encode("utf-8"))
    tokens = [token for token in re.split(r"[\s,]+", rest) if token]
    if not tokens:
        raise ParseError(f"cannot parse operation {number}: {item!r}")
    values = [_number(token, key, number, item) for token in tokens]
    if key in KEY_OPCODES:
        if any(value > 0xFF for value in values):
            raise ParseError(f"key bytes of {key} must be 0-255; write 0x12 0x34 or \"text\", not 0x1234")
        return tuple(values)
    if len(values) != 1:
        raise ParseError(f"cannot parse operation {number}: {item!r}")
    return values[0]


def parse_opcodes(text: str) -> Tuple[Op, ...]:
    """Parse ``"xor_const 0x5a; add 3; rol(1); xor_key 0x12 0x34"``-style text.

    Operations are separated by ``;``, ``,`` or newlines; operands are
    decimal or ``0x`` hex and may be written ``name k``, ``name=k`` or
    ``name(k)``.  Keys are byte lists (``xor_key 0x12 0x34``,
    ``xor_key(0x12, 0x34)``, ``xor_key [1, 2, 3]``) or quoted text
    (``xor_key "secret"``).  ``xor`` / ``rotl`` / ``rotr`` are accepted
    aliases.
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, not {type(text).__name__}")
    if len(text) > MAX_DSL_CHARS:
        raise ParseError(f"operation text longer than {MAX_DSL_CHARS} characters")
    ops: List[Tuple[str, Operand]] = []
    for number, item in enumerate(_split_items(text), 1):
        item = item.strip()
        if not item:
            continue
        match = _NAME.fullmatch(item)
        if match is None:
            raise ParseError(f"cannot parse operation {number}: {item!r}")
        name, rest = match.group("name", "rest")
        if rest and not rest[0].isspace() and rest[0] not in "=([":
            raise ParseError(f"cannot parse operation {number}: {item!r}")
        key = _canonical_name(name)
        if key not in OPCODES and key not in KEY_OPCODES and key not in DIRECTIVES:
            raise ParseError(f"unknown operation {name!r} (valid: {_valid_names()})")
        operand = _parse_operand(rest, key, number, item)
        if operand is None:
            required = True if key in KEY_OPCODES else (OPCODES.get(key) or DIRECTIVES[key])[0]
            if required:
                raise ParseError(f"operation {key} needs an operand")
            operand = 0
        ops.append((key, operand))
        if len(ops) > MAX_OPS:
            raise ParseError(f"more than {MAX_OPS} operations")
    return compile_opcodes(ops)


def format_opcodes(opcodes: Sequence[Tuple[str, Operand]]) -> str:
    """Canonical text form; :func:`parse_opcodes` reads it back unchanged."""
    parts = []
    for name, k in compile_opcodes(opcodes):
        if name in KEY_OPCODES:
            parts.append(f"{name} " + " ".join(f"{b:#04x}" for b in k))  # type: ignore[union-attr]
        elif name == "skip":
            parts.append(f"skip {k:#x}")
        elif name in _WORD:
            parts.append(f"{name} {k:#06x}")
        elif (OPCODES.get(name) or DIRECTIVES[name])[0] or k:
            parts.append(f"{name} {k:#04x}")
        else:
            parts.append(name)
    return "; ".join(parts)


# --------------------------------------------------------------------------- splitting and extraction


@dataclass(frozen=True)
class DecodedString:
    """A string found inside a byte buffer: byte ``offset`` / ``length`` within that buffer."""

    offset: int
    length: int
    value: str
    encoding: str


def split_at_nul(data: BytesLike, *, unit: int = 1, min_units: int = 1) -> List[Tuple[int, bytes]]:
    """Cut ``data`` at NUL code units; returns ``(byte offset, chunk)`` for chunks of ``min_units`` or more.

    ``unit`` is the code-unit size (1, 2 or 4); units are aligned to the
    start of ``data`` and a trailing partial unit is ignored.
    """
    raw = as_bytes(data, limit=MAX_DECODE_BYTES, what="data")
    check_int(unit, "unit")
    if unit not in (1, 2, 4):
        raise ValueError(f"unit must be 1, 2 or 4, not {unit}")
    check_int(min_units, "min_units")
    if min_units < 1:
        raise ValueError("min_units must be at least 1")
    usable = len(raw) - len(raw) % unit
    out: List[Tuple[int, bytes]] = []
    if unit == 1:
        pos = 0
        while pos < usable:
            nul = raw.find(b"\x00", pos)
            if nul < 0:
                nul = usable
            if nul - pos >= min_units:
                out.append((pos, raw[pos:nul]))
            pos = nul + 1
        return out
    zero = b"\x00" * unit
    start = 0
    for pos in range(0, usable, unit):
        if raw[pos:pos + unit] == zero:
            if (pos - start) // unit >= min_units:
                out.append((start, raw[start:pos]))
            start = pos + unit
    if (usable - start) // unit >= min_units:
        out.append((start, raw[start:usable]))
    return out


def _printable_runs(chunk: bytes, encoding: str, unit: int) -> Iterator[Tuple[int, int, str]]:
    """Maximal runs of cleanly decoding printable characters: ``(offset, byte length, text)``."""
    decoder = codecs.getincrementaldecoder(encoding)("strict")
    run_start: Optional[int] = None
    run: List[str] = []
    pos = 0
    char_start = 0  # where the character being assembled began
    size = len(chunk)
    while pos < size:
        try:
            out = decoder.decode(chunk[pos:pos + unit])
        except UnicodeDecodeError:
            decoder.reset()
            if run_start is not None:
                yield run_start, char_start - run_start, "".join(run)
                run_start, run = None, []
            pos = char_start + unit
            char_start = pos
            continue
        pos += unit
        if not out:
            continue
        for ch in out:
            if is_printable_char(ch):
                if run_start is None:
                    run_start = char_start
                run.append(ch)
            elif run_start is not None:
                yield run_start, char_start - run_start, "".join(run)
                run_start, run = None, []
        char_start = pos
    if run_start is not None:
        yield run_start, char_start - run_start, "".join(run)


def _mask(raw: bytes, claimed: List[Tuple[int, int]], unit: int) -> bytes:
    """``raw`` with every ``unit``-aligned code unit that touches a claimed range replaced by NUL."""
    masked = bytearray(raw)
    for start, end in claimed:
        lo = start - start % unit
        hi = min(len(masked), end + (-end) % unit)
        masked[lo:hi] = bytes(hi - lo)
    return bytes(masked)


def extract_strings(data: BytesLike, *, min_length: int = 4,
                    min_printable_ratio: float = DEFAULT_MIN_PRINTABLE_RATIO,
                    encodings: Sequence[str] = DEFAULT_ENCODINGS,
                    max_scripts: int = DEFAULT_MAX_SCRIPTS) -> List[DecodedString]:
    """Plausible strings in ``data``, split at NUL boundaries and at undecodable or non-printable characters.

    Encodings with 1-byte code units are tried first; a wider encoding only
    claims bytes no narrower string has claimed, so ASCII text is never
    re-read as UTF-16 noise.  Results are sorted by offset.
    """
    raw = as_bytes(data, limit=MAX_DECODE_BYTES, what="data")
    check_min_length(min_length)
    check_ratio(min_printable_ratio, "min_printable_ratio")
    if isinstance(encodings, str) or not encodings:
        raise ValueError("encodings must be a non-empty sequence of encoding names")
    names: List[str] = []
    for name in encodings:
        canonical = normalize_encoding(name)
        if canonical not in names:
            names.append(canonical)
    names.sort(key=code_unit_size)
    need = max(min_length, 1)
    claimed: List[Tuple[int, int]] = []
    found: List[DecodedString] = []
    for encoding in names:
        unit = code_unit_size(encoding)
        view = _mask(raw, claimed, unit) if claimed else raw
        for chunk_offset, chunk in split_at_nul(view, unit=unit, min_units=need):
            for run_offset, length, text in _printable_runs(chunk, encoding, unit):
                if len(text) < need or not is_plausible_text(text, min_length=need,
                                                             min_printable_ratio=min_printable_ratio,
                                                             max_scripts=max_scripts):
                    continue
                start = chunk_offset + run_offset  # disjoint from every claim: claimed units are masked
                claimed.append((start, start + length))
                found.append(DecodedString(start, length, text, encoding))
    found.sort(key=lambda s: (s.offset, code_unit_size(s.encoding)))
    return found


# --------------------------------------------------------------------------- automatic decode detection


@dataclass(frozen=True)
class DecodeGuess:
    """Operations that turn bytes into text.

    ``coverage`` bytes of the (sampled) data lie in plausible strings after
    decoding (``baseline`` before); ``quality`` / ``baseline_quality`` weigh
    those strings by how text-like their characters are.
    """

    ops: Tuple[Op, ...]
    coverage: int
    baseline: int
    quality: float = 0.0
    baseline_quality: float = 0.0


#: Single-key operations :func:`rank_decodings` tries, simplest first (``sub k`` equals ``add 256 - k``).
_GUESS_OPERATIONS = ("xor_const", "add", "xor_index", "add_index", "sub_index")
_SHORTLIST = 32
#: Decodings are ranked on at most this many leading bytes.
GUESS_SAMPLE_BYTES = 16384
#: Average character weight (see :func:`_char_weight`) the strings of an accepted decoding need.
_MIN_TEXT_QUALITY = 0.7
#: Without a NUL-terminated string, a decoding must put this share of the non-NUL bytes into strings.
_UNTERMINATED_COVERAGE = 0.9
_COMMON_LETTERS = frozenset("etaoinshrdlcumwfgypb")
_COMMON_PUNCTUATION = frozenset(".,:;/-_'\"()!?%\\")
# Byte classes for the quick score: common lowercase letters and space, other lowercase letters, uppercase
# letters, digits, punctuation, NUL, everything else.
_CLASS_WEIGHTS = (1.0, 0.6, 0.6, 0.5, 0.4, 0.4, 0.0)
_BYTE_CLASSES = bytes(
    0 if chr(b) in _COMMON_LETTERS or b == 0x20 else 1 if 0x61 <= b <= 0x7A else 2 if 0x41 <= b <= 0x5A
    else 3 if 0x30 <= b <= 0x39 else 4 if 0x21 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D) else 5 if b == 0 else 6
    for b in range(256))
_TERMINATED_TEXT = re.compile(rb"[a-zA-Z0-9 .]\x00")
#: ``bytes.translate`` tables of ``xor_const k`` and ``add k`` for every key ``k``.
_XOR_TABLES = tuple(bytes(v ^ k for v in range(256)) for k in range(256))
_ADD_TABLES = tuple(bytes((v + k) & 0xFF for v in range(256)) for k in range(256))


def _char_weight(ch: str) -> float:
    """How typical ``ch`` is of decoded text: common lowercase letters and spaces 1, symbols and non-ASCII little."""
    if ch == " " or ch in _COMMON_LETTERS:
        return 1.0
    if not ch.isascii():
        return 0.3 if ch.isalpha() else 0.0
    if ch.isalpha():
        return 0.7
    if ch.isdigit():
        return 0.6
    if ch in _COMMON_PUNCTUATION:
        return 0.5
    return 0.1


def _string_weight(text: str) -> float:
    """Sum of the character weights, halved for letters without a letter next to them (``"W I D E"``) and
    reduced for text dominated by one character (``"eeeeeeee"``: a run of equal bytes)."""
    total = sum(_char_weight(ch) for ch in text)
    share = max(text.count(ch) for ch in set(text)) / len(text)  # of the most frequent character
    if share > 0.5:
        total *= 2.0 * (1.0 - share)
    letters = [i for i, ch in enumerate(text) if ch.isalpha()]
    if not letters:
        return total * 0.5
    joined = sum(1 for i in letters if (i > 0 and text[i - 1].isalpha()) or (i + 1 < len(text)
                                                                              and text[i + 1].isalpha()))
    return total * (0.5 + 0.5 * joined / len(letters))


def _quick_score(data: bytes) -> float:
    """Byte-class score of ``data``, plus a bonus for text followed by a NUL terminator."""
    classes = data.translate(_BYTE_CLASSES)
    score = sum(weight * classes.count(index) for index, weight in enumerate(_CLASS_WEIGHTS) if weight)
    return score + 4.0 * len(_TERMINATED_TEXT.findall(data))


@dataclass(frozen=True)
class _Evaluation:
    coverage: int  # bytes inside plausible strings
    characters: int
    weight: float  # sum of the string weights
    quality: float  # the same, NUL-terminated strings counted twice
    terminated: bool  # at least one string is followed by a NUL terminator


def _evaluate(data: bytes, min_length: int, min_printable_ratio: float, encodings: Sequence[str],
              zeros: Optional[Sequence[int]] = None) -> _Evaluation:
    """Score the plausible strings in ``data``.

    The quality counts every byte of a string (a UTF-16 character counts
    twice, as much as the two 1-byte characters the same bytes would make),
    and a string followed by a NUL terminator twice: a wrong key almost
    never turns the encoded terminator into NUL.  ``zeros`` (prefix counts
    of the NUL bytes of the encoded input) makes every input NUL a decoding
    turned into a character cost more than any character is worth: runs of
    zero padding must not decode into "text".
    """
    coverage = characters = 0
    weight = quality = 0.0
    terminated = False
    for s in extract_strings(data, min_length=min_length, min_printable_ratio=min_printable_ratio,
                             encodings=encodings):
        coverage += s.length
        characters += len(s.value)
        unit = code_unit_size(s.encoding)
        end = s.offset + s.length
        value = _string_weight(s.value)
        if zeros is not None:
            value -= 2.0 * (zeros[end] - zeros[s.offset]) / unit
        weight += value
        if data[end:end + unit] == b"\x00" * unit:
            quality += 2 * unit * value
            terminated = True
        else:
            quality += unit * value
    return _Evaluation(coverage, characters, weight, quality, terminated)


def _candidates(data: bytes) -> Iterator[Tuple[Tuple[int, int, int], Tuple[Op, ...], bytes]]:
    """Every single-key decoding of ``data``: ``((operation rank, key, variant), ops, decoded)``.

    When ``data`` holds NUL bytes, each operation is also tried with
    ``per_string``, which leaves them alone: a terminator written separately
    from the encoded characters stays a terminator.  (For the index
    operations only when every NUL byte is at the end, where restarting the
    index changes nothing.)
    """
    n = len(data)
    xor_tables, add_tables = _XOR_TABLES, _ADD_TABLES
    ramp = bytes(range(256)) * (n // 256 + 2)
    value = int.from_bytes(data, "little")
    residues = min(256, n)
    keep_nul = 0 in data
    text_end = len(data.rstrip(b"\x00"))
    trailing_only = keep_nul and 0 not in data[:text_end]
    per_string: Op = ("per_string", 0)
    for rank, name in enumerate(_GUESS_OPERATIONS):
        for k in range(256):
            if name in ("xor_const", "add"):
                if not k:
                    continue
                table = (xor_tables if name == "xor_const" else add_tables)[k]
                yield (rank, k, 0), ((name, k),), data.translate(table)
                if keep_nul:
                    yield (rank, k, 1), ((name, k), per_string), data.translate(b"\x00" + table[1:])
                continue
            if name == "xor_index":
                decoded = (value ^ int.from_bytes(ramp[k:k + n], "little")).to_bytes(n, "little")
            else:
                out = bytearray(n)
                sign = 1 if name == "add_index" else -1
                for r in range(residues):
                    out[r::256] = data[r::256].translate(add_tables[(sign * (r + k)) & 0xFF])
                decoded = bytes(out)
            yield (rank, k, 0), ((name, k),), decoded
            if trailing_only:
                yield (rank, k, 1), ((name, k), per_string), decoded[:text_end] + bytes(n - text_end)


def rank_decodings(data: BytesLike, *, min_length: int = 4, min_printable_ratio: float = DEFAULT_MIN_PRINTABLE_RATIO,
                   encodings: Sequence[str] = DEFAULT_ENCODINGS, limit: int = 3) -> Tuple[DecodeGuess, ...]:
    """The single-key decodings of ``data`` that clearly turn it into text, best first.

    Every key of ``xor_const``, ``add``, ``xor_index``, ``add_index`` and
    ``sub_index`` is tried; the most text-like decodings by byte classes are
    then scored on the plausible strings they contain: common lowercase
    letters and spaces weigh most, symbols and non-ASCII characters least,
    isolated letters and runs of one character less, strings followed by a
    NUL terminator twice, and characters decoded from runs of NUL bytes
    (padding) count against a decoding.  A decoding is kept when at least
    half of the non-NUL input bytes end up in plausible strings (nine
    tenths when no string is NUL-terminated), its strings average a
    text-like character weight, and its score beats the undecoded data by a
    quarter plus ``min_length``.  The highest score wins (simpler operations
    get a slight edge); ties go to the smaller key.  Longer inputs are
    ranked on their first :data:`GUESS_SAMPLE_BYTES` bytes.
    """
    raw = as_bytes(data, limit=MAX_DECODE_BYTES, what="data")[:GUESS_SAMPLE_BYTES]
    check_min_length(min_length)
    check_ratio(min_printable_ratio, "min_printable_ratio")
    check_int(limit, "limit")
    if limit < 1:
        raise ValueError("limit must be at least 1")
    need = max(min_length, 1)
    nonzero = len(raw) - raw.count(0)
    if nonzero < need:
        return ()
    baseline = _evaluate(raw, need, min_printable_ratio, encodings)
    n = len(raw)
    # Runs of two or more NUL bytes in the input are padding, not encoded text (a single NUL can be a character
    # equal to the key).  Decodings must not get credit for turning them into characters.
    padding = bytearray(n)
    for match in _NUL_RUNS.finditer(raw):
        if match.end() - match.start() >= 2:
            padding[match.start():match.end()] = b"\x01" * (match.end() - match.start())
    zeros = [0] * (n + 1)
    for index, flag in enumerate(padding):
        zeros[index + 1] = zeros[index] + flag
    keep = int.from_bytes(bytes(padding).translate(b"\xff\x00" + bytes(254)), "little") if zeros[n] else 0

    def quick(decoded: bytes) -> float:
        return _quick_score((int.from_bytes(decoded, "little") & keep).to_bytes(n, "little") if keep else decoded)

    shortlist = sorted(((-quick(decoded), order, op, decoded) for order, op, decoded in _candidates(raw)),
                       key=lambda item: (item[0], item[1]))[:_SHORTLIST]
    guesses = []
    for _score, order, ops, decoded in shortlist:
        found = _evaluate(decoded, need, min_printable_ratio, encodings, zeros)
        coverage_needed = 0.5 if found.terminated else _UNTERMINATED_COVERAGE
        if (found.coverage >= coverage_needed * nonzero and found.quality >= 1.25 * baseline.quality + need
                and found.weight >= _MIN_TEXT_QUALITY * found.characters):
            ranked = found.quality * (1.0 - 0.02 * order[0])
            guesses.append((-round(ranked, 6), order, DecodeGuess(
                ops, found.coverage, baseline.coverage, round(found.quality, 3), round(baseline.quality, 3))))
    guesses.sort(key=lambda item: (item[0], item[1]))
    return tuple(guess for _q, _o, guess in guesses[:limit])


def guess_decoding(data: BytesLike, **options: object) -> Optional[DecodeGuess]:
    """The best decoding from :func:`rank_decodings`, or ``None`` when no single-key operation fits."""
    ranked = rank_decodings(data, **options)  # type: ignore[arg-type]
    return ranked[0] if ranked else None


# --------------------------------------------------------------------------- stack frames


@dataclass(frozen=True)
class StackWrite:
    """``data`` written at stack ``offset`` by the instruction at ``address`` (later writes win)."""

    offset: int
    data: bytes
    address: int = 0

    def __post_init__(self) -> None:
        check_int(self.offset, "offset")
        check_int(self.address, "address")
        if not -(1 << 63) <= self.offset < 1 << 63:
            raise ValueError("stack offset does not fit 64 bits")
        if not 0 <= self.address <= MAX_ADDRESS:
            raise ValueError("address is not a 64-bit address")
        if not isinstance(self.data, (bytes, bytearray, memoryview)):
            raise TypeError(f"data must be bytes-like, not {type(self.data).__name__}")
        data = bytes(self.data)
        if not 1 <= len(data) <= MAX_WRITE_BYTES:
            raise ValueError(f"a stack write holds 1 to {MAX_WRITE_BYTES} bytes, not {len(data)}")
        object.__setattr__(self, "data", data)

    @classmethod
    def from_int(cls, offset: int, size: int, value: int, address: int = 0,
                 byteorder: str = "little") -> "StackWrite":
        """A write of the low ``size`` bytes of ``value`` (negative values are two's complement)."""
        check_int(size, "size")
        check_int(value, "value")
        if not 1 <= size <= MAX_WRITE_BYTES:
            raise ValueError(f"size must be 1 to {MAX_WRITE_BYTES} bytes, not {size}")
        if byteorder not in ("little", "big"):
            raise ValueError(f"byteorder must be 'little' or 'big', not {byteorder!r}")
        masked = value & ((1 << (8 * size)) - 1)
        return cls(offset, masked.to_bytes(size, byteorder), address)


@dataclass(frozen=True)
class StackBlob:
    """Contiguous written stack bytes; ``sources[i]`` is the index of the write that produced ``data[i]``."""

    offset: int
    data: bytes
    sources: Tuple[int, ...]


@dataclass(frozen=True)
class StackString:
    """A string recovered from a stack frame."""

    offset: int  # stack offset of the first byte
    value: str
    encoding: str
    length: int  # bytes
    address: int  # earliest instruction (in write order) that wrote one of its bytes
    decoded: bool  # True when decode operations were applied
    overwritten: bool = False  # True when a later write replaced (part of) it


class Recorded(tuple):  # type: ignore[type-arg]
    """A tuple (of overwritten block versions, or of the strings recovered from them) that also says, in
    ``unrecorded``, how many overwrites came after :data:`MAX_SNAPSHOTS` versions or
    :data:`_MAX_SNAPSHOT_BUILD_BYTES` bytes of them were recorded: the versions those overwrites replaced were
    not recorded, so their strings were not examined (0: every overwrite was recorded)."""

    unrecorded: int

    def __new__(cls, items: Iterable[object] = (), unrecorded: int = 0) -> "Recorded":
        self = super().__new__(cls, items)
        self.unrecorded = unrecorded
        return self


@dataclass(frozen=True)
class BlockDecoding:
    """The decoding :func:`recover_stack_strings_auto` chose for the block at stack ``offset``."""

    offset: int
    length: int
    guess: DecodeGuess


def _materialize(writes: Iterable[StackWrite]) -> List[StackWrite]:
    items: List[StackWrite] = []
    for index, write in enumerate(writes):
        if index >= MAX_WRITES:
            raise ParseError(f"more than {MAX_WRITES} stack writes")
        if not isinstance(write, StackWrite):
            raise TypeError(f"stack write {index} is a {type(write).__name__}, not a StackWrite")
        items.append(write)
    return items


def _check_max_bytes(max_bytes: int) -> None:
    check_int(max_bytes, "max_bytes")
    if not 1 <= max_bytes <= MAX_STACK_BYTES:
        raise ValueError(f"max_bytes must be between 1 and {MAX_STACK_BYTES}")


def _blobs(cells: Dict[int, Tuple[int, int]]) -> Tuple[StackBlob, ...]:
    blobs: List[StackBlob] = []
    run: List[int] = []
    for offset in sorted(cells):
        if run and offset != run[-1] + 1:
            blobs.append(_blob(run, cells))
            run = []
        run.append(offset)
    if run:
        blobs.append(_blob(run, cells))
    return tuple(blobs)


def assemble_stack_writes(writes: Iterable[StackWrite], *,
                          max_bytes: int = MAX_STACK_BYTES) -> Tuple[StackBlob, ...]:
    """Apply ``writes`` in order (later writes overwrite earlier bytes) and return the contiguous blocks."""
    return assemble_stack_history(writes, max_bytes=max_bytes)[0]


class _Blocks:
    """Contiguous runs of written stack cells as a union-find forest.

    Each root keeps its block's bounds and the cells of the block that the
    overwrite in progress replaced (its dirty cells).  Blocks only grow and
    merge, so every query and update is close to constant time.
    """

    __slots__ = ("parent", "size", "bounds", "dirty")

    def __init__(self) -> None:
        self.parent: Dict[int, int] = {}
        self.size: Dict[int, int] = {}
        self.bounds: Dict[int, Tuple[int, int]] = {}
        self.dirty: Dict[int, Set[int]] = {}

    def find(self, cell: int) -> int:
        root = cell
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[cell] != root:  # path compression
            self.parent[cell], cell = root, self.parent[cell]
        return root

    def add(self, cell: int) -> None:
        """A cell written for the first time: its own block, joined to the blocks next to it."""
        self.parent[cell] = cell
        self.size[cell] = 1
        self.bounds[cell] = (cell, cell)
        for neighbour in (cell - 1, cell + 1):
            if neighbour in self.parent:
                self._union(cell, neighbour)

    def _union(self, a: int, b: int) -> None:
        big, small = self.find(a), self.find(b)
        if big == small:  # pragma: no cover - a new cell joins two different blocks
            return
        if self.size[big] < self.size[small]:
            big, small = small, big
        self.parent[small] = big
        self.size[big] += self.size.pop(small)
        (lo, hi), (other_lo, other_hi) = self.bounds[big], self.bounds.pop(small)
        self.bounds[big] = (min(lo, other_lo), max(hi, other_hi))
        moved = self.dirty.pop(small, None)
        if moved:
            kept = self.dirty.get(big)
            if kept is None or len(kept) < len(moved):
                moved, kept = kept or set(), moved
                self.dirty[big] = kept
            kept.update(moved)

    def mark_dirty(self, cell: int) -> None:
        self.dirty.setdefault(self.find(cell), set()).add(cell)


def assemble_stack_history(writes: Iterable[StackWrite], *, max_bytes: int = MAX_STACK_BYTES,
                           ) -> Tuple[Tuple[StackBlob, ...], Recorded]:
    """``(final blocks, overwritten blocks)`` of ``writes`` applied in order.

    A write that replaces a non-NUL byte with a different non-NUL byte (a
    buffer reused for another string) starts or continues an overwrite.  The
    contiguous block around it is recorded as it was just before when the
    overwrite starts: when nothing in the block has been overwritten yet, or
    when the write replaces a byte that was itself written by the current
    overwrite (a third string over the second).  The writes that complete an
    overwrite in several stores therefore record no half-replaced versions.
    Writing a NUL terminator or zeroing a buffer records nothing.  At most
    :data:`MAX_SNAPSHOTS` distinct versions are kept, and recording stops
    once :data:`_MAX_SNAPSHOT_BUILD_BYTES` bytes of versions were assembled;
    the overwritten blocks are a :class:`Recorded` whose ``unrecorded``
    counts the overwrites after that.
    """
    _check_max_bytes(max_bytes)
    items = _materialize(writes)
    cells: Dict[int, Tuple[int, int]] = {}
    blocks = _Blocks()  # with the cells replaced by the overwrite in progress of each block
    snapshots: List[StackBlob] = []
    seen = set()
    built = 0
    unrecorded = 0
    for index, write in enumerate(items):
        replaced = []
        for k, value in enumerate(write.data):
            old = cells.get(write.offset + k)
            if old is not None and old[0] and value and old[0] != value:
                replaced.append(write.offset + k)
        if replaced:
            root = blocks.find(replaced[0])
            dirty = blocks.dirty.get(root)
            if not dirty or replaced[0] in dirty:
                if dirty:
                    dirty.clear()
                if len(snapshots) < MAX_SNAPSHOTS and built < _MAX_SNAPSHOT_BUILD_BYTES:
                    lo, hi = blocks.bounds[root]
                    built += hi - lo + 1
                    blob = _blob(range(lo, hi + 1), cells)
                    if (blob.offset, blob.data) not in seen:
                        seen.add((blob.offset, blob.data))
                        snapshots.append(blob)
                else:
                    unrecorded += 1  # past the caps: the version this overwrite replaces is not recorded
            for cell in replaced:
                blocks.mark_dirty(cell)
        for k, value in enumerate(write.data):
            cell = write.offset + k
            if cell not in cells:
                blocks.add(cell)
            cells[cell] = (value, index)
        if len(cells) > max_bytes:
            raise ParseError(f"stack writes cover more than {max_bytes} bytes")
    return _blobs(cells), Recorded(snapshots, unrecorded)


def _blob(run: Sequence[int], cells: Dict[int, Tuple[int, int]]) -> StackBlob:
    return StackBlob(run[0], bytes(cells[o][0] for o in run), tuple(cells[o][1] for o in run))


def _blob_strings(blob: StackBlob, data: bytes, items: Sequence[StackWrite], decoded: bool, overwritten: bool,
                  min_length: int, min_printable_ratio: float, encodings: Sequence[str]) -> List[StackString]:
    found = []
    for s in extract_strings(data, min_length=min_length, min_printable_ratio=min_printable_ratio,
                             encodings=encodings):
        first = min(blob.sources[s.offset:s.offset + s.length])
        found.append(StackString(blob.offset + s.offset, s.value, s.encoding, s.length, items[first].address,
                                 decoded, overwritten))
    return found


def _unique(found: List[StackString]) -> Tuple[StackString, ...]:
    final = {(s.offset, s.value, s.encoding) for s in found if not s.overwritten}
    out: List[StackString] = []
    seen = set()
    for s in found:
        key = (s.offset, s.value, s.encoding)
        if (s.overwritten and key in final) or (key, s.overwritten) in seen:
            continue
        seen.add((key, s.overwritten))
        out.append(s)
    out.sort(key=lambda s: (s.offset, s.encoding, s.overwritten, s.address))
    return tuple(out)


def _blocks_until_cancelled(final: Tuple[StackBlob, ...], overwritten: Tuple[StackBlob, ...],
                            should_cancel: Optional[Callable[[], bool]]) -> Iterator[Tuple[StackBlob, bool]]:
    """``(block, overwritten)`` for every final, then every overwritten block; stops when ``should_cancel()``."""
    for blobs, flag in ((final, False), (overwritten, True)):
        for blob in blobs:
            if should_cancel is not None and should_cancel():
                return
            yield blob, flag


def recover_stack_strings(writes: Iterable[StackWrite], *, opcodes: Optional[Sequence[Tuple[str, Operand]]] = None,
                          min_length: int = 4, min_printable_ratio: float = DEFAULT_MIN_PRINTABLE_RATIO,
                          encodings: Sequence[str] = DEFAULT_ENCODINGS,
                          should_cancel: Optional[Callable[[], bool]] = None) -> Recorded:
    """Strings in the stack blocks built by ``writes``, optionally after decode ``opcodes``.

    Overwritten versions of a block (see :func:`assemble_stack_history`)
    are searched too; their strings are marked ``overwritten`` unless the
    final block holds the same string.  The result is a :class:`Recorded`
    tuple: ``unrecorded`` counts the overwrites past the version caps, whose
    replaced versions were not searched.  Index-dependent operations count
    from the first byte of each contiguous block (see the ``skip`` and
    ``per_string`` directives).  ``should_cancel`` is polled before each
    block; once it returns true, the strings of the blocks done so far are
    returned.  Raises :class:`ParseError` for malformed ``opcodes`` and for
    writes above the caps.
    """
    items = _materialize(writes)
    ops = compile_opcodes(opcodes) if opcodes is not None else ()
    final, overwritten = assemble_stack_history(items)
    found: List[StackString] = []
    for blob, flag in _blocks_until_cancelled(final, overwritten, should_cancel):
        found += _blob_strings(blob, _run(ops, blob.data), items, bool(ops), flag, min_length,
                               min_printable_ratio, encodings)
    return Recorded(_unique(found), overwritten.unrecorded)


def recover_stack_strings_auto(writes: Iterable[StackWrite], *, min_length: int = 4,
                               min_printable_ratio: float = DEFAULT_MIN_PRINTABLE_RATIO,
                               encodings: Sequence[str] = DEFAULT_ENCODINGS,
                               should_cancel: Optional[Callable[[], bool]] = None,
                               ) -> Tuple[Recorded, Tuple[BlockDecoding, ...]]:
    """Like :func:`recover_stack_strings`, with each block decoded by its own :func:`guess_decoding`.

    Blocks without a convincing decoding contribute their undecoded
    strings.  Returns the strings (a :class:`Recorded`, as
    :func:`recover_stack_strings` does) and the decoding chosen for each block
    (of the blocks done so far when ``should_cancel``, polled before each
    block, returns true).
    """
    items = _materialize(writes)
    final, overwritten = assemble_stack_history(items)
    found: List[StackString] = []
    chosen: List[BlockDecoding] = []
    for blob, flag in _blocks_until_cancelled(final, overwritten, should_cancel):
        guess = guess_decoding(blob.data, min_length=min_length, min_printable_ratio=min_printable_ratio,
                               encodings=encodings)
        data = blob.data if guess is None else _run(guess.ops, blob.data)
        if guess is not None and not flag:
            chosen.append(BlockDecoding(blob.offset, len(blob.data), guess))
        found += _blob_strings(blob, data, items, guess is not None, flag, min_length, min_printable_ratio,
                               encodings)
    return Recorded(_unique(found), overwritten.unrecorded), tuple(chosen)
