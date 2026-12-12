"""``std::basic_string`` objects of the three major C++ standard libraries.

Every layout is supported for 1-, 2- and 4-byte characters (``char``,
``wchar_t`` / ``char16_t`` on Windows, ``wchar_t`` / ``char32_t`` elsewhere)
and for little- and big-endian targets.  Only the memory layout of the
objects is used, so that strings in a binary can be read; this module
contains no code of these libraries.  The layouts, with field names as the
libraries' public headers and debug information show them (P = pointer size,
C = character size; sizes and capacities count characters):

* **MSVC** (Microsoft STL ``basic_string``; 16 + 2P bytes)::

      union { CharT _Buf[16 / C]; CharT* _Ptr; }  _Bx
      size_t _Mysize
      size_t _Myres          capacity; small-string mode iff _Myres < 16 / C

  A small string keeps its characters in ``_Buf`` with capacity 16 / C - 1
  (15, 7 or 3); a large one points ``_Ptr`` at a heap buffer.
  ``msvc-debug`` is the same layout after the ``_Container_proxy*`` that
  iterator debugging adds in front.

* **libstdc++, C++11 ABI** (GCC 5+ default; 2P + 16 bytes)::

      CharT* _M_p
      size_t _M_string_length
      union { CharT _M_local_buf[16 / C]; size_t _M_allocated_capacity; }

  Short iff ``_M_p`` points at ``_M_local_buf`` inside the object itself;
  the local capacity is 15 / C (15, 7 or 3).

* **libstdc++, copy-on-write ABI** (``_GLIBCXX_USE_CXX11_ABI=0``; P bytes):
  one pointer to the characters, preceded by ``_Rep { size_t _M_length;
  size_t _M_capacity; int _M_refcount; }`` (24 bytes on 64-bit, 12 on
  32-bit).

* **libc++** (LLVM; 3P bytes).  ``__min_cap`` = (3P - 1) / C, at least 2.
  Default ABI: the first byte holds the ``is_long`` flag (bit 0 on
  little-endian targets, bit 7 on big-endian ones) and the short size (in the
  other 7 bits); short characters follow at byte C.  Long:
  ``{size_t cap | is_long; size_t size; CharT* data}`` where ``cap`` is the
  allocation size (capacity + 1).  ``libc++-alt``
  (``_LIBCPP_ABI_ALTERNATE_STRING_LAYOUT``) mirrors it: long is ``{data,
  size, cap | is_long}`` with the flag in the most significant bit on
  little-endian targets (least significant on big-endian ones), and a short
  string keeps its characters from byte 0 and its size in the last byte.

Every layout keeps a NUL character after the characters; it is required.
"""

from __future__ import annotations

import struct
from types import MappingProxyType
from typing import Optional, Tuple, Union

from .encodings import code_unit_size, decode, encode, normalize_encoding
from .errors import ParseError
from .limits import (DEFAULT_MAX_BYTES, check_base, check_bool, check_byteorder, check_max_bytes, check_min_length,
                     check_offset)
from .models import RecognizedString, value_or_none
from .reader import MAX_ADDRESS, ByteReader, BytesLike, FlatMemory, Memory, check_int, read_exact

__all__ = [
    "ARCH_POINTER_SIZES",
    "BIG_ENDIAN_ARCHS",
    "CHAR_SIZES",
    "COMPILERS",
    "KIND",
    "KIND_U16",
    "KIND_U32",
    "KINDS",
    "LAYOUTS",
    "arch_byteorder",
    "build_std_string",
    "char_encoding",
    "detect_sso_layout",
    "expand_compiler",
    "libcxx_min_cap",
    "object_size",
    "parse_std_string",
    "pointer_size",
    "read_std_string",
]

KIND = "std-string"
KIND_U16 = "std-u16string"
KIND_U32 = "std-u32string"
#: Result kind by character size.
KINDS = MappingProxyType({1: KIND, 2: KIND_U16, 4: KIND_U32})
CHAR_SIZES = (1, 2, 4)

#: Binary Ninja architecture names (and common aliases) and their pointer sizes.
ARCH_POINTER_SIZES = MappingProxyType({
    "x86": 4, "i386": 4, "i686": 4, "x86_32": 4, "armv7": 4, "arm": 4, "thumb2": 4, "mipsel32": 4, "rv32gc": 4,
    "x86_64": 8, "x64": 8, "amd64": 8, "aarch64": 8, "arm64": 8, "mipsel64": 8, "rv64gc": 8,
    "mips32": 4, "mips": 4, "mips64": 8, "ppc": 4, "powerpc": 4, "ppc32": 4, "ppc64": 8, "ppc_le": 4,
    "ppc64_le": 8, "ppc64le": 8, "sparc": 4, "sparc64": 8, "armv7eb": 4, "thumb2eb": 4, "aarch64_be": 8,
    "m68k": 4, "s390x": 8,
})
#: The big-endian names of :data:`ARCH_POINTER_SIZES`.
BIG_ENDIAN_ARCHS = frozenset({"mips32", "mips", "mips64", "ppc", "powerpc", "ppc32", "ppc64", "sparc", "sparc64",
                              "armv7eb", "thumb2eb", "aarch64_be", "m68k", "s390x"})

#: Exact layouts, in the order a multi-layout compiler name tries them.
LAYOUTS = ("msvc", "msvc-debug", "libstdc++-cxx11", "libstdc++-cow", "libc++", "libc++-alt")

#: Accepted ``compiler`` values and the layouts each one tries.
COMPILERS = MappingProxyType({
    "msvc": ("msvc",),
    "msvc-debug": ("msvc-debug",),
    "libstdc++": ("libstdc++-cxx11", "libstdc++-cow"),
    "libstdc++-cxx11": ("libstdc++-cxx11",),
    "libstdc++-cow": ("libstdc++-cow",),
    "libc++": ("libc++",),
    "libc++-alt": ("libc++-alt",),
})

_BUFFER_BYTES = 16  # MSVC _Buf and libstdc++ _M_local_buf


def _check_char_size(char_size: object) -> int:
    check_int(char_size, "char_size")
    if char_size not in CHAR_SIZES:
        raise ValueError(f"char_size must be 1, 2 or 4, not {char_size}")
    return char_size  # type: ignore[return-value]


def char_encoding(char_size: int, byteorder: str = "little", narrow: str = "utf-8") -> str:
    """Codec for characters of ``char_size`` bytes (``narrow`` for 1-byte characters)."""
    _check_char_size(char_size)
    check_byteorder(byteorder)
    if char_size == 1:
        return narrow
    suffix = "be" if byteorder == "big" else "le"
    return f"utf-16-{suffix}" if char_size == 2 else f"utf-32-{suffix}"


def pointer_size(arch: Union[str, int]) -> int:
    """Pointer size for an architecture name (or 4 / 8 given directly)."""
    if isinstance(arch, bool):
        raise TypeError("arch must be an architecture name or a pointer size")
    if isinstance(arch, int):
        if arch not in (4, 8):
            raise ValueError(f"pointer size must be 4 or 8, not {arch}")
        return arch
    if not isinstance(arch, str):
        raise TypeError(f"arch must be a str or int, not {type(arch).__name__}")
    size = ARCH_POINTER_SIZES.get(arch.strip().lower())
    if size is None:
        raise ValueError(f"unsupported architecture {arch!r} (known: {', '.join(sorted(ARCH_POINTER_SIZES))})")
    return size


def arch_byteorder(arch: str) -> str:
    """``"big"`` for the big-endian names of :data:`ARCH_POINTER_SIZES`, else ``"little"``."""
    pointer_size(arch)
    return "big" if arch.strip().lower() in BIG_ENDIAN_ARCHS else "little"


def expand_compiler(compiler: str) -> Tuple[str, ...]:
    """Layouts tried for ``compiler`` (``"libstdc++"`` tries the C++11 ABI, then copy-on-write)."""
    if not isinstance(compiler, str):
        raise TypeError(f"compiler must be a str, not {type(compiler).__name__}")
    layouts = COMPILERS.get(compiler.strip().lower())
    if layouts is None:
        raise ValueError(f"unknown compiler {compiler!r} (use one of {', '.join(COMPILERS)})")
    return layouts


def object_size(arch: Union[str, int], compiler: str) -> int:
    """Size of the ``std::basic_string`` object; for ``"libstdc++"`` the C++11-ABI size."""
    p = pointer_size(arch)
    layout = expand_compiler(compiler)[0]
    return {"msvc": 16 + 2 * p, "msvc-debug": 16 + 3 * p, "libstdc++-cxx11": 2 * p + 16, "libstdc++-cow": p,
            "libc++": 3 * p, "libc++-alt": 3 * p}[layout]


def libcxx_min_cap(p: int, char_size: int) -> int:
    """libc++ ``__min_cap``: characters the short buffer holds, terminator included."""
    value = (3 * p - 1) // char_size
    return value if value > 2 else 2


class _Options:
    __slots__ = ("base", "memory", "encoding", "min_length", "max_bytes", "allow_nul", "char_size", "byteorder")

    def __init__(self, base: int, memory: Memory, encoding: str, min_length: int, max_bytes: int,
                 allow_nul: bool, char_size: int = 1, byteorder: str = "little") -> None:
        self.base = base
        self.memory = memory
        self.encoding = encoding
        self.min_length = min_length
        self.max_bytes = max_bytes
        self.allow_nul = allow_nul
        self.char_size = char_size
        self.byteorder = byteorder


def _codec(opts: _Options) -> str:
    return char_encoding(opts.char_size, opts.byteorder, opts.encoding)


def _finish(layout: str, variant: str, offset: int, size_of_object: int, chars: bytes, data_start: int, size: int,
            capacity: int, opts: _Options, extra: Tuple[Tuple[str, object], ...] = ()) -> RecognizedString:
    codec = _codec(opts)
    text = decode(chars, codec, "std::string")
    if not opts.allow_nul and "\x00" in text:
        raise ParseError("std::string contains an embedded NUL character")
    if len(text) < opts.min_length:
        raise ParseError(f"std::string has {len(text)} characters; at least {opts.min_length} are required")
    family = "libstdc++" if layout.startswith("libstdc++") else layout
    details = (("layout", f"{family}-{variant}"), ("size", size), ("capacity", capacity)) + extra
    if opts.char_size != 1:
        details += (("char_size", opts.char_size),)
    if opts.byteorder == "big":
        details += (("byteorder", "big"),)
    start = opts.base + offset
    return RecognizedString(KINDS[opts.char_size], text, start, start + size_of_object, start, data_start,
                            size * opts.char_size, codec, details)  # type: ignore[arg-type]


def _uint(reader: ByteReader, offset: int, p: int, opts: _Options, what: str = "integer") -> int:
    return reader.uint(offset, p, opts.byteorder, what)


def _terminated_at(reader: ByteReader, offset: int, opts: _Options) -> bool:
    return reader.bytes_at(offset, opts.char_size) == b"\x00" * opts.char_size


def _heap_chars(opts: _Options, pointer: int, size: int, what: str) -> bytes:
    if pointer == 0:
        raise ParseError(f"{what} data pointer is NULL")
    n = opts.char_size
    raw = read_exact(opts.memory, pointer, (size + 1) * n, f"{what} characters")
    if raw[-n:] != b"\x00" * n:
        raise ParseError(f"{what} characters are not NUL-terminated at their size")
    return raw[:-n]


def _check_size(size: int, capacity: int, opts: _Options, p: int, what: str) -> None:
    if size > capacity:
        raise ParseError(f"{what} size {size:#x} exceeds its capacity {capacity:#x}")
    if capacity >= 1 << (8 * p - 1):
        raise ParseError(f"{what} capacity {capacity:#x} is impossibly large")
    if size * opts.char_size > opts.max_bytes:
        raise ParseError(f"{what} size {size:#x} exceeds the {opts.max_bytes:#x}-byte cap")


def _msvc(reader: ByteReader, offset: int, p: int, opts: _Options, debug: bool) -> RecognizedString:
    layout = "msvc-debug" if debug else "msvc"
    total = 16 + (3 if debug else 2) * p
    reader.require(offset, total, "MSVC std::string")
    n = opts.char_size
    buf_size = _BUFFER_BYTES // n
    obj = offset
    extra: Tuple[Tuple[str, object], ...] = ()
    if debug:
        proxy = _uint(reader, offset, p, opts)
        if proxy == 0:
            raise ParseError("MSVC debug std::string has a NULL _Container_proxy")
        extra = (("proxy", proxy),)
        obj = offset + p
    size = _uint(reader, obj + 16, p, opts)
    capacity = _uint(reader, obj + 16 + p, p, opts)
    if capacity < buf_size - 1:
        raise ParseError(f"MSVC std::string capacity {capacity} is below the small-string capacity {buf_size - 1}")
    _check_size(size, capacity, opts, p, "MSVC std::string")
    if capacity < buf_size:
        if not _terminated_at(reader, obj + size * n, opts):
            raise ParseError("MSVC small string is not NUL-terminated at its size")
        return _finish(layout, "sso", offset, total, reader.bytes_at(obj, size * n), opts.base + obj, size, capacity,
                       opts, extra)
    pointer = _uint(reader, obj, p, opts)
    chars = _heap_chars(opts, pointer, size, "MSVC std::string")
    return _finish(layout, "heap", offset, total, chars, pointer, size, capacity, opts, extra)


def _libstdcxx_cxx11(reader: ByteReader, offset: int, p: int, opts: _Options) -> RecognizedString:
    total = 2 * p + 16
    reader.require(offset, total, "libstdc++ std::string")
    n = opts.char_size
    local_capacity = (_BUFFER_BYTES - 1) // n
    pointer = _uint(reader, offset, p, opts)
    size = _uint(reader, offset + p, p, opts)
    local = offset + 2 * p
    if pointer == opts.base + local:
        if size > local_capacity:
            raise ParseError(f"libstdc++ local string size {size} exceeds {local_capacity}")
        if not _terminated_at(reader, local + size * n, opts):
            raise ParseError("libstdc++ local string is not NUL-terminated at its size")
        return _finish("libstdc++-cxx11", "sso", offset, total, reader.bytes_at(local, size * n), opts.base + local,
                       size, local_capacity, opts)
    capacity = _uint(reader, local, p, opts)
    if capacity <= local_capacity:
        raise ParseError(f"libstdc++ heap string capacity {capacity} would fit the local buffer")
    _check_size(size, capacity, opts, p, "libstdc++ std::string")
    chars = _heap_chars(opts, pointer, size, "libstdc++ std::string")
    return _finish("libstdc++-cxx11", "heap", offset, total, chars, pointer, size, capacity, opts)


def _libstdcxx_cow(reader: ByteReader, offset: int, p: int, opts: _Options) -> RecognizedString:
    pointer = reader.uint(offset, p, opts.byteorder, what="libstdc++ COW pointer")
    if pointer == 0:
        raise ParseError("libstdc++ COW std::string pointer is NULL")
    rep_size = 24 if p == 8 else 12
    if pointer < rep_size:
        raise ParseError(f"libstdc++ COW pointer {pointer:#x} leaves no room for its _Rep header")
    rep = read_exact(opts.memory, pointer - rep_size, rep_size, "libstdc++ _Rep header")
    order = opts.byteorder
    length = int.from_bytes(rep[0:p], order)
    capacity = int.from_bytes(rep[p:2 * p], order)
    refcount = struct.unpack_from(">i" if order == "big" else "<i", rep, 2 * p)[0]
    if refcount < -1:
        raise ParseError(f"libstdc++ _Rep reference count {refcount} is below -1")
    _check_size(length, capacity, opts, p, "libstdc++ COW std::string")
    chars = _heap_chars(opts, pointer, length, "libstdc++ COW std::string")
    return _finish("libstdc++-cow", "cow", offset, p, chars, pointer, length, capacity, opts,
                   (("refcount", refcount),))


def _libcxx(reader: ByteReader, offset: int, p: int, opts: _Options, alternate: bool) -> RecognizedString:
    layout = "libc++-alt" if alternate else "libc++"
    total = 3 * p
    reader.require(offset, total, "libc++ std::string")
    n = opts.char_size
    min_cap = libcxx_min_cap(p, n)
    # The is_long flag is the low bit for the default layout on little-endian targets and for the alternate
    # layout on big-endian ones; otherwise it is the high bit.
    low_flag = alternate == (opts.byteorder == "big")
    flag_byte = reader.u8(offset + total - 1 if alternate else offset)
    if not flag_byte & (0x01 if low_flag else 0x80):
        size = flag_byte >> 1 if low_flag else flag_byte & 0x7F
        if size > min_cap - 1:
            raise ParseError(f"libc++ short string size {size} exceeds {min_cap - 1}")
        data_at = offset if alternate else offset + n
        if not _terminated_at(reader, data_at + size * n, opts):
            raise ParseError("libc++ short string is not NUL-terminated at its size")
        return _finish(layout, "short", offset, total, reader.bytes_at(data_at, size * n), opts.base + data_at,
                       size, min_cap - 1, opts)
    cap_at, data_field = (offset + 2 * p, offset) if alternate else (offset, offset + 2 * p)
    mask = 1 if low_flag else 1 << (8 * p - 1)
    allocation = _uint(reader, cap_at, p, opts) & ~mask
    if allocation == 0:
        raise ParseError("libc++ long string has a zero allocation size")
    capacity = allocation - 1
    size = _uint(reader, offset + p, p, opts)
    pointer = _uint(reader, data_field, p, opts)
    if capacity < min_cap:
        raise ParseError(f"libc++ long string capacity {capacity} would fit the short buffer")
    _check_size(size, capacity, opts, p, "libc++ std::string")
    chars = _heap_chars(opts, pointer, size, "libc++ std::string")
    return _finish(layout, "long", offset, total, chars, pointer, size, capacity, opts)


def _read_layout(reader: ByteReader, offset: int, p: int, layout: str, opts: _Options) -> RecognizedString:
    if layout == "msvc":
        return _msvc(reader, offset, p, opts, False)
    if layout == "msvc-debug":
        return _msvc(reader, offset, p, opts, True)
    if layout == "libstdc++-cxx11":
        return _libstdcxx_cxx11(reader, offset, p, opts)
    if layout == "libstdc++-cow":
        return _libstdcxx_cow(reader, offset, p, opts)
    return _libcxx(reader, offset, p, opts, layout == "libc++-alt")


def _make_options(reader: ByteReader, base: int, memory: Optional[Memory], encoding: str, min_length: int,
                  max_bytes: int, allow_nul: bool, char_size: int, byteorder: str) -> _Options:
    canonical = normalize_encoding(encoding)
    if code_unit_size(canonical) != 1:
        raise ValueError(f"encoding is for 1-byte characters; {canonical} does not fit (use char_size)")
    check_base(base)
    source = memory if memory is not None else FlatMemory(reader.data, base)
    return _Options(base, source, canonical, check_min_length(min_length), check_max_bytes(max_bytes),
                    check_bool(allow_nul, "allow_nul"), _check_char_size(char_size), check_byteorder(byteorder))


def _read_any(reader: ByteReader, offset: int, p: int, layouts: Tuple[str, ...], opts: _Options) -> RecognizedString:
    errors = []
    for layout in layouts:
        try:
            return _read_layout(reader, offset, p, layout, opts)
        except ParseError as exc:
            errors.append(f"{layout}: {exc}")
    raise ParseError("; ".join(errors))


def read_std_string(data: BytesLike, offset: int, arch: Union[str, int], compiler: str, *, base: int = 0,
                    memory: Optional[Memory] = None, encoding: str = "utf-8", min_length: int = 0,
                    max_bytes: int = DEFAULT_MAX_BYTES, allow_nul: bool = False, char_size: int = 1,
                    byteorder: str = "little") -> RecognizedString:
    """Read the ``std::basic_string`` object at ``offset``.

    ``base`` is the virtual address of ``data``; heap characters are read
    through ``memory`` (default: ``data`` itself mapped at ``base``).
    ``encoding`` decodes 1-byte characters; 2- and 4-byte characters
    (``char_size``) are UTF-16 / UTF-32 in ``byteorder``.  The detected layout
    is in ``details["layout"]``.
    """
    reader = ByteReader(data)
    p = pointer_size(arch)
    layouts = expand_compiler(compiler)
    opts = _make_options(reader, base, memory, encoding, min_length, max_bytes, allow_nul, char_size, byteorder)
    return _read_any(reader, check_offset(offset), p, layouts, opts)


def detect_sso_layout(data: BytesLike, offset: int, arch: Union[str, int], compiler: str,
                      **options: object) -> Optional[str]:
    """Which layout the ``std::string`` at ``offset`` uses, or ``None`` when it is not a valid object.

    Returns one of ``msvc-sso``, ``msvc-heap``, ``msvc-debug-sso``,
    ``msvc-debug-heap``, ``libstdc++-sso``, ``libstdc++-heap``,
    ``libstdc++-cow``, ``libc++-short``, ``libc++-long``,
    ``libc++-alt-short`` or ``libc++-alt-long``.
    """
    try:
        return str(read_std_string(data, offset, arch, compiler, **options).detail("layout"))  # type: ignore[arg-type]
    except ParseError:
        return None


def parse_std_string(data: BytesLike, offset: int, arch: Union[str, int], compiler: str,
                     **options: object) -> Optional[str]:
    """Characters of the ``std::string`` at ``offset``, or ``None``."""
    return value_or_none(read_std_string, data, offset, arch, compiler, **options)


# --------------------------------------------------------------------------- builder


def _pack(value: int, p: int, byteorder: str = "little") -> bytes:
    if not 0 <= value < 1 << (8 * p):
        raise ValueError(f"{value:#x} does not fit a {p}-byte field")
    return value.to_bytes(p, byteorder)


def build_std_string(text: str, arch: Union[str, int], compiler: str, *, address: int,
                     heap_address: Optional[int] = None, capacity: Optional[int] = None, encoding: str = "utf-8",
                     force_heap: bool = False, proxy: int = 0x1000, refcount: int = 0, char_size: int = 1,
                     byteorder: str = "little") -> Tuple[bytes, bytes]:
    """Lay out ``text`` as a ``std::basic_string`` object at ``address``.

    Returns ``(object bytes, heap bytes)``.  Short strings stay inside the
    object (heap bytes empty) unless ``force_heap``; heap layouts need
    ``heap_address``, where the caller must place the heap bytes (for the
    copy-on-write ABI that is the ``_Rep`` header; the characters follow
    it).  ``compiler="libstdc++"`` builds the C++11 ABI.  ``capacity`` counts
    characters.
    """
    p = pointer_size(arch)
    layout = expand_compiler(compiler)[0]
    check_int(address, "address")
    check_bool(force_heap, "force_heap")
    n = _check_char_size(char_size)
    order = check_byteorder(byteorder)
    if not 0 <= address <= MAX_ADDRESS:
        raise ValueError("address is not a 64-bit address")
    canonical = normalize_encoding(encoding)
    if code_unit_size(canonical) != 1:
        raise ValueError(f"encoding is for 1-byte characters; {canonical} does not fit (use char_size)")
    raw = encode(text, char_encoding(n, order, canonical))
    size = len(raw) // n
    nul = b"\x00" * n

    def pack(value: int) -> bytes:
        return _pack(value, p, order)

    def heap(cap: int) -> int:
        if heap_address is None:
            raise ValueError(f"{layout} needs heap_address for a {size}-character string")
        check_int(heap_address, "heap_address")
        if capacity is not None and check_int(capacity, "capacity") < size:
            raise ValueError("capacity is smaller than the string")
        return max(cap, size) if capacity is None else capacity

    def heap_bytes(cap: int) -> bytes:
        return raw + nul * (cap + 1 - size)

    if layout in ("msvc", "msvc-debug"):
        buf_size = _BUFFER_BYTES // n
        prefix = pack(proxy) if layout == "msvc-debug" else b""
        if size <= buf_size - 1 and not force_heap:
            buf = raw + b"\x00" * (_BUFFER_BYTES - len(raw))
            return prefix + buf + pack(size) + pack(buf_size - 1), b""
        cap = heap(max(size, buf_size) | (buf_size - 1))
        if cap < buf_size:
            raise ValueError(f"an MSVC heap string needs a capacity of at least {buf_size}")
        body = pack(heap_address).ljust(_BUFFER_BYTES, b"\x00")  # type: ignore[arg-type]
        return prefix + body + pack(size) + pack(cap), heap_bytes(cap)
    if layout == "libstdc++-cxx11":
        local_capacity = (_BUFFER_BYTES - 1) // n
        local = address + 2 * p
        if size <= local_capacity and not force_heap:
            return pack(local) + pack(size) + raw + b"\x00" * (_BUFFER_BYTES - len(raw)), b""
        cap = heap(max(size, local_capacity + 1))
        if cap <= local_capacity:
            raise ValueError(f"a libstdc++ heap string needs a capacity above {local_capacity}")
        union = pack(cap).ljust(_BUFFER_BYTES, b"\x00")
        return pack(heap_address) + pack(size) + union, heap_bytes(cap)  # type: ignore[arg-type]
    if layout == "libstdc++-cow":
        check_int(refcount, "refcount")
        if not -1 <= refcount <= 0x7FFFFFFF:
            raise ValueError("refcount must be between -1 and 0x7fffffff")
        cap = heap(size)
        rep = (pack(size) + pack(cap) + struct.pack(">i" if order == "big" else "<i", refcount)
               + (b"\x00" * 4 if p == 8 else b""))
        return pack(heap_address + len(rep)), rep + heap_bytes(cap)  # type: ignore[operator]
    alternate = layout == "libc++-alt"
    min_cap = libcxx_min_cap(p, n)
    low_flag = alternate == (order == "big")
    total = 3 * p
    if size <= min_cap - 1 and not force_heap:
        size_byte = bytes((size << 1 if low_flag else size,))
        if alternate:
            return (raw + b"\x00" * (total - 1 - len(raw))) + size_byte, b""
        return size_byte + b"\x00" * (n - 1) + raw + b"\x00" * (total - n - len(raw)), b""
    alignment = max(16 // n, 2)
    cap = heap(((max(size, min_cap) + alignment) // alignment) * alignment - 1)
    if cap < min_cap:
        raise ValueError(f"a libc++ long string needs a capacity of at least {min_cap}")
    if low_flag and cap % 2 == 0:
        raise ValueError("a libc++ long string capacity must be odd (allocation sizes are even)")
    word = (cap + 1) | (1 if low_flag else 1 << (8 * p - 1))
    if alternate:
        return pack(heap_address) + pack(size) + pack(word), heap_bytes(cap)  # type: ignore[arg-type]
    return pack(word) + pack(size) + pack(heap_address), heap_bytes(cap)  # type: ignore[arg-type]
