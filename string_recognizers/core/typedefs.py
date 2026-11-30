"""C declarations of the structures behind recognized strings, for typing them in a disassembler.

Every declaration names its padding explicitly, so the layout does not
depend on the parser's alignment rules; pointers have the view's pointer
size.  Names follow the Windows headers where a structure has one
(``UNICODE_STRING``, ``ANSI_STRING``, ``UNICODE_STRING32`` / ``64`` for the
fixed-width WOW64 variants) and are otherwise descriptive
(``DelphiStrRec``, ``std_string_msvc``, ...).
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Optional, Tuple

from .limits import check_ptrsize

__all__ = [
    "TypeDeclaration",
    "counted_string_type",
    "delphi_header_type",
    "std_layout_of",
    "std_string_type",
]

#: ``(name, C declaration, size in bytes)``
TypeDeclaration = Tuple[str, str, int]

_CHAR = MappingProxyType({1: "char", 2: "wchar16", 4: "wchar32"})
_SIZE_T = MappingProxyType({4: "uint32_t", 8: "uint64_t"})
_STD_BASE = MappingProxyType({1: "string", 2: "u16string", 4: "u32string"})
_STD_LAYOUT_NAMES = MappingProxyType({
    "msvc": "msvc", "msvc-debug": "msvc_debug", "libstdc++-cxx11": "libstdcxx", "libstdc++-cow": "libstdcxx_cow",
    "libc++": "libcxx", "libc++-alt": "libcxx_alt",
})


def counted_string_type(unicode: bool, struct_ptrsize: int, native_ptrsize: int) -> TypeDeclaration:
    """``UNICODE_STRING`` / ``ANSI_STRING`` for the view's pointer size, or the fixed-width 32/64 variant."""
    check_ptrsize(struct_ptrsize)
    check_ptrsize(native_ptrsize)
    base = "UNICODE_STRING" if unicode else "ANSI_STRING"
    char = "wchar16" if unicode else "char"
    padding = " uint32_t Padding;" if struct_ptrsize == 8 else ""
    size = 16 if struct_ptrsize == 8 else 8
    if struct_ptrsize == native_ptrsize:
        name, buffer = base, f"{char}* Buffer;"
    else:
        name, buffer = f"{base}{8 * struct_ptrsize}", f"{_SIZE_T[struct_ptrsize]} Buffer;"
    return name, f"struct {name} {{ uint16_t Length; uint16_t MaximumLength;{padding} {buffer} }};", size


def delphi_header_type(header: str) -> Optional[TypeDeclaration]:
    """The header record in front of a Delphi / Free Pascal string (``details["header"]``), or ``None``."""
    if header == "2009":
        return ("DelphiStrRec", "struct DelphiStrRec { uint16_t codePage; uint16_t elemSize; int32_t refCnt; "
                                "int32_t length; };", 12)
    if header == "legacy":
        return "DelphiStrRecLegacy", "struct DelphiStrRecLegacy { int32_t refCnt; int32_t length; };", 8
    if header == "fpc64":
        return ("FpcStrRec64", "struct FpcStrRec64 { uint16_t CodePage; uint16_t ElementSize; uint32_t Dummy; "
                               "int64_t Ref; int64_t Len; };", 24)
    if header == "fpc64-legacy":
        return "FpcStrRec64Legacy", "struct FpcStrRec64Legacy { int64_t Ref; int64_t Len; };", 16
    return None


def std_layout_of(detected: str) -> Optional[str]:
    """The exact layout behind a ``details["layout"]`` value such as ``msvc-sso`` or ``libc++-alt-long``."""
    for prefix, layout in (("msvc-debug-", "msvc-debug"), ("msvc-", "msvc"), ("libstdc++-cow", "libstdc++-cow"),
                           ("libstdc++-", "libstdc++-cxx11"), ("libc++-alt-", "libc++-alt"), ("libc++-", "libc++")):
        if detected.startswith(prefix):
            return layout
    return None


def std_string_type(layout: str, char_size: int, ptrsize: int) -> TypeDeclaration:
    """The ``std::basic_string`` object of ``layout`` (one of :data:`.stdstring.LAYOUTS`)."""
    check_ptrsize(ptrsize)
    if layout not in _STD_LAYOUT_NAMES:
        raise ValueError(f"unknown std::string layout {layout!r}")
    if char_size not in _CHAR:
        raise ValueError(f"char_size must be 1, 2 or 4, not {char_size}")
    p, n = ptrsize, char_size
    char, size_t = _CHAR[n], _SIZE_T[p]
    name = f"std_{_STD_BASE[n]}_{_STD_LAYOUT_NAMES[layout]}"
    if layout in ("msvc", "msvc-debug"):
        proxy = "void* _Myproxy; " if layout == "msvc-debug" else ""
        body = f"{proxy}union {{ {char} _Buf[{16 // n}]; {char}* _Ptr; }} _Bx; {size_t} _Mysize; {size_t} _Myres;"
        size = 16 + (3 if layout == "msvc-debug" else 2) * p
    elif layout == "libstdc++-cxx11":
        body = (f"{char}* _M_p; {size_t} _M_string_length; "
                f"union {{ {char} _M_local_buf[{16 // n}]; {size_t} _M_allocated_capacity; }} _M_local;")
        size = 2 * p + 16
    elif layout == "libstdc++-cow":
        body, size = f"{char}* _M_p;", p
    else:
        value = (3 * p - 1) // n
        min_cap = value if value > 2 else 2
        padding = f" uint8_t __padding_[{n - 1}];" if n > 1 else ""
        if layout == "libc++":
            long_body = f"{size_t} __cap_; {size_t} __size_; {char}* __data_;"
            short_body = f"uint8_t __size_;{padding} {char} __data_[{min_cap}];"
        else:
            long_body = f"{char}* __data_; {size_t} __size_; {size_t} __cap_;"
            short_body = f"{char} __data_[{min_cap}];{padding} uint8_t __size_;"
        body = f"union {{ struct {{ {long_body} }} __l; struct {{ {short_body} }} __s; }} __r_;"
        size = 3 * p
    return name, f"struct {name} {{ {body} }};", size
