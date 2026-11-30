"""Builders for mapped PE images with a resource directory (layouts from the Microsoft "PE Format" document)."""

from __future__ import annotations

import struct
from typing import List, Sequence, Tuple, Union

RESOURCE_RVA = 0x1000
Key = Union[int, str]


def string_table_block(strings: Sequence[str]) -> bytes:
    """One RT_STRING block: 16 entries of (UInt16 count of UTF-16 code units, the units)."""
    entries = list(strings) + [""] * (16 - len(strings))
    out = b""
    for text in entries[:16]:
        raw = text.encode("utf-16-le")
        out += struct.pack("<H", len(raw) // 2) + raw
    return out


def version_resource(translations: Sequence[Tuple[int, int]]) -> bytes:
    """A minimal VS_VERSIONINFO whose VarFileInfo holds a ``Translation`` value of (langid, codepage) pairs."""
    value = b"".join(struct.pack("<HH", lang, cp) for lang, cp in translations)
    key = "Translation\x00".encode("utf-16-le")
    var = struct.pack("<HHH", 0, len(value), 0) + key
    var += b"\x00" * (-len(var) % 4) + value
    var = struct.pack("<H", len(var)) + var[2:]
    header_key = "VS_VERSION_INFO\x00".encode("utf-16-le")
    head = struct.pack("<HHH", 0, 0, 0) + header_key
    head += b"\x00" * (-len(head) % 4)
    var_file_info_key = "VarFileInfo\x00".encode("utf-16-le")
    vfi = struct.pack("<HHH", 0, 0, 1) + var_file_info_key
    vfi += b"\x00" * (-len(vfi) % 4)
    return head + vfi + var


def _directory(entries: List[Tuple[Key, int, bool]], names: dict) -> bytes:
    """IMAGE_RESOURCE_DIRECTORY + entries; offsets are filled in by the caller's layout."""
    named = [e for e in entries if isinstance(e[0], str)]
    ids = [e for e in entries if not isinstance(e[0], str)]
    out = struct.pack("<IIHHHH", 0, 0, 0, 0, len(named), len(ids))
    for key, offset, is_dir in named + ids:
        name_field = (names[key] | 0x80000000) if isinstance(key, str) else key
        out += struct.pack("<II", name_field, offset | (0x80000000 if is_dir else 0))
    return out


def resource_section(resources: Sequence[Tuple[Key, Key, int, bytes, int]], rva: int = RESOURCE_RVA) -> bytes:
    """A .rsrc section at ``rva`` for (type, name, language, data, codepage) leaves (IDs or names)."""
    tree: dict = {}
    for type_key, name_key, lang, data, codepage in resources:
        tree.setdefault(type_key, {}).setdefault(name_key, []).append((lang, data, codepage))
    string_keys = sorted({k for t, n, *_r in resources for k in (t, n) if isinstance(k, str)})
    # Layout: root, type directories, name directories, data entries, name strings, data.
    def dir_size(count: int) -> int:
        return 16 + 8 * count

    offset = dir_size(len(tree))
    type_offsets = {}
    for type_key in tree:
        type_offsets[type_key] = offset
        offset += dir_size(len(tree[type_key]))
    name_offsets = {}
    for type_key in tree:
        for name_key in tree[type_key]:
            name_offsets[(type_key, name_key)] = offset
            offset += dir_size(len(tree[type_key][name_key]))
    entry_offsets = {}
    for type_key in tree:
        for name_key in tree[type_key]:
            for index, _leaf in enumerate(tree[type_key][name_key]):
                entry_offsets[(type_key, name_key, index)] = offset
                offset += 16
    names = {}
    strings_blob = b""
    for key in string_keys:
        names[key] = offset + len(strings_blob)
        raw = key.encode("utf-16-le")
        strings_blob += struct.pack("<H", len(raw) // 2) + raw
    offset += len(strings_blob)
    offset += -offset % 4
    data_offsets = {}
    data_blob = b""
    for type_key in tree:
        for name_key in tree[type_key]:
            for index, (_lang, data, _cp) in enumerate(tree[type_key][name_key]):
                data_offsets[(type_key, name_key, index)] = offset + len(data_blob)
                data_blob += data + b"\x00" * (-len(data) % 4)
    out = _directory([(k, type_offsets[k], True) for k in tree], names)
    for type_key in tree:
        out += _directory([(n, name_offsets[(type_key, n)], True) for n in tree[type_key]], names)
    for type_key in tree:
        for name_key in tree[type_key]:
            leaves = tree[type_key][name_key]
            out += _directory([(lang, entry_offsets[(type_key, name_key, i)], False)
                               for i, (lang, _d, _c) in enumerate(leaves)], names)
    for type_key in tree:
        for name_key in tree[type_key]:
            for index, (_lang, data, codepage) in enumerate(tree[type_key][name_key]):
                out += struct.pack("<IIII", rva + data_offsets[(type_key, name_key, index)], len(data), codepage, 0)
    out += strings_blob
    out += b"\x00" * (-len(out) % 4)
    return out + data_blob


def pe_image(resources: Sequence[Tuple[Key, Key, int, bytes, int]] = (), *, pe32plus: bool = False,
             rva: int = RESOURCE_RVA, size: int = 0x4000, directory_size: int = -1) -> bytearray:
    """Headers at offset 0 and the resource section at ``rva``, as a loader maps them."""
    image = bytearray(size)
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\x00\x00"
    optional = 0x80 + 24
    struct.pack_into("<H", image, optional, 0x20B if pe32plus else 0x10B)
    count_at, directories_at = (108, 112) if pe32plus else (92, 96)
    struct.pack_into("<I", image, optional + count_at, 16)
    section = resource_section(resources, rva) if resources else b""
    length = len(section) if directory_size < 0 else directory_size
    struct.pack_into("<II", image, optional + directories_at + 16, rva if resources else 0, length)
    image[rva:rva + len(section)] = section
    return image
