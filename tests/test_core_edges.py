"""Edge cases of the new scanner, PE and history code paths."""

import struct

from _fixtures import Image
from _pe import pe_image, string_table_block
from string_recognizers.core import pe, scanner, stackstring
from string_recognizers.core.delphi import build_fpc_string, build_short_string, build_unicode_string
from string_recognizers.core.reader import MAX_ADDRESS, FlatMemory
from string_recognizers.core.scanner import ScanConfig, recognize_pointer, scan
from string_recognizers.core.stackstring import StackWrite
from string_recognizers.core.stdstring import build_std_string

BASE = 0x400000
ONLY = dict(delphi=False, windows_structs=False)


def test_free_pascal_candidates_that_fail():
    junk = b"\x00" * 8 + b"\xff" * 8 + struct.pack("<q", 3) + b"ab"  # length runs past the end
    assert scan(junk, config=ScanConfig(fpc=True)).results == ()
    control, _ = build_fpc_string("\x01\x02\x03\x04\x05")  # valid layout, not text
    assert scan(b"\x00" * 8 + control, config=ScanConfig(fpc=True, min_length=1)).results == ()


def test_heap_candidates_that_are_not_text():
    blob, _ = build_unicode_string("\x01\x02\x03\x04", refcount=1)
    assert scan(b"\x00" * 4 + blob, config=ScanConfig(delphi_heap=True, delphi=False)).results == ()


def test_rtti_edge_cases():
    p = 4
    image = Image(BASE, 0x400)
    # A self pointer in the last slot: the VMT fields lie past the end of memory.
    image.put(BASE + 0x3FC, struct.pack("<I", BASE + 0x3FC + 88))
    # A VMT whose class name pointer is NULL, one whose name is empty, one with invalid UTF-8, one with a
    # name that is not plausible text, and one whose type information names an invalid ShortString.
    for slot, name_ptr in ((0x40, 0), (0x80, BASE + 0x300), (0xC0, BASE + 0x310), (0x100, BASE + 0x320),
                           (0x140, BASE + 0x330)):
        vmt = BASE + slot + 88
        image.put(BASE + slot, struct.pack("<I", vmt)).put(vmt - 56, struct.pack("<I", name_ptr))
    image.put(BASE + 0x300, b"\x00")
    image.put(BASE + 0x310, b"\x02\xff\xfe")
    image.put(BASE + 0x320, build_short_string("_"))
    image.put(BASE + 0x330, build_short_string("TGood"))
    image.put(BASE + 0x140 + 88 - 72, struct.pack("<I", BASE + 0x340))
    image.put(BASE + 0x340, b"\x07\x02\xff\xfe")  # tkClass with an invalid name
    found = scan(image.bytes(), base=BASE, config=ScanConfig(ptrsize=p, delphi_rtti=True, **ONLY)).results
    assert [r.value for r in found] == ["TGood"]
    assert scan(b"\x00" * 3, config=ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY)).results == ()
    fpc = Image(BASE, 0x40)
    fpc.put(BASE, struct.pack("<qqQQ", 0x40, -0x40, 0, 0))  # Free Pascal VMT without a class name
    assert scan(fpc.bytes(), base=BASE, config=ScanConfig(delphi_rtti=True, fpc=True, **ONLY)).results == ()


def test_chain_cap(monkeypatch):
    data = b"\x00" + b"\x04abcd" * 10
    monkeypatch.setattr(scanner, "_MAX_CHAIN", 4)
    found = scanner.scan(data, config=ScanConfig(prefixed_chains=True, **ONLY)).results
    assert [r.start for r in found][:4] == [1, 6, 11, 16] and len(found) == 8  # two chains of four


def test_std_layout_candidates_that_are_not_text():
    obj, _ = build_std_string("\x01\x02\x03\x04\x05", "x64", "msvc", address=0x1000)
    assert scan(obj, base=0x1000, config=ScanConfig(std_strings=True, min_length=1, **ONLY)).results == ()


def test_pointer_free_pascal_variants_that_fail():
    unicode_header = struct.pack("<HHIqq", 1200, 2, 0, -1, 2) + b"\x00\xd8\x00\xd8\x00\x00"  # lone surrogates
    assert recognize_pointer(FlatMemory(unicode_header, base=0), 24, config=ScanConfig(fpc=True)) is None
    bad_cp = struct.pack("<HHIqq", 4242, 1, 0, -1, 2) + b"\x01\x02\x00"  # neither header form gives text
    assert recognize_pointer(FlatMemory(bad_cp, base=0), 24, config=ScanConfig(fpc=True)) is None
    legacy_ok = struct.pack("<HHIqq", 4242, 1, 0, -1, 2) + b"ab\x00"  # not a 2.7+ header, but a pre-2.7 one
    assert recognize_pointer(FlatMemory(legacy_ok, base=0), 24,
                             config=ScanConfig(fpc=True)).detail("header") == "fpc64-legacy"


def test_pointer_counted_falls_back_to_ansi():
    image = Image(0x1000, 0x80)
    image.put(0x1000, struct.pack("<HHIQ", 4, 4, 0, 0x1040)).put(0x1040, "\x01\x02".encode("utf-16-le"))
    # UTF-16 control characters (implausible); the ANSI reading then contains NULs: nothing.
    assert recognize_pointer(FlatMemory(image.bytes(), base=0x1000), 0x1000, config=ScanConfig(min_length=1)) is None


def test_pe_addresses_past_the_address_space():
    image = pe_image([(6, 1, 0x0409, string_table_block(["text"]), 0)])
    struct.pack_into("<I", image, 0x98 + 96 + 16, 0xFFFFF000)
    base = MAX_ADDRESS - 0x3FFF
    assert pe.read_resources(FlatMemory(bytes(image), base), base) == []


def test_short_string_tables_end_early():
    block = string_table_block(["only", "two"])[:2 + 8 + 2 + 6]  # the other 14 entries are missing
    image = pe_image([(6, 1, 0x0409, block, 0)])
    assert [s.value for s in pe.string_table_strings(FlatMemory(bytes(image), BASE), BASE)] == ["only", "two"]


def test_rtti_name_past_the_end_of_memory():
    image = Image(BASE, 0x200)
    vmt = BASE + 0x40 + 88
    image.put(BASE + 0x40, struct.pack("<I", vmt)).put(vmt - 56, struct.pack("<I", BASE + 0x1FF))
    image.put(BASE + 0x1FF, b"\x05")  # a length byte whose characters are not there
    assert scan(image.bytes(), base=BASE, config=ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY)).results == ()


def test_repeated_versions_are_kept_once():
    writes = [StackWrite(0, b"aaaa", 1), StackWrite(0, b"bbbb", 2), StackWrite(0, b"aaaa", 3),
              StackWrite(0, b"bbbb", 4), StackWrite(0, b"cccc", 5)]
    _final, overwritten = stackstring.assemble_stack_history(writes)
    assert [b.data for b in overwritten] == [b"aaaa", b"bbbb"]


def test_history_cap_reached(monkeypatch):
    monkeypatch.setattr(stackstring, "MAX_SNAPSHOTS", 1)
    writes = [StackWrite(0, b"aaaa", 1), StackWrite(0, b"bbbb", 2), StackWrite(0, b"cccc", 3)]
    final, overwritten = stackstring.assemble_stack_history(writes)
    assert [b.data for b in overwritten] == [b"aaaa"] and final[0].data == b"cccc"
