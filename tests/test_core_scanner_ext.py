"""Scanner features beyond the basic layouts: Free Pascal, heap strings, RTTI, any-script BSTRs, chains, wide
std::strings, cross-width counted strings and the additional Recognize-at-address attempts."""

import random
import struct

import pytest

from _fixtures import BSTR_HELLO, DELPHI_ANSI_SET_X64, DELPHI_UNICODE_TRUE_X64, SHORT_TCOMPONENT, Image, Recorder
from string_recognizers.core import prefixed
from string_recognizers.core import scanner as scanner_module
from string_recognizers.core.bstr import build_bstr
from string_recognizers.core.delphi import build_ansi_string, build_fpc_string, build_short_string, build_unicode_string
from string_recognizers.core.models import RecognizedString
from string_recognizers.core.reader import FlatMemory
from string_recognizers.core.scanner import ScanConfig, recognize_at, recognize_pointer, result_origin, scan
from string_recognizers.core.stdstring import build_std_string
from string_recognizers.core.winstructs import build_unicode_string as build_counted_unicode

BASE = 0x400000
ONLY = dict(delphi=False, windows_structs=False)


def values(outcome):
    return [r.value for r in outcome.results]


# --------------------------------------------------------------------------- Free Pascal and heap strings


def test_scan_finds_64_bit_free_pascal_literals_only_when_enabled():
    image = Image(BASE, 0x200)
    ansi, _ = build_fpc_string("FPC AnsiString literal")
    wide, _ = build_fpc_string("FPC UnicodeString", unicode=True)
    legacy, _ = build_fpc_string("FPC 2.6 literal", legacy=True, codepage=1252)
    image.put(BASE + 0x10, ansi).put(BASE + 0x80, wide).put(BASE + 0x100, legacy)
    assert values(scan(image.bytes(), base=BASE)) == []  # Delphi only
    found = scan(image.bytes(), base=BASE, config=ScanConfig(fpc=True)).results
    assert [(r.kind, r.value, r.detail("header")) for r in found] == [
        ("delphi-ansi", "FPC AnsiString literal", "fpc64"), ("delphi-unicode", "FPC UnicodeString", "fpc64"),
        ("delphi-ansi", "FPC 2.6 literal", "fpc64-legacy")]
    assert found[0].start == BASE + 0x10 and found[0].anchor == BASE + 0x28
    assert values(scan(image.bytes(), base=BASE, config=ScanConfig(fpc=True, ptrsize=4))) == []  # 64-bit only


def test_scan_delphi_heap_strings():
    image = Image(BASE, 0x200)
    heap, _ = build_unicode_string("heap unicode", refcount=1)
    ansi, _ = build_ansi_string("heap ansi", codepage=1251, refcount=0)
    huge, _ = build_ansi_string("refcount too large", refcount=1 << 21)
    literal, _ = build_ansi_string("literal ansi")
    image.put(BASE + 0x10, heap).put(BASE + 0x60, ansi).put(BASE + 0xA0, huge).put(BASE + 0x100, literal)
    assert values(scan(image.bytes(), base=BASE)) == ["literal ansi"]
    found = scan(image.bytes(), base=BASE, config=ScanConfig(delphi_heap=True)).results
    assert [(r.value, r.detail("refcount")) for r in found] == [("heap unicode", 1), ("heap ansi", 0),
                                                                 ("literal ansi", -1)]
    fpc_heap, _ = build_fpc_string("fpc heap string", refcount=3)
    fpc_image = Image(BASE, 0x80).put(BASE + 0x10, fpc_heap).bytes()
    assert values(scan(fpc_image, base=BASE, config=ScanConfig(delphi=False, delphi_heap=True, fpc=True))) == [
        "fpc heap string"]
    big_endian, _ = build_unicode_string("be heap", refcount=2, byteorder="big")
    be_image = Image(BASE, 0x40).put(BASE + 8, big_endian).bytes()
    assert values(scan(be_image, base=BASE, config=ScanConfig(delphi_heap=True, byteorder="big"))) == ["be heap"]


# --------------------------------------------------------------------------- RTTI


def _vmt32(image, vmt, name_at, name, *, legacy=False, type_info=0, fields=0, methods=0):
    self_offset, type_off, field_off, method_off, name_off = (-76, -60, -56, -52, -44) if legacy else (
        -88, -72, -68, -64, -56)
    image.put(vmt + self_offset, struct.pack("<I", vmt))
    image.put(vmt + name_off, struct.pack("<I", name_at))
    image.put(vmt + type_off, struct.pack("<I", type_info))
    image.put(vmt + field_off, struct.pack("<I", fields))
    image.put(vmt + method_off, struct.pack("<I", methods))
    if name is not None:
        image.put(name_at, build_short_string(name))


def test_rtti_class_type_field_and_method_names():
    image = Image(BASE, 0x1000)
    long_name = "TMyVeryLongApplicationSpecificFormClassName"  # 43 characters: a printable length byte
    type_info = BASE + 0x600
    image.put(type_info, b"\x07" + build_short_string(long_name))  # tkClass, Name
    fields = BASE + 0x700
    image.put(fields, struct.pack("<HI", 2, 0) + struct.pack("<IH", 0x10, 0) + build_short_string("Button1")
              + struct.pack("<IH", 0x14, 1) + build_short_string("Label1"))
    methods = BASE + 0x800
    entry = struct.pack("<HI", 2 + 4 + 1 + 13, BASE + 0x123) + build_short_string("Button1Click1")
    image.put(methods, struct.pack("<H", 1) + entry)
    _vmt32(image, BASE + 0x100, BASE + 0x500, long_name, type_info=type_info, fields=fields, methods=methods)
    _vmt32(image, BASE + 0x200, BASE + 0x540, "TOldStyleClass", legacy=True)
    config = ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY)
    found = scan(image.bytes(), base=BASE, config=config).results
    assert [(r.value, r.detail("role")) for r in found] == [
        (long_name, "class name"), ("TOldStyleClass", "class name"), (long_name, "type name"),
        ("Button1", "field"), ("Label1", "field"), ("Button1Click1", "method")]
    assert all(r.kind == "delphi-short" and r.detail("source") == "rtti" for r in found)
    assert result_origin(found[0]) == BASE + 0x100 - 88 and result_origin(found[1]) == BASE + 0x200 - 76
    assert values(scan(image.bytes(), base=BASE, config=ScanConfig(ptrsize=4, **ONLY))) == []  # off by default


def test_rtti_64_bit_and_rejections():
    image = Image(BASE, 0x400)
    vmt = BASE + 0x200
    image.put(vmt - 176, struct.pack("<Q", vmt)).put(vmt - 112, struct.pack("<Q", BASE + 0x300))
    image.put(BASE + 0x300, build_short_string("TForm1"))
    vmt2 = BASE + 0x280
    image.put(vmt2 - 176, struct.pack("<Q", vmt2)).put(vmt2 - 112, struct.pack("<Q", BASE + 0x340))
    image.put(BASE + 0x340, build_short_string("not a name"))  # spaces: not an identifier
    found = scan(image.bytes(), base=BASE, config=ScanConfig(delphi_rtti=True, **ONLY)).results
    assert [(r.value, r.detail("role")) for r in found] == [("TForm1", "class name")]


def test_free_pascal_vmt():
    image = Image(BASE, 0x200)
    vmt = BASE + 0x40
    image.put(vmt, struct.pack("<qqQQ", 0x48, -0x48, 0, BASE + 0x100))
    image.put(BASE + 0x100, build_short_string("TFpcObject"))
    config = ScanConfig(delphi_rtti=True, fpc=True, **ONLY)
    found = scan(image.bytes(), base=BASE, config=config).results
    assert [(r.value, r.detail("origin")) for r in found] == [("TFpcObject", vmt)]
    assert values(scan(image.bytes(), base=BASE, config=ScanConfig(delphi_rtti=True, **ONLY))) == []


def test_rtti_tables_shared_by_many_vmts_are_walked_once(monkeypatch):
    image = Image(BASE, 0x10000)
    methods = BASE + 0x4000
    names = [f"Method{i:04d}" for i in range(1024)]
    image.put(methods, struct.pack("<H", len(names)) + b"".join(
        struct.pack("<HI", 2 + 4 + 1 + len(name), BASE + 0x100) + build_short_string(name) for name in names))
    vmts = [BASE + 0x1000 + 0x40 * k for k in range(64)]
    for k, vmt in enumerate(vmts):
        _vmt32(image, vmt, BASE + 0x3000 + 0x10 * k, f"TShared{k:02d}", methods=methods)
    walked = []
    real = scanner_module._rtti_table_names

    def counting(memory, table, *rest):
        walked.append(table)
        return real(memory, table, *rest)

    monkeypatch.setattr(scanner_module, "_rtti_table_names", counting)
    polls = []

    def cancel():
        polls.append(1)
        return False

    config = ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY)
    outcome = scan(image.bytes(), base=BASE, config=config, should_cancel=cancel)
    assert walked == [methods]  # the shared method table is walked for the first VMT only
    found = outcome.results
    assert [(r.value, result_origin(r)) for r in found if r.detail("role") == "class name"] == [
        (f"TShared{k:02d}", vmt - 88) for k, vmt in enumerate(vmts)]
    # The names keep the origin of the lowest VMT, the copy overlap resolution kept before.
    assert [(r.value, result_origin(r)) for r in found if r.detail("role") == "method"] == [
        (name, vmts[0] - 88) for name in names]
    assert len(polls) >= len(vmts) // 64  # polled per 64 VMTs, not only every 262144 slots
    assert scan(image.bytes(), base=BASE, config=config, should_cancel=lambda: True).cancelled


def test_rtti_pass_at_the_follow_limit_keeps_its_names_and_skips_the_pointer_passes_after_it(monkeypatch):
    """Every read of the RTTI pass counts toward the budget; when it runs out, the names found so far are kept,
    the UNICODE_STRING pass follows no pointer, and the passes over the data still run."""
    image = Image(BASE, 0x10000)
    start = BASE + 0x100
    vmts = [start + 88 + 40 * k for k in range(64)]  # VMTs 40 bytes apart: their slots interleave
    names = [f"TClass{k:02d}" + "X" * 247 for k in range(len(vmts))]  # 255-character ShortStrings
    for k, vmt in enumerate(vmts):
        _vmt32(image, vmt, BASE + 0x4000 + 0x100 * k, names[k])
    extra = vmts[-1] + 0x10
    header, buffer = build_counted_unicode("\\Device\\HarddiskVolume1", buffer_address=BASE + 0xF000, ptrsize=4)
    image.put(extra, header).put(BASE + 0xF000, buffer)
    literal, chars = build_unicode_string("Delphi literal")
    image.put(extra + 0x10, literal)
    image.put(extra + 0x40, build_bstr("BSTR text"))
    data = image.bytes()[start - BASE:extra + 0x80 - BASE]
    config = ScanConfig(ptrsize=4, delphi_rtti=True, bstr=True)
    memory = Recorder(FlatMemory(image.bytes(), BASE))
    full = scan(data, base=start, config=config, memory=memory)
    # Sorted by address: the structures in the data, then the names they point at.
    assert not full.truncated and values(full) == ["\\Device\\HarddiskVolume1", "Delphi literal", "BSTR text"] + names
    monkeypatch.setattr(scanner_module, "MAX_SCAN_FOLLOWED_BYTES", 1)  # four times the data: fewer than 64 VMTs read
    memory.reads.clear()
    outcome = scan(data, base=start, config=config, memory=memory)
    assert outcome.follow_limited and outcome.truncated and not outcome.capped and not outcome.cancelled
    found = values(outcome)
    assert found[:2] == ["Delphi literal", "BSTR text"] and outcome.results[0].anchor == extra + 0x10 + chars
    assert 0 < len(found) - 2 < len(names) and found[2:] == names[:len(found) - 2]  # the names read so far
    assert sum(length for _address, length in memory.reads) <= 4 * len(data)
    assert not [read for read in memory.reads if read[0] >= BASE + 0xF000]  # the UNICODE_STRING was not followed


def test_rtti_scan_is_cancelled_by_the_per_vmt_poll():
    image = Image(BASE, 0x10000)
    vmts = [BASE + 0x1000 + 0x40 * k for k in range(70)]
    for k, vmt in enumerate(vmts):
        _vmt32(image, vmt, BASE + 0x3000 + 0x10 * k, f"TClass{k:02d}")
    polls = []

    def cancel():  # the first poll comes before the first read behind a pointer, the second after 64 VMTs
        polls.append(1)
        return len(polls) == 2

    outcome = scan(image.bytes(), base=BASE, config=ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY),
                   should_cancel=cancel)
    assert outcome.cancelled and len(polls) == 2
    assert values(outcome) == [f"TClass{k:02d}" for k in range(63)]  # what the first 63 VMTs gave


def test_literal_and_free_pascal_vmt_scans_poll_for_cancellation():
    polls = []

    def second_poll():
        polls.append(1)
        return len(polls) == 2

    # 5000 short runs of FF bytes, each a literal candidate: the literal scan polls every 4096 candidates.
    literals = (b"\xff" * 4 + bytes(4)) * 5000
    assert scan(literals, config=ScanConfig(windows_structs=False), should_cancel=lambda: True).cancelled
    # Free Pascal VMTs (InstanceSize, -InstanceSize, Parent, ClassName = nil): polled per 64 VMTs found.
    fpc_vmts = (struct.pack("<qqQQ", 0x40, -0x40, 0, 0)) * 70
    outcome = scan(fpc_vmts, base=BASE, config=ScanConfig(delphi_rtti=True, fpc=True, **ONLY),
                   should_cancel=second_poll)
    assert outcome.cancelled and len(polls) == 2 and outcome.results == ()


def test_rtti_tables_with_broken_entries():
    image = Image(BASE, 0x1000)
    methods = BASE + 0x800
    image.put(methods, struct.pack("<H", 2) + struct.pack("<HI", 3, 0) + build_short_string("TooShortEntry"))
    fields = BASE + 0x700
    image.put(fields, struct.pack("<HI", 3, 0) + struct.pack("<IH", 0, 0) + build_short_string("Edit1")
              + struct.pack("<IH", 0, 0) + b"\x00")  # second name empty: the table ends there
    huge = BASE + 0x900
    image.put(huge, struct.pack("<H", 5000))
    _vmt32(image, BASE + 0x100, BASE + 0x500, "TBroken", type_info=BASE + 0x600, fields=fields, methods=methods)
    image.put(BASE + 0x600, b"\x01" + build_short_string("NotAClass"))  # tkInteger: not reported
    _vmt32(image, BASE + 0x200, BASE + 0x540, "THuge", fields=huge, methods=huge)
    _vmt32(image, BASE + 0x300, BASE + 0xFFF0, None)  # the name lies outside the image
    found = scan(image.bytes(), base=BASE, config=ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY)).results
    assert [(r.value, r.detail("role")) for r in found] == [("TBroken", "class name"), ("THuge", "class name"),
                                                            ("Edit1", "field")]


# --------------------------------------------------------------------------- BSTR, chains, counted strings


def test_bstr_structural_pass_finds_any_script():
    image = Image(0, 0x200)
    image.put(0x10, build_bstr("Привет, мир"))
    image.put(0x40, build_bstr("日本語のテキスト"))
    image.put(0x81, build_bstr("unaligned latin"))  # found by the Latin-1 fast path only
    image.put(0xC1, build_bstr("Кириллица"))  # unaligned and not Latin-1: not found
    found = values(scan(image.bytes(), config=ScanConfig(bstr=True, **ONLY)))
    assert found == ["Привет, мир", "日本語のテキスト", "unaligned latin"]
    big = Image(0x1000, 0x30000)
    big.put(0x1010, build_bstr("ж" * 40000))  # longer than 64 KiB of characters needs a larger cap
    assert values(scan(big.bytes(), base=0x1000, config=ScanConfig(bstr=True, **ONLY))) == []
    assert values(scan(big.bytes(), base=0x1000, config=ScanConfig(bstr=True, max_string_bytes=1 << 20,
                                                                    **ONLY))) == ["ж" * 40000]


def test_prefixed_chains():
    entries = [b"\x05Hello", b"\x05World", b"\x2a" + b"A sentence of exactly forty-two characters", b"\x01x"]
    utf16 = b"".join(prefixed.build_prefixed(t, 2, encoding="utf-16-le", length_units="code_units")
                     for t in ("Open", "Save as", "Exit"))
    two_only = b"\x00\x00" + b"\x04abcd\x04efgh" + b"\x00\x00"
    data = b"\x00\x00" + b"".join(entries) + b"\x00\x00\x00\x00" + utf16 + b"\x00\x00" + two_only
    config = ScanConfig(prefixed_chains=True, **ONLY)
    found = scan(data, config=config).results
    assert [(r.kind, r.value) for r in found] == [
        ("u8-prefixed", "Hello"), ("u8-prefixed", "World"),
        ("u8-prefixed", "A sentence of exactly forty-two characters"), ("u8-prefixed", "x"),
        ("u16-prefixed", "Open"), ("u16-prefixed", "Save as"), ("u16-prefixed", "Exit")]
    assert all(r.detail("source") == "chain" for r in found)
    assert scan(data, config=ScanConfig(**ONLY)).results == ()


def test_prefixed_chains_ignore_ascii_text_with_newlines():
    text = b"Header\r\n\nabcdefghij\nklmnopqrst\n\r\n\tabcdefghi\nfirst line\nnext lines\nlast line.\n"
    config = ScanConfig(prefixed_chains=True, **ONLY)
    assert scan(b"\x00" + text + b"\x00", config=config).results == ()
    assert scan(text, config=config).results == ()
    framed = b"\x00\x05Hello\x0aabcdefghij\x0aklmnopqrst\x00"  # a non-text length byte: a genuine chain
    assert values(scan(framed, config=config)) == ["Hello", "abcdefghij", "klmnopqrst"]


def test_relaxed_counted_accepts_dump_copies():
    header, buffer = build_counted_unicode("\\Device\\Afd", buffer_address=0x1040)
    dirty = header[:4] + b"\xcc\xcc\xcc\xcc" + header[8:]
    data = Image(0x1000, 0x80).put(0x1000, dirty).put(0x1040, buffer).bytes()
    assert scan(data, base=0x1000).results == ()
    [result] = scan(data, base=0x1000, config=ScanConfig(relaxed_counted=True)).results
    assert result.value == "\\Device\\Afd"


def test_scan_wide_std_strings():
    image = Image(0x10000, 0x200)
    obj, heap = build_std_string("wide std::wstring here", "x64", "msvc", address=0x10000, heap_address=0x10100,
                                 char_size=2)
    image.put(0x10000, obj).put(0x10100, heap)
    obj, _ = build_std_string("narrow", "x64", "msvc", address=0x10040)
    image.put(0x10040, obj)
    narrow_only = ScanConfig(std_strings=True, **ONLY)
    both = ScanConfig(std_strings=True, std_char_sizes=(1, 2), **ONLY)
    assert values(scan(image.bytes(), base=0x10000, config=narrow_only)) == ["narrow"]
    assert [(r.kind, r.value) for r in scan(image.bytes(), base=0x10000, config=both).results] == [
        ("std-u16string", "wide std::wstring here"), ("std-string", "narrow")]


def test_scan_config_new_fields():
    with pytest.raises(ValueError):
        ScanConfig(byteorder="native")
    with pytest.raises(TypeError):
        ScanConfig(std_char_sizes=[1])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ScanConfig(std_char_sizes=())
    with pytest.raises(ValueError):
        ScanConfig(std_char_sizes=(1, 3))
    with pytest.raises(ValueError):
        ScanConfig(std_char_sizes=(2, 2))
    with pytest.raises(ValueError):
        ScanConfig(oem_encoding="utf-16-le")
    with pytest.raises(TypeError):
        ScanConfig(fpc=1)  # type: ignore[arg-type]
    assert ScanConfig(oem_encoding="ibm866").oem_encoding == "cp866"
    assert ScanConfig(std_compiler="libc++-alt").std_compiler == "libc++-alt"


def test_result_origin():
    plain = RecognizedString("bstr", "x", 10, 20, 14, 14, 2, "utf-16-le")
    assert result_origin(plain) == 10
    assert result_origin(RecognizedString("delphi-short", "x", 10, 12, 10, 11, 1, "utf-8", (("origin", 5),))) == 5
    assert result_origin(RecognizedString("delphi-short", "x", 10, 12, 10, 11, 1, "utf-8", (("origin", True),))) == 10


# --------------------------------------------------------------------------- one address and one pointer


def test_recognize_at_new_attempts():
    rt_string = struct.pack("<H", 6) + "Привет".encode("utf-16-le")  # RT_STRING entry: count of code units
    assert recognize_at(rt_string, 0)[0].value == "Привет"
    leb = prefixed.build_uleb128_prefixed("BinaryWriter text " * 10)
    best = recognize_at(leb, 0)[0]
    assert best.kind == "uleb128-prefixed" and best.value.startswith("BinaryWriter")
    q = struct.pack("<Q", 11) + b"64-bit long"
    assert any(r.kind == "u64-prefixed" and r.value == "64-bit long" for r in recognize_at(q, 0))
    big = struct.pack(">I", 9) + b"big-endia"
    assert not any(r.value == "big-endia" for r in recognize_at(big, 0))
    assert any(r.value == "big-endia" for r in recognize_at(big, 0, config=ScanConfig(byteorder="big")))
    fpc, offset = build_fpc_string("cursor on the FPC header")
    assert recognize_at(fpc, 0)[0].value == "cursor on the FPC header"
    assert recognize_at(fpc, offset)[0].value == "cursor on the FPC header"


def test_recognize_at_tries_the_other_pointer_width():
    header, buffer = build_counted_unicode("WOW64 UNICODE_STRING32", buffer_address=0x1020, ptrsize=4)
    data = Image(0x1000, 0x80).put(0x1000, header).put(0x1020, buffer).bytes()
    found = [r for r in recognize_at(data, 0, base=0x1000) if r.kind == "unicode-string"]
    assert [(r.value, r.detail("pointer_size"), r.size) for r in found] == [("WOW64 UNICODE_STRING32", 32, 8)]
    native = recognize_at(data, 0, base=0x1000, config=ScanConfig(ptrsize=4))
    assert native[0].detail("pointer_size") is None and native[0].size == 8


def test_recognize_at_wide_std_strings():
    obj, _ = build_std_string("wstr", "x64", "msvc", address=0x2000, char_size=2)
    found = recognize_at(obj, 0, base=0x2000)
    assert any(r.kind == "std-u16string" and r.value == "wstr" for r in found)


def test_recognize_pointer_free_pascal_and_big_endian():
    blob, offset = build_fpc_string("FPC pointer")
    memory = FlatMemory(b"\x00" * 16 + blob, base=0x1000)
    target = 0x1000 + 16 + offset
    assert recognize_pointer(memory, target) is None
    assert recognize_pointer(memory, target, config=ScanConfig(fpc=True)).value == "FPC pointer"
    assert recognize_pointer(memory, target, config=ScanConfig(fpc=True, ptrsize=4)) is None
    legacy, offset = build_fpc_string("legacy pointer", legacy=True)
    near = FlatMemory(legacy, base=0x2000)  # only 16 bytes before the characters
    assert recognize_pointer(near, 0x2000 + offset, config=ScanConfig(fpc=True)).detail("header") == "fpc64-legacy"
    wide, offset = build_fpc_string("FPC wide", unicode=True)
    assert recognize_pointer(FlatMemory(wide, base=0), offset, config=ScanConfig(fpc=True)).kind == "delphi-unicode"
    heap, offset = build_fpc_string("not a literal", refcount=1)
    assert recognize_pointer(FlatMemory(heap, base=0), offset, config=ScanConfig(fpc=True)) is None
    bad, offset = build_fpc_string("x\x01\x02\x03")
    assert recognize_pointer(FlatMemory(bad, base=0), offset, config=ScanConfig(fpc=True)) is None
    cut, offset = build_fpc_string("cut off")
    assert recognize_pointer(FlatMemory(cut[:-3], base=0), offset, config=ScanConfig(fpc=True)) is None
    long_len = bytearray(build_fpc_string("abc")[0])
    struct.pack_into("<q", long_len, 16, 1 << 40)
    assert recognize_pointer(FlatMemory(bytes(long_len), base=0), 24, config=ScanConfig(fpc=True)) is None
    be, offset = build_unicode_string("BE pointer", byteorder="big")
    be_memory = FlatMemory(be, base=0x3000)
    assert recognize_pointer(be_memory, 0x3000 + offset) is None
    assert recognize_pointer(be_memory, 0x3000 + offset, config=ScanConfig(byteorder="big")).value == "BE pointer"
    assert recognize_pointer(FlatMemory(b"\x00" * 4, base=0), 2, config=ScanConfig(fpc=True)) is None


def test_random_data_stays_quiet_with_every_new_scan():
    rng = random.Random(7)
    data = bytes(rng.randrange(256) for _ in range(1 << 17))
    config = ScanConfig(fpc=True, delphi_heap=True, delphi_rtti=True, bstr=True, std_strings=True,
                        std_char_sizes=(1, 2, 4))
    assert scan(data, base=0x10000, config=config).results == ()


def test_new_scans_are_cancellable():
    def cancel():
        return True

    heap_noise = (b"\xe4\x04\x01\x00" + b"\x00" * 12) * 5000
    assert scan(heap_noise, config=ScanConfig(delphi=False, delphi_heap=True), should_cancel=cancel).cancelled
    rtti_noise = bytes(8 * (4096 * 64 + 8))
    assert scan(rtti_noise, config=ScanConfig(delphi=False, windows_structs=False, delphi_rtti=True),
                should_cancel=cancel).cancelled
    chain_noise = b"ab\x00" * 5000
    assert scan(chain_noise, config=ScanConfig(prefixed_chains=True, min_length=1, **ONLY),
                should_cancel=cancel).cancelled
    bstr_noise = (b"\x08\x00\x00\x00" + b"\x01" * 4) * 5000
    assert scan(bstr_noise, config=ScanConfig(bstr=True, **ONLY), should_cancel=cancel).cancelled


def test_misread_ascii_filter():
    from string_recognizers.core.scanner import misread_ascii

    assert misread_ascii(b"\x06FIndex\x02".decode("utf-16-le"))  # an RTTI name read as UTF-16 (CJK Ext-A)
    assert misread_ascii("敤湉敤湉")  # every character is two printable ASCII bytes
    assert misread_ascii("紀G素G")  # little-endian pointers 0x00477D00, 0x00477D20
    for real in ("中文测试", "日本語のテキスト", "ひらがな", "カタカナ", "Привет, мир", "한국어 텍스트", "Ελληνικά",
                 "Zażółć gęślą jaźń", "café 中文", "plain ASCII", "a-b-", "東京", "مرحبا بالعالم"):
        assert not misread_ascii(real), real


def test_scanned_counted_strings_need_a_terminator_or_an_exact_maximum():
    image = Image(0x1000, 0x100)
    exact = struct.pack("<HHIQ", 8, 8, 0, 0x1080)
    terminated = struct.pack("<HHIQ", 8, 64, 0, 0x10A0)
    stale = struct.pack("<HHIQ", 8, 64, 0, 0x10C0)
    image.put(0x1000, exact).put(0x1010, terminated).put(0x1020, stale)
    image.put(0x1080, "abcd".encode("utf-16-le")).put(0x10A0, "efgh".encode("utf-16-le") + b"\x00\x00")
    image.put(0x10C0, "ijkl".encode("utf-16-le") + "mn".encode("utf-16-le"))
    found = [r.value for r in scan(image.bytes(), base=0x1000, config=ScanConfig(delphi=False)).results]
    assert found == ["abcd", "efgh"]
    relaxed = ScanConfig(delphi=False, relaxed_counted=True)
    assert [r.value for r in scan(image.bytes(), base=0x1000, config=relaxed).results] == ["abcd", "efgh", "ijkl"]
    assert recognize_at(image.bytes(), 0x20, base=0x1000)[0].value == "ijkl"  # explicit requests stay lenient


def test_rtti_current_64_bit_vmt_layout():
    image = Image(BASE, 0x400)
    vmt = BASE + 0x200
    image.put(vmt - 200, struct.pack("<Q", vmt)).put(vmt - 136, struct.pack("<Q", BASE + 0x300))
    image.put(vmt - 168, struct.pack("<Q", BASE + 0x320))
    image.put(BASE + 0x300, build_short_string("TApplication")).put(BASE + 0x320, b"\x07" + build_short_string(
        "TApplication"))
    found = scan(image.bytes(), base=BASE, config=ScanConfig(delphi_rtti=True, **ONLY)).results
    assert [(r.value, r.detail("role")) for r in found] == [("TApplication", "class name"),
                                                            ("TApplication", "type name")]


def test_pointer_range_limits_buffer_pointers():
    header, buffer = build_counted_unicode("outside the range", buffer_address=0x7FF000000000)
    memory = FlatMemory(buffer, base=0x7FF000000000)
    assert len(scan(header, base=0x1000, memory=memory).results) == 1  # memory given: anywhere
    assert scan(header, base=0x1000, memory=memory, pointer_range=(0x1000, 0x2000)).results == ()
    with pytest.raises(TypeError):
        scan(header, pointer_range=[0, 1])  # type: ignore[arg-type]


# --------------------------------------------------------------------------- windowed regular expressions

WINDOW_CONFIGS = [
    ScanConfig(fpc=True, delphi_heap=True, min_length=1),
    ScanConfig(ptrsize=4, delphi_rtti=True, delphi=False, windows_structs=False, min_length=1),
    ScanConfig(delphi_rtti=True, fpc=True, delphi=False, windows_structs=False),
    ScanConfig(prefixed_chains=True, bstr=True, delphi=False, windows_structs=False, min_length=1),
    ScanConfig(std_strings=True, std_char_sizes=(1, 2, 4), std_compiler="libc++-alt", byteorder="big"),
    ScanConfig(bstr=True, short_strings=True, prefixed_chains=True, delphi_heap=True),
    ScanConfig(bstr=True, short_strings=True, prefixed_chains=True, delphi_heap=True, min_length=1,
               max_string_bytes=0x20000),
]


def _window_buffers():
    rng = random.Random(2024)
    pieces = [build_bstr("Hello wide world"), build_bstr("Привет, мир"), "plain UTF-16 text run".encode("utf-16-le"),
              b"\x00\x05Hello\x05World\x03abc", b"\x01\x0fSystem.SysUtils", b"\x02\x15TList<System.Integer>",
              build_unicode_string("heap unicode", refcount=2)[0], build_ansi_string("heap ansi", refcount=0)[0],
              build_fpc_string("fpc text")[0], b"\xff" * 9, bytes(7), b"Identifier_" * 3, b"A" * 70,
              b"\x04\x00\x00\x00ab\x00\x00", BSTR_HELLO, SHORT_TCOMPONENT]
    buffers = []
    for _ in range(30):
        buffers.append(b"".join(rng.choice(pieces) if rng.random() < 0.7 else bytes([rng.randrange(256)])
                                for _ in range(rng.randint(1, 60))))
    fixture = Image(0x1000, 0x400)
    fixture.put(0x1010, DELPHI_UNICODE_TRUE_X64).put(0x1040, DELPHI_ANSI_SET_X64).put(0x1102, BSTR_HELLO)
    fixture.put(0x1200, b"\x00" + SHORT_TCOMPONENT + b"\x00").put(0x1300, build_bstr("x" * 100))
    return buffers + [fixture.bytes()]


@pytest.mark.parametrize("window", [7, 64])
def test_windowed_regex_scans_find_what_one_call_finds(monkeypatch, window):
    buffers = _window_buffers()
    assert max(len(data) for data in buffers) > 10 * window
    expected = [[scan(data, base=0x1000, config=config) for config in WINDOW_CONFIGS] for data in buffers]
    monkeypatch.setattr(scanner_module, "_REGEX_WINDOW", window)
    for data, outcomes in zip(buffers, expected):
        for config, outcome in zip(WINDOW_CONFIGS, outcomes):
            assert scan(data, base=0x1000, config=config) == outcome, (window, config)


class _SpanSpy:
    """A compiled pattern that records how many bytes each of its calls may examine."""

    def __init__(self, real, spans):
        self.real = real
        self.spans = spans

    def finditer(self, data, pos=0, endpos=None):
        end = len(data) if endpos is None else min(endpos, len(data))
        self.spans.append(end - pos)
        return self.real.finditer(data, pos, end)

    def match(self, data, pos=0, endpos=None):
        end = len(data) if endpos is None else min(endpos, len(data))
        self.spans.append(end - pos)
        return self.real.match(data, pos, end)


def test_every_regex_call_stays_within_a_window(monkeypatch):
    spans = []
    windowed, runs = scanner_module._windowed, scanner_module._runs
    monkeypatch.setattr(scanner_module, "_windowed",
                        lambda pattern, data, longest: windowed(_SpanSpy(pattern, spans), data, longest))
    monkeypatch.setattr(scanner_module, "_runs", lambda found, run, data, width, units: runs(
        _SpanSpy(found, spans), _SpanSpy(run, spans), data, width, units))
    monkeypatch.setattr(scanner_module, "_REGEX_WINDOW", 64)
    data = b"".join(_window_buffers())
    assert len(data) > 100 * 64
    scan(data, base=0x1000, config=ScanConfig(bstr=True, short_strings=True, prefixed_chains=True, delphi_heap=True))
    assert len(spans) > 100 and max(spans) <= 64 + 5  # the window plus the BSTR anchor's 6-byte view, minus one


def test_decode_detection_ignores_zero_padding():
    from string_recognizers.core.stackstring import encode_bytes, guess_decoding

    padded = bytes(4096) + b"plain words in a header area " * 20 + bytes(4096)
    assert guess_decoding(padded) is None  # xor 0x65 would turn the padding into "eeee..."
    key_char = encode_bytes([("xor_const", 0x20)], b"cmd.exe /c whoami\x00")  # spaces encode to NUL
    assert guess_decoding(key_char).ops == (("xor_const", 0x20),)
