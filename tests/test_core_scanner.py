import random
import struct

import pytest

from _fixtures import (BSTR_HELLO, DELPHI_ANSI_SET_X64, DELPHI_UNICODE_FALSE_X64, DELPHI_UNICODE_TRUE_X64, Image,
                       Recorder, SHORT_TCOMPONENT, unicode_string_x64, utf16z)
from string_recognizers.core import scanner as scanner_module
from string_recognizers.core.bstr import build_bstr
from string_recognizers.core.delphi import build_ansi_string, build_fpc_string, build_unicode_string
from string_recognizers.core.models import RecognizedString
from string_recognizers.core.reader import FlatMemory
from string_recognizers.core.scanner import (PRIORITY, ScanConfig, recognize_at, recognize_pointer, resolve_overlaps,
                                             scan)
from string_recognizers.core.stdstring import build_std_string
from string_recognizers.core.winstructs import build_ansi_string as build_counted_ansi
from string_recognizers.core.winstructs import build_unicode_string as build_counted_unicode

BASE = 0x400000


def _image():
    image = Image(BASE, 0x1000)
    image.put(BASE + 0x10, DELPHI_UNICODE_TRUE_X64)  # chars at 0x40001c
    image.put(BASE + 0x40, DELPHI_ANSI_SET_X64)  # chars at 0x40004c
    header, buffer = build_counted_unicode("\\??\\C:\\Windows", buffer_address=BASE + 0x210)
    image.put(BASE + 0x200, header).put(BASE + 0x210, buffer)
    header, buffer = build_counted_ansi("RegisterClassExA", buffer_address=BASE + 0x260)
    image.put(BASE + 0x248, header).put(BASE + 0x260, buffer)
    image.put(BASE + 0x302, BSTR_HELLO)
    image.put(BASE + 0x400, b"\x00" + SHORT_TCOMPONENT + b"\x00")
    obj, heap = build_std_string("std::string on the heap", "x64", "msvc", address=BASE + 0x500,
                                 heap_address=BASE + 0x540)
    image.put(BASE + 0x500, obj).put(BASE + 0x540, heap)
    obj, _ = build_std_string("short one", "x64", "msvc", address=BASE + 0x600)
    image.put(BASE + 0x600, obj)
    return image


ALL = ScanConfig(bstr=True, short_strings=True, std_strings=True)


def test_scan_finds_every_enabled_kind():
    outcome = scan(_image().bytes(), base=BASE, config=ALL)
    assert not outcome.truncated and not outcome.cancelled
    found = [(r.kind, r.anchor, r.value) for r in outcome.results]
    assert found == [
        ("delphi-unicode", BASE + 0x1C, "True"),
        ("delphi-ansi", BASE + 0x4C, "[Set]"),
        ("unicode-string", BASE + 0x200, "\\??\\C:\\Windows"),
        ("ansi-string", BASE + 0x248, "RegisterClassExA"),
        ("bstr", BASE + 0x306, "Hello"),
        ("delphi-short", BASE + 0x401, "TComponent"),
        ("std-string", BASE + 0x500, "std::string on the heap"),
        ("std-string", BASE + 0x600, "short one"),
    ]


def test_default_config_scans_delphi_and_windows_structs_only():
    kinds = {r.kind for r in scan(_image().bytes(), base=BASE).results}
    assert kinds == {"delphi-unicode", "delphi-ansi", "unicode-string", "ansi-string"}
    none = ScanConfig(delphi=False, windows_structs=False)
    assert scan(_image().bytes(), base=BASE, config=none).results == ()


def test_scan_respects_alignment_and_min_length():
    image = _image()
    shifted = Image(BASE + 4, 0x1000)
    shifted.data[:] = image.data  # every structure now sits at a non-pointer-aligned address
    kinds = {r.kind for r in scan(shifted.bytes(), base=BASE + 4).results}
    assert "unicode-string" not in kinds and "ansi-string" not in kinds
    strict = ScanConfig(min_length=6)
    values = {r.value for r in scan(image.bytes(), base=BASE, config=strict).results}
    assert "True" not in values and "[Set]" not in values and "RegisterClassExA" in values


def test_scan_rejects_implausible_text_and_heap_refcounts():
    image = Image(0, 0x100)
    blob, _ = build_ansi_string("\x01\x02\x03\x04\x05", codepage=1252)
    image.put(0x10, blob)
    blob, _ = build_unicode_string("heap string", refcount=1)  # not a literal
    image.put(0x40, blob)
    assert scan(image.bytes()).results == ()


def test_scan_x86_structures_and_legacy_delphi():
    image = Image(0x1000, 0x200)
    header, buffer = build_counted_unicode("x86 counted", buffer_address=0x1100, ptrsize=4)
    image.put(0x1008, header).put(0x1100, buffer)
    legacy, _ = build_ansi_string("Legacy literal", legacy=True)
    image.put(0x1040, legacy)
    found = {(r.kind, r.value) for r in scan(image.bytes(), base=0x1000, config=ScanConfig(ptrsize=4)).results}
    assert found == {("unicode-string", "x86 counted"), ("delphi-ansi", "Legacy literal")}
    assert ("delphi-ansi", "Legacy literal") not in {
        (r.kind, r.value) for r in scan(image.bytes(), base=0x1000, config=ScanConfig(ptrsize=8)).results}


def test_scan_follows_pointers_through_external_memory():
    header, _buffer = build_counted_unicode("outside the buffer", buffer_address=0x7FF000000000)
    memory = FlatMemory(utf16z("outside the buffer"), base=0x7FF000000000)
    assert scan(header, base=0x1000).results == ()
    [result] = scan(header, base=0x1000, memory=memory).results
    assert result.value == "outside the buffer" and result.data_start == 0x7FF000000000


def test_scan_bstr_needs_exact_prefix_and_terminator():
    image = Image(0, 0x80)
    image.put(0x10, build_bstr("exact"))
    image.put(0x30, b"\x08\x00\x00\x00" + "longer text".encode("utf-16-le") + b"\x00\x00")  # prefix too short
    image.put(0x60, "no prefix".encode("utf-16-le"))
    found = [r.value for r in scan(image.bytes(), config=ScanConfig(bstr=True, delphi=False)).results]
    assert found == ["exact"]


def test_scan_short_strings_are_rtti_style_names():
    data = (b"\x00\x05Hello world\x00" + b"\x30" + b"Abcdefghij" * 5 + b"\x00\x09abc\x00"
            + b"\x01\x0fSystem.SysUtils\x02" + b"\x01\x15TList<System.Integer>\x00" + b"\x04#_Su\x00"
            + b"\x04 abc\x00" + b"\x00 " + b"A" * 40 + b"\x00" + b"\x01\x05abcd")
    found = [r.value for r in scan(data, config=ScanConfig(short_strings=True, delphi=False)).results]
    # Rejected: a run without a matching length byte, '#_Su' and ' abc' (not names), a 32-byte name whose
    # length byte (0x20) is printable, and a length byte longer than the name that follows.
    assert found == ["Hello", "System.SysUtils", "TList<System.Integer>"]


def test_scan_std_strings_other_compilers():
    image = Image(0x10000, 0x200)
    obj, heap = build_std_string("libc++ long string example", "x64", "libc++", address=0x10000,
                                 heap_address=0x10100)
    image.put(0x10000, obj).put(0x10100, heap)
    config = ScanConfig(std_strings=True, std_compiler="libc++", delphi=False, windows_structs=False)
    assert [r.value for r in scan(image.bytes(), base=0x10000, config=config).results] == [
        "libc++ long string example"]
    obj, heap = build_std_string("copy on write", "x64", "libstdc++-cow", address=0x10000, heap_address=0x10100)
    cow = Image(0x10000, 0x200).put(0x10000, obj).put(0x10100, heap)
    config = ScanConfig(std_strings=True, std_compiler="libstdc++", delphi=False, windows_structs=False)
    found = {r.value for r in scan(cow.bytes(), base=0x10000, config=config).results}
    assert "copy on write" in found


def test_scan_truncation_and_cancellation():
    outcome = scan(_image().bytes(), base=BASE, config=ScanConfig(max_results=2))
    assert outcome.truncated and len(outcome.results) == 2
    noisy = b"\xff\xff\xff\xff" * 10000
    calls = []

    def cancel():
        calls.append(1)
        return True

    outcome = scan(noisy, should_cancel=cancel)
    assert outcome.cancelled and calls and outcome.results == ()
    counted = scan(bytes(8 * 5000), config=ScanConfig(delphi=False), should_cancel=cancel)
    assert counted.cancelled
    for config in (ScanConfig(delphi=False, windows_structs=False, bstr=True, min_length=1),
                   ScanConfig(delphi=False, windows_structs=False, short_strings=True, min_length=1),
                   ScanConfig(delphi=False, windows_structs=False, std_strings=True)):
        data = ("ab".encode("utf-16-le") + b"\x01\x01") * 5000 if config.bstr else (b"ab\x01" * 5000 if
                                                                                     config.short_strings else
                                                                                     bytes(8 * 5000))
        assert scan(data, config=config, should_cancel=cancel).cancelled


def _shared_buffer_structures(count=2048, units=0x7FFF):
    """``count`` aligned UNICODE_STRINGs whose Buffer all point at one buffer of ``units`` 'A' characters."""
    buffer_at = BASE + 16 * count
    headers = struct.pack("<HHIQ", 2 * units, 2 * units, 0, buffer_at) * count
    return headers + "A".encode("utf-16-le") * units + b"\x00\x00"


def test_scan_collection_is_bounded_by_text(monkeypatch):
    data = _shared_buffer_structures()
    cap = 1 << 20
    monkeypatch.setattr(scanner_module, "MAX_SCAN_CHARS", cap)
    outcome = scan(data, base=BASE, config=ScanConfig(delphi=False))
    assert outcome.truncated and not outcome.cancelled and outcome.results
    assert {r.kind for r in outcome.results} == {"unicode-string"}
    assert sum(len(r.value) for r in outcome.results) <= cap + 0xFFFF


def test_scan_collection_is_bounded_by_count():
    data = _shared_buffer_structures(count=256, units=8)
    outcome = scan(data, base=BASE, config=ScanConfig(delphi=False, max_results=8))
    assert outcome.truncated and len(outcome.results) == 8
    assert len(scan(data, base=BASE, config=ScanConfig(delphi=False)).results) == 256  # uncapped: every one


def _count_calls(monkeypatch, name):
    calls = []
    real = getattr(scanner_module, name)

    def counting(*args):
        calls.append(args)
        return real(*args)

    monkeypatch.setattr(scanner_module, name, counting)
    return calls


def test_runs_of_ff_bytes_cost_a_few_literal_checks(monkeypatch):
    delphi_calls = _count_calls(monkeypatch, "_delphi_at")
    fpc_calls = _count_calls(monkeypatch, "_fpc_at")
    data = b"\xff" * (1 << 20)  # erased flash, padding
    for config in (ScanConfig(windows_structs=False), ScanConfig(windows_structs=False, fpc=True),
                   ScanConfig(windows_structs=False, ptrsize=4)):
        delphi_calls.clear()
        fpc_calls.clear()
        assert scan(data, config=config).results == ()
        assert len(delphi_calls) <= 16 and len(fpc_calls) <= 16


def test_literals_right_after_a_run_of_ff_bytes_are_found():
    legacy, _ = build_ansi_string("Legacy literal after padding", legacy=True)
    data = b"\xff" * 61 + legacy + bytes(8)  # its refCnt continues the run
    found = scan(data, config=ScanConfig(ptrsize=4, windows_structs=False)).results
    assert [(r.value, r.detail("header")) for r in found] == [("Legacy literal after padding", "legacy")]
    fpc, _ = build_fpc_string("FPC literal after padding", legacy=True, codepage=1252)
    data = b"\xff" * 61 + fpc + bytes(8)  # its 8-byte Ref continues the run
    found = scan(data, config=ScanConfig(fpc=True, windows_structs=False)).results
    assert [(r.value, r.detail("header")) for r in found] == [("FPC literal after padding", "fpc64-legacy")]
    modern, _ = build_ansi_string("modern literal", 8)
    data = b"\xff" * 33 + modern + b"\xff" * 40 + modern + bytes(8)
    assert [r.value for r in scan(data, config=ScanConfig(windows_structs=False)).results] == ["modern literal"] * 2


def test_resolve_overlaps_prefers_priority_then_position():
    def make(kind, start, end, value="text"):
        return RecognizedString(kind, value, start, end, start, start, end - start, "utf-8")

    unicode = make("delphi-unicode", 10, 30)
    bstr = make("bstr", 20, 40)
    short = make("delphi-short", 40, 50)
    duplicate = make("delphi-unicode", 10, 30)
    zero = make("std-string", 60, 60)
    kept = resolve_overlaps([short, bstr, unicode, duplicate, zero])
    assert kept == [unicode, short, zero]
    assert resolve_overlaps([]) == []
    assert PRIORITY[0] == "delphi-unicode" and len(set(PRIORITY)) == len(PRIORITY)


def test_scan_config_validation():
    with pytest.raises(ValueError):
        ScanConfig(ptrsize=2)
    with pytest.raises(ValueError):
        ScanConfig(std_compiler="borland")
    with pytest.raises(ValueError):
        ScanConfig(min_printable_ratio=2)
    with pytest.raises(ValueError):
        ScanConfig(max_string_bytes=0)
    with pytest.raises(ValueError):
        ScanConfig(max_results=0)
    with pytest.raises(ValueError):
        ScanConfig(max_scripts=-1)
    with pytest.raises(ValueError):
        ScanConfig(ansi_encoding="utf-16-le")
    with pytest.raises(TypeError):
        ScanConfig(bstr=1)  # type: ignore[arg-type]
    assert ScanConfig(ansi_encoding="latin1").ansi_encoding == "iso8859-1"
    assert ScanConfig(min_printable_ratio=1).min_printable_ratio == 1.0
    with pytest.raises(TypeError):
        scan(b"", config="all")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        scan(b"", base=-1)


# --------------------------------------------------------------------------- one address


def test_recognize_at_delphi_chars_and_header():
    data = _image().bytes()
    [best, *_rest] = recognize_at(data, 0x1C, base=BASE)
    assert best.kind == "delphi-unicode" and best.value == "True"
    from_header = recognize_at(data, 0x10, base=BASE)
    assert from_header[0].kind == "delphi-unicode" and from_header[0].start == BASE + 0x10
    ansi = recognize_at(data, 0x40, base=BASE)
    assert ansi[0].kind == "delphi-ansi" and ansi[0].value == "[Set]"


def test_recognize_at_structures_and_prefixes():
    data = _image().bytes()
    assert recognize_at(data, 0x200, base=BASE)[0].kind == "unicode-string"
    assert recognize_at(data, 0x248, base=BASE)[0].kind == "ansi-string"
    assert {r.kind for r in recognize_at(data, 0x302, base=BASE)} >= {"bstr", "u32-prefixed"}
    assert recognize_at(data, 0x306, base=BASE)[0].kind == "bstr"
    assert recognize_at(data, 0x401, base=BASE)[0].value == "TComponent"
    assert recognize_at(data, 0x500, base=BASE)[0].value == "std::string on the heap"
    layouts = {r.detail("layout") for r in recognize_at(data, 0x600, base=BASE)}
    assert "msvc-sso" in layouts
    assert recognize_at(b"\x00" * 64, 8) == ()
    assert recognize_at(b"\x03abc", 0)[0].kind in ("delphi-short", "u8-prefixed")


def test_recognize_at_x86_legacy_header():
    legacy, _ = build_ansi_string("Old Delphi", legacy=True)
    result = recognize_at(legacy, 0, config=ScanConfig(ptrsize=4))
    assert result[0].value == "Old Delphi" and result[0].detail("header") == "legacy"


def test_recognize_at_ranks_by_quality():
    data = b"\x05\x00\x00\x00Hello\x00"
    results = recognize_at(data, 0)
    assert results[0].value == "Hello"
    assert all(r.value for r in results)


def test_recognize_at_argument_errors():
    with pytest.raises(TypeError):
        recognize_at(b"", 0, config=object())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        recognize_at(b"", "0")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        recognize_at(b"", 0, min_length=-1)


# --------------------------------------------------------------------------- one pointer


def test_recognize_pointer_kinds_and_minimal_reads():
    memory = FlatMemory(_image().bytes(), base=BASE)
    recorder = Recorder(memory)
    result = recognize_pointer(recorder, BASE + 0x1C)
    assert result.kind == "delphi-unicode" and result.value == "True"
    assert recorder.reads == [(BASE + 0x10, 12), (BASE + 0x10, 12 + 2 * 5)]
    assert recognize_pointer(memory, BASE + 0x4C).value == "[Set]"
    assert recognize_pointer(memory, BASE + 0x306).kind == "bstr"
    assert recognize_pointer(memory, BASE + 0x200).value == "\\??\\C:\\Windows"
    assert recognize_pointer(memory, BASE + 0x248).value == "RegisterClassExA"
    assert recognize_pointer(memory, BASE + 0x401) is None
    assert recognize_pointer(memory, BASE + 0x401, short_strings=True).value == "TComponent"
    assert recognize_pointer(memory, BASE + 0x500) is None  # std::string objects are not recognized here
    assert recognize_pointer(memory, BASE + 0x800) is None
    assert recognize_pointer(memory, -1) is None
    assert recognize_pointer(memory, 2 ** 64) is None


def test_recognize_pointer_near_the_start_of_memory():
    legacy, offset = build_ansi_string("near start", legacy=True)
    memory = FlatMemory(legacy, base=0x2000)
    result = recognize_pointer(memory, 0x2000 + offset, config=ScanConfig(ptrsize=4))
    assert result.value == "near start" and result.detail("header") == "legacy"
    assert recognize_pointer(FlatMemory(b"\x01abc", base=0), 1) is None


def test_recognize_pointer_rejects_broken_candidates():
    blob = bytearray(DELPHI_UNICODE_FALSE_X64)
    blob[-2:] = b"AA"  # terminator destroyed
    memory = FlatMemory(bytes(blob), base=0x1000)
    assert recognize_pointer(memory, 0x100C) is None
    truncated = FlatMemory(DELPHI_UNICODE_FALSE_X64[:-4], base=0x1000)
    assert recognize_pointer(truncated, 0x100C) is None
    garbage_bstr = FlatMemory(b"\x08\x00\x00\x00" + "ab".encode("utf-16-le"), base=0)
    assert recognize_pointer(garbage_bstr, 4) is None
    struct_only = FlatMemory(unicode_string_x64(0xDEAD0000), base=0)
    assert recognize_pointer(struct_only, 0) is None
    control = FlatMemory(build_bstr("\x01\x02\x03\x04"), base=0)
    assert recognize_pointer(control, 4) is None
    with pytest.raises(TypeError):
        recognize_pointer(memory, 1.0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        recognize_pointer(memory, 0, short_strings=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        recognize_pointer(memory, 0, config={})  # type: ignore[arg-type]


def test_random_data_yields_no_structured_false_positives():
    rng = random.Random(42)
    data = bytes(rng.randrange(256) for _ in range(1 << 18))
    for compiler in ("msvc", "libstdc++", "libc++"):
        config = ScanConfig(bstr=True, std_strings=True, std_compiler=compiler)
        assert scan(data, base=0x10000, config=config).results == ()
    # ShortStrings have no structure beyond the length byte: random data does produce a few.
    shorts = scan(data, base=0x10000, config=ScanConfig(delphi=False, windows_structs=False, short_strings=True))
    assert all(r.kind == "delphi-short" for r in shorts.results) and len(shorts.results) < 32


def test_counted_strings_with_unreadable_text_are_dropped():
    image = Image(0, 0x80)
    header, _ = build_counted_unicode("abcd", buffer_address=0x40)
    image.put(0, header).put(0x40, "\x01\x02\x03\x04".encode("utf-16-le"))  # UTF-16 controls; as ANSI: NULs
    assert scan(image.bytes()).results == ()


def test_recognize_pointer_rejects_a_bstr_without_terminator():
    memory = FlatMemory(b"\x04\x00\x00\x00" + "ab".encode("utf-16-le") + b"XX", base=0)
    assert recognize_pointer(memory, 4) is None


def test_recognize_pointer_bstr_at_the_start_of_memory():
    assert recognize_pointer(FlatMemory(BSTR_HELLO, base=0), 4).value == "Hello"


def test_recognize_pointer_short_string_edge_cases():
    config = ScanConfig(min_length=1)
    assert recognize_pointer(FlatMemory(b"\x03\xff\xfe\xfd", base=0x100), 0x100, short_strings=True,
                             config=config) is None  # not UTF-8
    assert recognize_pointer(FlatMemory(b"\x09abc", base=0x100), 0x100, short_strings=True, config=config) is None
    assert recognize_pointer(FlatMemory(b"\x00abc", base=0x100), 0x100, short_strings=True, config=config) is None
    assert recognize_pointer(FlatMemory(b"", base=0x100), 0x100, short_strings=True, config=config) is None


def test_implausible_ansi_counted_strings_are_dropped():
    image = Image(0, 0x80)
    image.put(0, bytes.fromhex("0500 0600 00000000") + (0x40).to_bytes(8, "little"))
    image.put(0x40, b"\x01\x02\x03\x04\x05")
    assert scan(image.bytes()).results == ()


def test_resolve_overlaps_matches_a_brute_force_reference():
    rank = {kind: index for index, kind in enumerate(PRIORITY)}

    def reference(results):
        unique = {}
        for r in results:
            unique.setdefault((r.kind, r.start, r.end, r.data_start), r)
        kept = []
        for r in sorted(unique.values(), key=lambda r: (rank[r.kind], r.start, r.end, r.value)):
            lo, hi = r.start, max(r.end, r.start + 1)
            if not any(lo < max(k.end, k.start + 1) and k.start < hi for k in kept):
                kept.append(r)
        return sorted(kept, key=lambda r: (r.start, rank[r.kind], r.end, r.value))

    rng = random.Random(42)
    for _ in range(200):
        results = []
        for _ in range(rng.randint(0, 60)):
            start = rng.randrange(0, 300)
            results.append(RecognizedString(rng.choice(PRIORITY), rng.choice("ab"), start, start + rng.randint(0, 24),
                                            start, start, 1, "utf-8"))
        assert resolve_overlaps(results) == reference(results)
