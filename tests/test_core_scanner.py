import os
import random
import struct
import time

import pytest

from _fixtures import (BSTR_HELLO, DELPHI_ANSI_SET_X64, DELPHI_UNICODE_FALSE_X64, DELPHI_UNICODE_TRUE_X64, Image,
                       Recorder, SHORT_TCOMPONENT, unicode_string_x64, utf16z)
from string_recognizers.core import scanner as scanner_module
from string_recognizers.core.bstr import build_bstr
from string_recognizers.core.delphi import build_ansi_string, build_fpc_string, build_unicode_string
from string_recognizers.core.errors import ParseError
from string_recognizers.core.models import RecognizedString
from string_recognizers.core.reader import FlatMemory
from string_recognizers.core.scanner import (PRIORITY, ScanConfig, misread_ascii, recognize_at, recognize_pointer,
                                             resolve_overlaps, scan)
from string_recognizers.core.stdstring import build_std_string
from string_recognizers.core.winstructs import build_ansi_string as build_counted_ansi
from string_recognizers.core.winstructs import build_unicode_string as build_counted_unicode
from string_recognizers.core.winstructs import read_ansi_string, read_unicode_string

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


# --------------------------------------------------------------------------- work behind pointers is bounded


class _CountingMemory:
    """A Memory that records every read."""

    def __init__(self, memory):
        self.memory = memory
        self.reads = []

    def read(self, address, length):
        self.reads.append((address, length))
        return self.memory.read(address, length)

    @property
    def total(self):
        return sum(length for _address, length in self.reads)


# Cyrillic, Greek and Armenian letters: printable UTF-16LE text without NUL bytes that mixes three writing systems,
# so it is rejected, and whose bytes are no plausible ANSI text either.
_THREE_SCRIPTS = "".join(chr(c) for c in [*range(0x0410, 0x0430), *range(0x03B1, 0x03C9), *range(0x0561, 0x0586)])
_FAR = 0x7FF000000000  # where the hostile buffers live (outside the scanned data)


def _three_script_text(units):
    text = (_THREE_SCRIPTS * (units // len(_THREE_SCRIPTS) + 1))[:units]
    assert not ScanConfig().plausible(text)
    return text


def _counted_headers(count, units, buffer_at, step):
    """``count`` UNICODE_STRINGs (Length = MaximumLength = 2 * units) pointing at ``buffer_at + step * k``."""
    return b"".join(struct.pack("<HHIQ", 2 * units, 2 * units, 0, buffer_at + step * k) for k in range(count))


def _std_objects(count, units, buffer_at):
    """``count`` MSVC heap std::string objects of ``units`` 2-byte UTF-8 characters, all pointing at one buffer."""
    obj, heap = build_std_string(_three_script_text(units), "x64", "msvc", address=BASE, heap_address=buffer_at)
    return obj * count, heap


def _hostile(config, count=2048):
    """Hostile input for ``config`` and a counting Memory holding what its pointers point at."""
    if config.std_strings:
        data, heap = _std_objects(count, 0x7F80, _FAR)
        return data, _CountingMemory(FlatMemory(heap, _FAR))
    # Every structure points at its own place in one long text: no buffer is judged twice.
    units = 0x7FFF
    data = _counted_headers(count, units, _FAR, 2)
    return data, _CountingMemory(FlatMemory(_three_script_text(units + count).encode("utf-16-le"), _FAR))


COUNTED = ScanConfig(delphi=False)
STD = ScanConfig(delphi=False, windows_structs=False, std_strings=True)


def test_structures_sharing_a_rejected_buffer_read_it_once_per_kind():
    count, units = 4096, 0x7FFF
    headers = _counted_headers(count, units, _FAR, 0)
    memory = _CountingMemory(FlatMemory(_three_script_text(units).encode("utf-16-le"), _FAR))
    assert b"\x00" not in memory.memory.data
    started = time.perf_counter()
    outcome = scan(headers, base=BASE, config=COUNTED, memory=memory)
    if os.environ.get("STRING_RECOGNIZERS_PERF"):  # wall-clock budgets are opt-in
        assert time.perf_counter() - started < 30  # an algorithmic bound; this took hours before
    assert outcome.results == () and not outcome.truncated and not outcome.cancelled
    assert memory.reads.count((_FAR, 2 * units)) == 2  # once as UNICODE_STRING, once as ANSI_STRING
    # per kind: the first bytes and the last byte (the probes), then the whole text
    assert memory.total == 2 * (scanner_module._PROBE_BYTES + 1 + 2 * units)


def test_std_strings_sharing_a_rejected_buffer_stay_within_the_budget():
    data, memory = _hostile(STD, count=4096)
    started = time.perf_counter()
    outcome = scan(data, base=BASE, config=STD, memory=memory)
    if os.environ.get("STRING_RECOGNIZERS_PERF"):  # wall-clock budgets are opt-in
        assert time.perf_counter() - started < 30
    assert outcome.results == () and outcome.truncated and not outcome.cancelled
    assert memory.total <= scanner_module.MAX_SCAN_FOLLOWED_BYTES


@pytest.mark.parametrize("config", [COUNTED, STD], ids=["counted", "std"])
def test_reads_behind_pointers_stop_at_the_budget(monkeypatch, config):
    budget = 1 << 20
    monkeypatch.setattr(scanner_module, "MAX_SCAN_FOLLOWED_BYTES", budget)
    data, memory = _hostile(config)
    assert 4 * len(data) < budget  # the budget, not four times the input, applies
    outcome = scan(data, base=BASE, config=config, memory=memory)
    assert outcome.truncated and not outcome.cancelled and outcome.results == ()
    assert budget - 0x20000 < memory.total <= budget


@pytest.mark.parametrize("config", [COUNTED, STD], ids=["counted", "std"])
def test_cancellation_is_polled_by_the_bytes_read_behind_pointers(config):
    data, memory = _hostile(config, count=1024 if config.std_strings else 2048)  # 32 KiB of objects or headers
    assert len(data) // 8 <= scanner_module._CANCEL_EVERY  # too few positions for the position-based poll
    polls = []

    def cancel():
        polls.append(memory.total)
        return len(polls) == 2

    outcome = scan(data, base=BASE, config=config, memory=memory, should_cancel=cancel)
    assert outcome.cancelled and outcome.results == ()
    assert polls[0] == 0 and len(polls) == 2  # polled before the first read behind a pointer, then per MiB
    assert memory.total <= scanner_module._CANCEL_BYTES + 0xFFFF


def test_the_input_size_raises_the_budget(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_SCAN_FOLLOWED_BYTES", 1)
    header, buffer = build_counted_unicode("still found", buffer_address=BASE + 0x100)
    data = Image(BASE, 0x200).put(BASE, header).put(BASE + 0x100, buffer).bytes()
    outcome = scan(data, base=BASE, config=COUNTED)  # four times 0x200 bytes may be read
    assert [r.value for r in outcome.results] == ["still found"] and not outcome.truncated


@pytest.mark.parametrize("config", [COUNTED, STD], ids=["counted", "std"])
def test_the_follow_limit_is_reported_apart_from_the_result_cap(monkeypatch, config):
    monkeypatch.setattr(scanner_module, "MAX_SCAN_FOLLOWED_BYTES", 1 << 20)
    data, memory = _hostile(config)
    outcome = scan(data, base=BASE, config=config, memory=memory)
    assert outcome.follow_limited and outcome.truncated and not outcome.capped and not outcome.cancelled


def test_structures_rejected_before_their_text_is_judged_cost_no_budget(monkeypatch):
    """Buffers with NUL characters are rejected before their text is judged (decoding and the NUL check run in C):
    reading them does not count toward the budget, however much is read."""
    monkeypatch.setattr(scanner_module, "MAX_SCAN_FOLLOWED_BYTES", 1)  # four times the input: 128 KiB
    count, units = 2048, 0x7FFF
    data = _counted_headers(count, units, _FAR, 2)
    text = ("Abcdefg" + chr(0)) * ((units + count) // 8 + 1)
    memory = _CountingMemory(FlatMemory(text[:units + count].encode("utf-16-le"), _FAR))
    outcome = scan(data, base=BASE, config=COUNTED, memory=memory)
    assert outcome.results == () and not outcome.truncated and not outcome.follow_limited
    # each buffer once per kind, and only its first bytes: they already hold a NUL (reading the 64 KiB each claims
    # would be 256 MiB)
    assert memory.reads == [(_FAR + 2 * k, scanner_module._PROBE_BYTES) for k in range(count) for _kind in "UA"]
    polls = []
    memory.reads.clear()
    scan(data, base=BASE, config=COUNTED, memory=memory, should_cancel=lambda: polls.append(1) or False)
    assert len(polls) >= memory.total // (scanner_module._CANCEL_BYTES + 0xFFFF)  # still polled per MiB read


def test_passes_over_the_data_still_run_after_the_follow_limit(monkeypatch):
    """The UNICODE_STRING pass reaches the budget: the std::string pass follows no pointer, while the BSTR,
    ShortString and chain passes (and the Delphi pass before them) still find their strings."""
    budget = 1 << 20
    monkeypatch.setattr(scanner_module, "MAX_SCAN_FOLLOWED_BYTES", budget)
    headers, memory = _hostile(COUNTED)
    tail = Image(BASE + len(headers), 0x400)
    literal, chars = build_unicode_string("Delphi literal", 8)
    tail.put(BASE + len(headers), literal)
    tail.put(BASE + len(headers) + 0x100, BSTR_HELLO)
    tail.put(BASE + len(headers) + 0x200, b"\x00" + SHORT_TCOMPONENT + b"\x00")
    chain = b"".join(bytes((len(word),)) + word for word in (b"one two", b"three four", b"five six")) + b"\x00"
    tail.put(BASE + len(headers) + 0x300, b"\x00" + chain)
    heap = _FAR - 0x1000  # not readable: a std::string pass would try, and fail
    obj, _heap = build_std_string("std::string on the heap", "x64", "msvc", address=BASE + len(headers) + 0x380,
                                  heap_address=heap)
    tail.put(BASE + len(headers) + 0x380, obj)
    config = ScanConfig(bstr=True, short_strings=True, prefixed_chains=True, std_strings=True)
    scan(tail.bytes(), base=BASE + len(headers), config=config, memory=memory)
    assert [read for read in memory.reads if read[0] == heap]  # followed when the budget allows
    memory.reads.clear()
    outcome = scan(headers + tail.bytes(), base=BASE, config=config, memory=memory)
    assert outcome.follow_limited and outcome.truncated and not outcome.capped and not outcome.cancelled
    assert [(r.kind, r.value) for r in outcome.results] == [
        ("delphi-unicode", "Delphi literal"), ("bstr", "Hello"), ("delphi-short", "TComponent"),
        ("u8-prefixed", "one two"), ("u8-prefixed", "three four"), ("u8-prefixed", "five six")]
    assert outcome.results[0].anchor == BASE + len(headers) + chars
    assert memory.total <= budget and not [read for read in memory.reads if read[0] == heap]  # not followed


def test_a_full_scan_is_capped_not_follow_limited():
    data = b"".join(build_counted_unicode(f"string {n:03d}", buffer_address=BASE + 0x2000 + 0x20 * n)[0]
                    for n in range(64))
    image = Image(BASE, 0x3000).put(BASE, data)
    for n in range(64):
        image.put(BASE + 0x2000 + 0x20 * n, build_counted_unicode(f"string {n:03d}", buffer_address=0)[1])
    outcome = scan(image.bytes(), base=BASE, config=ScanConfig(delphi=False, max_results=4))
    assert outcome.capped and outcome.truncated and not outcome.follow_limited and len(outcome.results) == 4


_BASE32 = 0x10000000


def _code_like(rng, size):
    """Bytes with about the share of zero bytes of x86 code (one in six)."""
    return bytes(0 if rng.random() < 0.17 else rng.randrange(1, 256) for _ in range(size))


def test_dense_pointer_table_into_code_is_scanned_in_full(monkeypatch):
    """Benign: a dense 32-bit table whose (u16, u16, u32) entries look like UNICODE_STRING headers pointing into
    code, as in real 32-bit DLLs (a 4 MiB window of shell32 reads over 100 MiB behind such pointers).  Every one
    is rejected before its text is judged, so the scan follows every pointer and loses no result."""
    rng = random.Random(0x5EED)
    code_at, code_size = _BASE32 + 0x8000, 0x20000
    image = Image(_BASE32, 0x8000 + code_size)
    image.put(code_at, _code_like(rng, code_size))
    for slot in range(0x800):  # 16 KiB of table entries
        length = rng.randrange(0x400, 0x10000, 2)
        maximum = length if rng.random() < 0.7 else rng.randrange(length, 0x10000)
        image.put(_BASE32 + 8 * slot, struct.pack("<HHI", length, maximum, code_at + rng.randrange(code_size - length)))
    expected = []
    texts = ["\\Registry\\Machine\\Software", "kernel32.dll", "Привет мир", "日本語のテキスト"]
    for number, text in enumerate(texts):  # real UNICODE_STRINGs after the table
        header, buffer = build_counted_unicode(text, buffer_address=_BASE32 + 0x6000 + 0x100 * number, ptrsize=4)
        image.put(_BASE32 + 0x4000 + 8 * number, header).put(_BASE32 + 0x6000 + 0x100 * number, buffer)
        expected.append(("unicode-string", _BASE32 + 0x4000 + 8 * number, text))
    header, buffer = build_counted_ansi("GetProcAddress", buffer_address=_BASE32 + 0x6800, ptrsize=4)
    image.put(_BASE32 + 0x4040, header).put(_BASE32 + 0x6800, buffer)
    expected.append(("ansi-string", _BASE32 + 0x4040, "GetProcAddress"))
    literal, chars = build_unicode_string("Delphi literal after the table")
    image.put(_BASE32 + 0x5000, literal)
    expected.append(("delphi-unicode", _BASE32 + 0x5000 + chars, "Delphi literal after the table"))
    image.put(_BASE32 + 0x5800, build_bstr("BSTR after the table"))
    expected.append(("bstr", _BASE32 + 0x5804, "BSTR after the table"))
    expected.sort(key=lambda item: item[1])
    data = image.bytes()
    config = ScanConfig(ptrsize=4, bstr=True)
    memory = _CountingMemory(FlatMemory(data, _BASE32))
    outcome = scan(data, base=_BASE32, config=config, memory=memory)
    assert not outcome.truncated and not outcome.follow_limited and not outcome.capped and not outcome.cancelled
    assert [(r.kind, r.anchor, r.value) for r in outcome.results] == expected
    assert memory.total > 4 * len(data)  # far more than the smallest budget for judged text
    # Nothing judged but the real strings: the smallest budget (four times the input, 640 KiB) is plenty.
    monkeypatch.setattr(scanner_module, "MAX_SCAN_FOLLOWED_BYTES", 1)
    assert scan(data, base=_BASE32, config=config) == outcome
    monkeypatch.setattr(scanner_module, "MAX_SCAN_FOLLOWED_BYTES", 1 << 60)
    assert scan(data, base=_BASE32, config=config) == outcome  # the same as with no budget at all


def test_verdict_cache_is_emptied_when_full(monkeypatch):
    monkeypatch.setattr(scanner_module, "_VERDICT_CACHE_MAX", 2)
    image = Image(BASE, 0x1000)
    texts = ["first text", "second text", "third text", "Жук Ωμέγα", "fourth text"]
    for number, text in enumerate(texts * 3):  # every buffer is shared by three structures
        address = BASE + 0x800 + 0x40 * (number % len(texts))
        header, buffer = build_counted_unicode(text, buffer_address=address)
        image.put(BASE + 0x10 * number, header).put(address, buffer)
    memory = _CountingMemory(FlatMemory(image.bytes(), BASE))
    found = scan(image.bytes(), base=BASE, config=COUNTED, memory=memory).results
    assert [(r.anchor, r.value) for r in found] == [
        (BASE + 0x10 * number, text) for number, text in enumerate(texts * 3) if text != "Жук Ωμέγα"]
    assert len(memory.reads) > 2 * len(texts)  # evicted verdicts were judged again
    monkeypatch.setattr(scanner_module, "_VERDICT_CACHE_MAX", 1 << 16)
    assert scan(image.bytes(), base=BASE, config=COUNTED).results == found


def _terminated(memory, result, unit):
    if result.detail("maximum_length") == result.data_length:
        return True
    return memory.read(result.data_start + result.data_length, unit) == b"\x00" * unit


def _reference_counted(data, base, config, memory):
    """The UNICODE_STRING / ANSI_STRING scan as plainly defined: every structure reads and judges its buffer."""
    out = []
    limit = min(config.max_string_bytes, 0xFFFF)
    need = max(config.min_length, 1)
    strict = not config.relaxed_counted
    for offset in range((-base) % 8, len(data) - 16 + 1, 8):
        length, maximum, padding, buffer = struct.unpack_from("<HHIQ", data, offset)
        if (padding and strict) or length == 0 or length > maximum or buffer < 1 or length > limit:
            continue
        result = None
        if length % 2 == 0 and maximum % 2 == 0 and buffer % 2 == 0 and length >= 2 * need:
            try:
                result = read_unicode_string(data, offset, base=base, memory=memory, max_bytes=limit,
                                             check_padding=strict)
            except ParseError:
                result = None
            if result is not None and (not config.plausible(result.value) or misread_ascii(result.value)
                                       or (strict and not _terminated(memory, result, 2))):
                result = None
        if result is None and length >= need:
            try:
                result = read_ansi_string(data, offset, base=base, memory=memory, encoding=config.ansi_encoding,
                                          max_bytes=limit, check_padding=strict)
            except ParseError:
                result = None
            if result is not None and (not config.plausible(result.value)
                                       or (strict and not _terminated(memory, result, 1))):
                result = None
        if result is not None:
            out.append(result)
    return resolve_overlaps(out)


def test_counted_scan_fuzz_matches_the_plain_definition(monkeypatch):
    """Seeded: inflated, shared and distinct buffers; the cached scan finds exactly what reading each one finds."""
    rng = random.Random(0xC0DE)
    texts = ["\\Registry\\Machine", "Привет мир", "Жук Ωμέγα", "日本語のテキスト", "ab", "\x01\x02\x03\x04x",
             "kernel32.dll", "4M4M4M4M", "x" * 300]
    found = 0
    for iteration in range(300):
        cache = rng.randint(1, 4) if iteration % 3 == 0 else 1 << 16
        monkeypatch.setattr(scanner_module, "_VERDICT_CACHE_MAX", cache)
        image = Image(BASE, 0x1000)
        pool = []
        for _ in range(rng.randint(1, 6)):  # buffers several structures may share
            address = BASE + 0x800 + rng.randrange(0, 0x700, rng.choice((1, 2)))
            raw = rng.choice(texts).encode(rng.choice(("utf-16-le", "cp1252", "utf-8")), "replace")
            raw = raw[:0xFFE - (address - BASE)]
            image.put(address, raw)
            if rng.random() < 0.7:
                image.put(address + len(raw), b"\x00\x00")
            pool.append((address, len(raw)))
        for slot in range(0, 0x800, 16):
            if rng.random() < 0.3:
                continue
            if rng.random() < 0.8:
                address, size = rng.choice(pool)
            else:
                address, size = BASE + rng.randrange(0, 0x1000), rng.randrange(1, 0x100)
            length = rng.choice((size, size, size + rng.randint(1, 4), rng.randint(1, 0xFFFF))) & 0xFFFF
            maximum = rng.choice((length, length + 1, length + 2, rng.randint(0, 0xFFFF))) & 0xFFFF
            padding = 0 if rng.random() < 0.9 else rng.randint(1, 0xFFFFFFFF)
            image.put(BASE + slot, struct.pack("<HHIQ", length, maximum, padding, address))
        data = bytearray(image.bytes())
        for _ in range(rng.randint(0, 8)):  # bit flips
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        data = bytes(data)
        config = ScanConfig(delphi=False, relaxed_counted=rng.random() < 0.3, min_length=rng.choice((1, 4)),
                            max_string_bytes=rng.choice((0x80, 0x10000)))
        memory = FlatMemory(data, BASE)
        outcome = scan(data, base=BASE, config=config, memory=memory)
        assert not outcome.truncated and not outcome.cancelled
        assert list(outcome.results) == _reference_counted(data, BASE, config, memory), iteration
        found += len(outcome.results)
    assert found > 1000  # the fuzz cases are not all rejected
