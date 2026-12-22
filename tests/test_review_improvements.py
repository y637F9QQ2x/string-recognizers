"""Reviewed improvements: the 16-bit chain text guard, the push-sequence ShortString filter in code, the RTTI pass
without a per-slot int tuple, cancellable stack-string annotation and the reason a capped scan reports."""

import random
import re
import struct
import tracemalloc
import types

import binaryninja as bn
import pytest

import _mlil as il
from _fixtures import Image
from string_recognizers import bn_adapter as adapter
from string_recognizers import plugin
from string_recognizers.core import prefixed
from string_recognizers.core import scanner as scanner_module
from string_recognizers.core.delphi import build_short_string
from string_recognizers.core.models import KIND_LABELS, RecognizedString
from string_recognizers.core.report import MARKER
from string_recognizers.core.scanner import ScanConfig, scan

BASE = 0x400000
ONLY = dict(delphi=False, windows_structs=False)
CHAINS = ScanConfig(prefixed_chains=True, **ONLY)
SHORTS = ScanConfig(short_strings=True, **ONLY)


def values(outcome):
    return [r.value for r in outcome.results]


# --------------------------------------------------------------------------- 16-bit chains


# UTF-16 message text whose spaces (0x0020 = 32) precede runs of exactly 32 characters: read as code-unit counts,
# it splits into a "chain" of three strings.
MESSAGE = (" corruption was discovered in the file system structure on volume. Run CHKDSK utility on the volume"
           ).encode("utf-16-le")


def test_utf16_text_is_not_a_16_bit_chain(monkeypatch):
    data = b"\x00\x00" + MESSAGE + b"\x00\x00"
    assert scan(data, config=CHAINS).results == ()
    # Without the 16-bit guard the same bytes do form a chain: the test exercises the guard.
    monkeypatch.setattr(scanner_module, "_TEXT_RUNS", {1: scanner_module._TEXT_RUN, 2: re.compile(rb"(?!)")})
    assert values(scan(data, config=CHAINS)) == ["corruption was discovered in the",
                                                  "file system structure on volume.",
                                                  "Run CHKDSK utility on the volume"]


def test_16_bit_chain_with_a_non_text_count_is_still_found():
    texts = ("corruption was discovered in the", "Open", "Exit")
    chain = b"".join(prefixed.build_prefixed(t, 2, encoding="utf-16-le", length_units="code_units") for t in texts)
    data = b"\x00\x00" + chain + b"\x00\x00"
    found = scan(data, config=CHAINS).results
    assert [(r.kind, r.value) for r in found] == [("u16-prefixed", t) for t in texts]
    assert all(r.detail("source") == "chain" for r in found)


def test_8_bit_chain_guard_is_unchanged():
    text = b"Header\r\n\nabcdefghij\nklmnopqrst\n\r\n\tabcdefghi\nfirst line\nnext lines\nlast line.\n"
    assert scan(b"\x00" + text + b"\x00", config=CHAINS).results == ()
    assert values(scan(b"\x00\x05Hello\x0aabcdefghij\x0aklmnopqrst\x00", config=CHAINS)) == [
        "Hello", "abcdefghij", "klmnopqrst"]


# --------------------------------------------------------------------------- ShortStrings in code


SHORT_DATA = b"\x00\x08UVWATAUA\x00\x00\x08UVWXATAU\x00\x00\x0aTComponent\x00\x00"


def test_push_sequences_in_code_are_not_short_strings():
    every = ["UVWATAUA", "UVWXATAU", "TComponent"]
    assert values(scan(SHORT_DATA, base=0x1000, config=SHORTS)) == every  # no code ranges: unchanged
    code = [(0x1000, 0x1000 + len(SHORT_DATA))]
    assert values(scan(SHORT_DATA, base=0x1000, config=SHORTS, code_ranges=code)) == ["UVWXATAU", "TComponent"]
    assert values(scan(SHORT_DATA, base=0x1000, config=SHORTS, code_ranges=[(0x2000, 0x3000)])) == every
    # Only the push name's length byte (at 0x1001) decides: a range ending before it keeps the name.
    assert values(scan(SHORT_DATA, base=0x1000, config=SHORTS, code_ranges=((0x1000, 0x1001),))) == every
    assert values(scan(SHORT_DATA, base=0x1000, config=SHORTS, code_ranges=((0x1001, 0x1002),))) == every[1:]


def test_code_ranges_are_validated():
    for bad in ("ab", b"ab", [(1,)], [(1, 2, 3)], [[1, 2]], [(1.0, 2)], [(1, True)]):
        with pytest.raises(TypeError):
            scan(SHORT_DATA, config=SHORTS, code_ranges=bad)


def test_rtti_names_in_code_are_kept():
    image = Image(BASE, 0x400)
    vmt = BASE + 0x200
    image.put(vmt - 176, struct.pack("<Q", vmt)).put(vmt - 112, struct.pack("<Q", BASE + 0x300))
    image.put(BASE + 0x300, build_short_string("UVWATAUA"))
    found = scan(image.bytes(), base=BASE, config=ScanConfig(delphi_rtti=True, **ONLY),
                 code_ranges=[(BASE, BASE + 0x400)]).results
    assert [r.value for r in found] == ["UVWATAUA"]


# --------------------------------------------------------------------------- RTTI pass


def _rtti_images():
    image32 = Image(BASE, 0x400)
    vmt = BASE + 0x100  # the window below starts unaligned: the cast starts at the first aligned slot
    image32.put(vmt - 88, struct.pack("<I", vmt)).put(vmt - 56, struct.pack("<I", BASE + 0x300))
    image32.put(BASE + 0x300, build_short_string("TAligned"))
    image64 = Image(BASE, 0x400)
    vmt = BASE + 0x200
    image64.put(vmt - 176, struct.pack("<Q", vmt)).put(vmt - 112, struct.pack("<Q", BASE + 0x300))
    image64.put(BASE + 0x300, build_short_string("TForm1"))
    fpc = Image(BASE, 0x200)
    fpc.put(BASE + 0x40, struct.pack("<qqQQ", 0x48, -0x48, 0, BASE + 0x100))
    fpc.put(BASE + 0x100, build_short_string("TFpcObject"))
    return [(image32.bytes()[1:], BASE + 1, ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY)),
            (image64.bytes(), BASE, ScanConfig(delphi_rtti=True, **ONLY)),
            (fpc.bytes(), BASE, ScanConfig(delphi_rtti=True, fpc=True, **ONLY))]


def test_rtti_pass_gives_the_same_results_with_and_without_the_memoryview(monkeypatch):
    cast = [scan(data, base=base, config=config).results for data, base, config in _rtti_images()]
    assert [[r.value for r in results] for results in cast] == [["TAligned"], ["TForm1"], ["TFpcObject"]]
    monkeypatch.setattr(scanner_module, "_LITTLE_HOST", False)  # forces struct.unpack
    unpacked = [scan(data, base=base, config=config).results for data, base, config in _rtti_images()]
    assert unpacked == cast


def test_big_endian_rtti_pass_unpacks():
    image = Image(BASE, 0x400)
    vmt = BASE + 0x100
    image.put(vmt - 88, struct.pack(">I", vmt)).put(vmt - 56, struct.pack(">I", BASE + 0x300))
    image.put(BASE + 0x300, build_short_string("TBigEndian"))
    config = ScanConfig(ptrsize=4, byteorder="big", delphi_rtti=True, **ONLY)
    assert values(scan(image.bytes(), base=BASE, config=config)) == ["TBigEndian"]


def test_rtti_pass_does_not_unpack_the_window():
    data = bytes(1 << 20)  # 262144 slots of 4 bytes: unpacked, about 10 MiB of int objects and tuple
    config = ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY)
    tracemalloc.start()
    try:
        scan(data, base=BASE, config=config)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 4 << 20


# --------------------------------------------------------------------------- adapter: code ranges and caps


def _short_view():
    text, data, end = BASE + 0x1000, BASE + 0x2000, BASE + 0x3000
    image = Image(BASE, end - BASE)
    image.put(text + 0x10, b"\x08UVWATAUA").put(data + 0x10, b"\x08UVWATAUA")
    segments = [bn.Segment(text, data, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable),
                bn.Segment(data, end, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable)]
    return bn.BinaryView(image.bytes(), start=BASE, segments=segments), text, data, end


def test_scan_view_skips_push_sequences_only_in_executable_segments():
    view, text, data, end = _short_view()
    assert adapter.code_ranges(view) == [(text, data)]
    outcome = adapter.scan_view(view, SHORTS, [(text, end)], max_bytes=1 << 20)
    assert [(r.value, r.start) for r in outcome.results] == [("UVWATAUA", data + 0x10)]


def test_code_ranges_tolerate_broken_segments():
    class Broken:
        @property
        def segments(self):
            raise RuntimeError("view closed")

    assert adapter.code_ranges(Broken()) == []
    assert adapter.code_ranges(types.SimpleNamespace(segments=None)) == []


def _three_strings_view():
    image = Image(BASE, 0x300)
    for index, name in enumerate(("TFirstName", "TSecondName", "TThirdName")):
        image.put(BASE + 0x20 + 0x40 * index, b"\x00" + build_short_string(name))
    return bn.BinaryView(image.bytes(), start=BASE, segments=[
        bn.Segment(BASE, BASE + 0x300, bn.SegmentFlag.SegmentReadable)])


def test_capped_scan_names_its_reason_and_count():
    view = _three_strings_view()
    config = ScanConfig(short_strings=True, max_results=1, **ONLY)
    outcome = adapter.scan_view(view, config, [(BASE, BASE + 0x300)], max_bytes=1 << 20)
    assert outcome.capped and len(outcome.results) == 1
    assert outcome.cap_reason == "results" and outcome.found_count == 3
    text = adapter.cap_text(outcome, 1)
    assert text.startswith("capped at 1; later strings were dropped")
    assert "stopped by: more results than the maximum" in text and text.endswith("at least 3 strings were found")
    assert adapter.cap_text(outcome, 1, 5).endswith("at least 5 strings were found")
    uncapped = adapter.scan_view(view, ScanConfig(short_strings=True, **ONLY), [(BASE, BASE + 0x300)],
                                 max_bytes=1 << 20)
    assert not uncapped.capped and uncapped.cap_reason == "" and uncapped.found_count == 3


def test_kept_and_window_caps_are_named(monkeypatch):
    view = _three_strings_view()
    config = ScanConfig(short_strings=True, max_results=1, **ONLY)
    # Small windows: one string per window, so the run stops once it kept more than twice the maximum.
    outcome = adapter.scan_view(view, config, [(BASE, BASE + 0x300)], max_bytes=1 << 20, chunk=0x40)
    assert outcome.capped and outcome.cap_reason == "kept"
    assert "more than twice the maximum results kept" in adapter.cap_text(outcome, 1)
    monkeypatch.setattr(adapter.core_scanner, "MAX_SCAN_CHARS", 5)
    outcome = adapter.scan_view(view, ScanConfig(short_strings=True, **ONLY), [(BASE, BASE + 0x300)],
                                max_bytes=1 << 20, chunk=0x40)
    assert outcome.capped and outcome.cap_reason in ("chars", "candidates")
    assert "stopped by:" in adapter.cap_text(outcome, 100000)
    for reason in adapter.CAP_REASONS:
        scan_ = adapter.ViewScan([], 0, 0, capped=True, cap_reason=reason)
        assert f"stopped by: {adapter.CAP_REASONS[reason]}" in adapter.cap_text(scan_, 1)
    assert "stopped by" not in adapter.cap_text(adapter.ViewScan([], 0, 0, capped=True), 1)


def test_cancelled_scan_view_reports_its_count():
    view = _three_strings_view()
    polls = []

    def cancel_on_second_poll():
        polls.append(1)
        return len(polls) > 1

    outcome = adapter.scan_view(view, ScanConfig(short_strings=True, **ONLY), [(BASE, BASE + 0x300)],
                                max_bytes=1 << 20, chunk=0x40, cancelled=cancel_on_second_poll)
    assert outcome.cancelled and outcome.found_count == len(outcome.results)


@pytest.fixture
def settings():
    plugin._register_settings()
    return bn.Settings()


def test_scan_report_names_the_cap(settings, monkeypatch):
    view = _three_strings_view()
    settings.set_bool(f"{plugin.SETTINGS_GROUP}.scanShortStrings", True)
    original = plugin.Options.scan_config

    def one_result(self, bv):
        config = original(self, bv)
        return plugin.ScanConfig(ptrsize=config.ptrsize, std_compiler=config.std_compiler, short_strings=True,
                                 max_results=1)

    monkeypatch.setattr(plugin.Options, "scan_config", one_result)
    task = plugin.scan_view_command(view)
    assert task.outcome.capped
    info = dict(adapter.load_state(view).info)
    assert info["Results"].startswith("capped at 1; later strings were dropped")
    assert "stopped by: more results than the maximum" in info["Results"]
    assert "at least 3 strings were found" in info["Results"]


# --------------------------------------------------------------------------- stack strings of all functions


def _stack_function(view, start, plain, name):
    instructions = [il.set_var(il.stack_var(-0x40 + i), il.const(int.from_bytes(plain[i:i + 4], "little")),
                               len(plain[i:i + 4]), start + i) for i in range(0, len(plain), 4)]
    return il.function(view, start, instructions, name=name)


def _stack_view():
    view = bn.BinaryView(bytes(0x3000), start=BASE)
    first = _stack_function(view, 0x401100, b"first function text\x00", "alpha")
    second = _stack_function(view, 0x401200, b"second function text\x00", "beta")
    return view, first, second


def test_stack_sweep_annotation_shows_progress(settings):
    bn.STATE["ui"] = True
    view, first, second = _stack_view()
    task = plugin.AllStackStringsTask(view, plugin.Options())
    seen = []
    original = task._annotating

    def record(done, total):
        seen.append((done, total))
        original(done, total)

    task._annotating = record
    task.start()
    assert task.completed and seen == [(1, 2), (2, 2)]
    assert task.progress.endswith("annotating stack strings (2/2 functions)")
    assert first.comments[0x401100].startswith(MARKER) and second.comments[0x401200].startswith(MARKER)


def test_stack_sweep_annotation_can_be_cancelled(settings):
    bn.STATE["ui"] = True
    view, first, second = _stack_view()
    task = plugin.AllStackStringsTask(view, plugin.Options())
    task._annotating = lambda done, total: task.cancel()  # cancel once the first function is annotated
    task.start()
    assert not task.completed
    assert first.comments[0x401100].startswith(MARKER) and second.comments == {}
    assert adapter.load_state(view).annotations.function == ((0x401100, 0x401100),)
    report = bn.REPORTS[-1][2]
    assert "1 comments changed in 1 of 2 functions (one undo step); partially annotated (cancelled)" in report
    assert "Annotating the stack strings was cancelled" in bn.MESSAGES[-1][1]
    assert any(entry[0] == "warn" and "annotation cancelled" in entry[1] for entry in bn.LOG)


def test_annotate_stack_strings_reports_what_it_did():
    view, first, second = _stack_view()
    found = []
    for func in (first, second):
        writes = adapter.collect_stack_writes_detailed(view, func, il=adapter.function_il(func)[0]).writes
        found.append((func, plugin.recover_stack_strings(writes)))
    assert adapter.annotate_stack_strings(view, [], cancelled=lambda: True) == adapter.StackAnnotation()
    outcome = adapter.annotate_stack_strings(view, found, cancelled=lambda: True)
    assert outcome == adapter.StackAnnotation(0, 0, True) and first.comments == {}
    assert adapter.annotate_stack_strings(view, found) == adapter.StackAnnotation(2, 2, False)
    assert adapter.apply_stack_strings_many(view, found) == 0  # already there: nothing changed


# --------------------------------------------------------------------------- fuzz


def _mutate(rng, blob):
    data = bytearray(blob)
    for _ in range(rng.randint(1, 4)):
        choice = rng.random()
        if choice < 0.4 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif choice < 0.6 and data:
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        elif choice < 0.75:
            del data[rng.randrange(len(data) + 1):]
        elif choice < 0.9:
            index = rng.randrange(len(data) + 1)
            data[index:index] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        else:
            index = rng.randrange(len(data) + 1)
            data[index:index + 2] = rng.choice((b"\x20\x00", b"\xff\xff", b"\x7e\x00", b"\x08"))  # inflated counts
    return bytes(data)


def test_fuzz_guarded_chain_and_short_string_scans():
    rng = random.Random(42)
    seeds = [b"\x00\x00" + MESSAGE + b"\x00\x00", SHORT_DATA,
             b"\x00\x00" + b"".join(prefixed.build_prefixed(t, 2, encoding="utf-16-le", length_units="code_units")
                                    for t in ("corruption was discovered in the", "Open", "Exit")),
             b"\x00\x05Hello\x05World\x03abc"]
    configs = [ScanConfig(prefixed_chains=True, short_strings=True, min_length=1, **ONLY),
               ScanConfig(prefixed_chains=True, short_strings=True, ptrsize=4, delphi_rtti=True, **ONLY)]
    mutations = 0
    for _ in range(2000):
        data = _mutate(rng, rng.choice(seeds))
        mutations += 1
        base = rng.choice((0, 0x1000, 0x1001))
        code = rng.choice(((), ((base, base + len(data)),), ((base + 3, base + 9), (base + 40, base + 400))))
        config = rng.choice(configs)
        outcome = scan(data, base=base, config=config, code_ranges=code)
        assert outcome == scan(data, base=base, config=config, code_ranges=code)  # deterministic
        for result in outcome.results:
            assert isinstance(result, RecognizedString) and result.kind in KIND_LABELS
            assert base <= result.start <= result.end
            if result.kind == "delphi-short" and code and any(lo <= result.start < hi for lo, hi in code):
                assert re.fullmatch("[APQRSTUVW]+", result.value) is None
            if result.kind == "u16-prefixed":
                assert result.detail("source") == "chain"
    assert mutations >= 2000
