import struct

import binaryninja as bn
import pytest

import _mlil as il
from _fixtures import BSTR_HELLO, DELPHI_ANSI_SET_X64, DELPHI_UNICODE_TRUE_X64, Image
from string_recognizers import bn_adapter as adapter
from string_recognizers.core import scanner as core_scanner
from string_recognizers.core import stackstring
from string_recognizers.core.delphi import build_ansi_string
from string_recognizers.core.models import RecognizedString
from string_recognizers.core.report import MARKER
from string_recognizers.core.scanner import ScanConfig
from string_recognizers.core.stackstring import DecodedString, StackString
from string_recognizers.core.storage import AnnotationIndex, State, dump_state
from string_recognizers.core.winstructs import build_unicode_string

BASE = 0x400000
TEXT, RDATA, DATA, END = 0x401000, 0x402000, 0x403000, 0x404000
RX = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable
R = bn.SegmentFlag.SegmentReadable
RW = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable


def make_view(**kwargs):
    image = Image(BASE, END - BASE)
    image.put(TEXT + 0x10, DELPHI_UNICODE_TRUE_X64)  # chars at TEXT + 0x1c
    image.put(TEXT + 0x40, DELPHI_ANSI_SET_X64)  # chars at TEXT + 0x4c
    header, buffer = build_unicode_string("\\Registry\\Machine\\Software", buffer_address=RDATA + 0x100)
    image.put(DATA + 0x20, header).put(RDATA + 0x100, buffer)
    image.put(RDATA + 0x200, BSTR_HELLO)
    segments = [bn.Segment(BASE, TEXT, R), bn.Segment(TEXT, RDATA, RX), bn.Segment(RDATA, DATA, R),
                bn.Segment(DATA, END, RW)]
    return bn.BinaryView(image.bytes(), start=BASE, segments=segments, **kwargs)


# --------------------------------------------------------------------------- small helpers


def test_log_and_messages():
    adapter.log("warn", "careful")
    adapter.log("bogus", "fallback")
    assert bn.LOG == [("warn", "careful", adapter.LOGGER_NAME), ("info", "fallback", adapter.LOGGER_NAME)]
    adapter.show_message("T", "boom", error=True)
    adapter.show_message("T", "fine")
    assert [m[3] for m in bn.MESSAGES] == [bn.MessageBoxIcon.ErrorIcon, bn.MessageBoxIcon.InformationIcon]


def test_reports_go_to_the_log_without_ui():
    view = make_view()
    adapter.show_report(view, "Title", "# md", "plain")
    assert bn.REPORTS == [] and ("info", "plain", adapter.LOGGER_NAME) in bn.LOG
    bn.STATE["ui"] = True
    assert adapter.ui_enabled()
    adapter.show_report(view, "Title", "# md", "plain")
    assert bn.REPORTS == [(view, "Title", "# md", "plain")]


def test_ui_enabled_survives_api_errors(monkeypatch):
    def broken():
        raise RuntimeError("no core")

    monkeypatch.setattr(bn, "core_ui_enabled", broken)
    assert adapter.ui_enabled() is False


def test_ask_text_decodes_bytes_like_the_real_api():
    bn.queue_response("get_text_line_input", "xor 1")
    assert adapter.ask_text("prompt", "title") == "xor 1"
    bn.queue_response("get_text_line_input", b"\xffbad")
    assert adapter.ask_text("prompt", "title") == "�bad"
    assert adapter.ask_text("prompt", "title") is None
    bn.queue_response("get_text_line_input", 5)
    assert adapter.ask_text("prompt", "title") == "5"


def test_ask_choice_validates_the_index():
    for answer, expected in ((1, 1), (None, None), (7, None), (-1, None), (True, None), ("1", None)):
        bn.queue_response("get_choice_input", answer)
        assert adapter.ask_choice("p", "t", ["a", "b"]) == expected


def test_ask_choice_passes_labels_the_real_api_can_encode():
    # Binary Ninja's get_choice_input encodes every choice with 'charmap' (Latin-1); the fake does the same.
    with pytest.raises(UnicodeEncodeError):
        bn.get_choice_input("p", "t", ["Привет"])
    backslash = chr(92)
    bn.queue_response("get_choice_input", 2)
    assert adapter.ask_choice("p", "t", ["Привет", "日本語 €", "café", "a" + backslash + "b"]) == 2
    (_name, (_prompt, _title, labels)) = bn.PROMPTS[-1]
    assert len(labels) == 4 and all(label.isascii() for label in labels)
    assert backslash + "u041f" in labels[0] and backslash + "u65e5" in labels[1] and backslash + "u20ac" in labels[1]
    assert labels[2] == "caf" + backslash + "xe9" and labels[3] == "a" + backslash + "b"
    bn.queue_response("get_choice_input", 1)
    assert adapter.ask_choice("p", "t", ["plain", "ASCII"]) == 1
    assert bn.PROMPTS[-1][1][2] == ["plain", "ASCII"]  # ASCII labels pass unchanged


def test_view_memory():
    view = make_view()
    memory = adapter.ViewMemory(view)
    assert memory.read(TEXT + 0x1C, 4) == b"T\x00r\x00"
    assert memory.read(END - 2, 8) == b"\x00\x00"
    assert memory.read(END, 4) == b"" and memory.read(-5, 4) == b"" and memory.read(TEXT, 0) == b""
    view.fail_reads_at.add(TEXT)
    assert memory.read(TEXT, 4) == b""

    class Odd:
        def read(self, address, length):
            return "not bytes"

    assert adapter.ViewMemory(Odd()).read(0, 4) == b""


def test_view_properties():
    assert adapter.pointer_size(make_view()) == 8
    assert adapter.pointer_size(make_view(address_size=4)) == 4
    assert adapter.pointer_size(object()) == 8
    assert not adapter.is_big_endian(make_view())
    assert adapter.is_big_endian(make_view(endianness=bn.Endianness.BigEndian))
    assert adapter.is_big_endian(object()) is False


@pytest.mark.parametrize("platform, view_type, expected", [
    ("windows-x86_64", "PE", "msvc"), ("linux-x86_64", "ELF", "libstdc++"), ("mac-aarch64", "Mach-O", "libc++"),
    ("ios-aarch64", "Mach-O", "libc++"), ("freebsd-x86_64", "ELF", "libc++"), ("android-aarch64", "ELF", "libc++"),
    (None, "ELF", "libstdc++"), (None, "Mach-O", "libc++"), (None, "PE", "msvc"), (None, "Raw", "msvc"),
    ("windows-kernel-x86_64", "PE", "msvc"), ("efi-x86_64", "PE", "msvc"), ("machine-x86", "ELF", "libstdc++"),
])
def test_default_std_compiler(platform, view_type, expected):
    view = make_view(view_type=view_type, platform=bn.Platform(platform) if platform else None)
    assert adapter.default_std_compiler(view) == expected


def test_scan_ranges():
    view = make_view()
    assert adapter.scan_ranges(view) == [(BASE, END)]  # adjacent readable segments merge
    assert adapter.scan_ranges(view, include_code=False) == [(BASE, TEXT), (RDATA, END)]
    raw = bn.BinaryView(b"abc", start=0x10, segments=[])
    assert adapter.scan_ranges(raw) == [(0x10, 0x13)]
    hidden = bn.BinaryView(b"abcd", segments=[bn.Segment(0, 2, bn.SegmentFlag.SegmentWritable), bn.Segment(2, 2, R)])
    assert adapter.scan_ranges(hidden) == []
    assert adapter.scan_ranges(bn.BinaryView(b"", segments=[])) == []


# --------------------------------------------------------------------------- scanning


def test_scan_view_finds_strings_in_code_and_data():
    view = make_view()
    progress = []
    outcome = adapter.scan_view(view, ScanConfig(), adapter.scan_ranges(view), max_bytes=1 << 30,
                                progress=lambda done, total: progress.append((done, total)))
    assert [(r.kind, r.anchor) for r in outcome.results] == [
        ("delphi-unicode", TEXT + 0x1C), ("delphi-ansi", TEXT + 0x4C), ("unicode-string", DATA + 0x20)]
    assert outcome.scanned == outcome.total == END - BASE and not outcome.truncated and not outcome.cancelled
    assert progress[-1] == (END - BASE, END - BASE)
    bstrs = adapter.scan_view(view, ScanConfig(bstr=True, delphi=False, windows_structs=False),
                              adapter.scan_ranges(view), max_bytes=1 << 30)
    assert [r.value for r in bstrs.results] == ["Hello"]


def test_scan_view_chunk_boundaries_never_lose_or_duplicate_strings():
    view = make_view()
    ranges = adapter.scan_ranges(view)
    expected = adapter.scan_view(view, ScanConfig(bstr=True), ranges, max_bytes=1 << 30).results
    for chunk in (7, 16, 64, 1000):
        outcome = adapter.scan_view(view, ScanConfig(bstr=True), ranges, max_bytes=1 << 30, chunk=chunk)
        assert outcome.results == expected, chunk


def test_scan_view_limits_and_cancellation():
    view = make_view()
    ranges = adapter.scan_ranges(view)
    limited = adapter.scan_view(view, ScanConfig(), ranges, max_bytes=TEXT + 0x30 - BASE, chunk=0x100)
    assert limited.truncated and limited.limited and not limited.capped and limited.scanned == TEXT + 0x30 - BASE
    assert [r.kind for r in limited.results] == ["delphi-unicode"]
    two_ranges = [(BASE, TEXT), (TEXT, END)]
    stopped = adapter.scan_view(view, ScanConfig(), two_ranges, max_bytes=TEXT - BASE)
    assert stopped.limited and stopped.results == [] and stopped.scanned == TEXT - BASE
    exact = adapter.scan_view(view, ScanConfig(), ranges, max_bytes=END - BASE)
    assert not exact.truncated and len(exact.results) == 3  # the limit equals the view size
    capped = adapter.scan_view(view, ScanConfig(max_results=1), ranges, max_bytes=1 << 30, chunk=0x40)
    assert capped.capped and not capped.limited and len(capped.results) == 1
    window_capped = adapter.scan_view(view, ScanConfig(max_results=1), ranges, max_bytes=1 << 30)
    assert window_capped.capped and len(window_capped.results) == 1
    cancelled = adapter.scan_view(view, ScanConfig(), ranges, max_bytes=1 << 30, cancelled=lambda: True)
    assert cancelled.cancelled and cancelled.results == []
    calls = []

    def cancel_inside():
        calls.append(1)
        return len(calls) > 1

    noisy = bn.BinaryView(b"\xff\xff\xff\xff" * 20000, segments=None)
    inner = adapter.scan_view(noisy, ScanConfig(), adapter.scan_ranges(noisy), max_bytes=1 << 30,
                              cancelled=cancel_inside)
    assert inner.cancelled


def test_scan_view_stops_when_the_kept_text_is_too_long(monkeypatch):
    units, count = 0x1000, 64
    image = Image(BASE, 0x20000)
    buffer_at = BASE + 0x18000
    for number in range(count):  # one UNICODE_STRING per KiB, every one pointing at the same buffer
        image.put(BASE + 0x400 * number, struct.pack("<HHIQ", 2 * units, 2 * units, 0, buffer_at))
    image.put(buffer_at, "A".encode("utf-16-le") * units + b"\x00\x00")
    view = bn.BinaryView(image.bytes(), start=BASE, segments=None)
    config = ScanConfig(delphi=False, max_string_bytes=0x2000)
    cap = 50_000  # above what one window's scan collects, below what the windows together keep
    monkeypatch.setattr(core_scanner, "MAX_SCAN_CHARS", cap)
    outcome = adapter.scan_view(view, config, adapter.scan_ranges(view), max_bytes=1 << 30, chunk=0x400)
    assert outcome.capped and not outcome.limited and not outcome.cancelled
    assert outcome.scanned < outcome.total
    assert 0 < sum(len(r.value) for r in outcome.results) <= cap + units
    few = adapter.scan_view(view, ScanConfig(delphi=False, max_string_bytes=0x2000, max_results=2),
                            adapter.scan_ranges(view), max_bytes=1 << 30, chunk=0x400)
    assert few.capped and few.scanned < few.total and len(few.results) == 2


def _hostile_pointer_view(monkeypatch, count=256, units=0x7FF):
    """UNICODE_STRINGs that each point at their own place in one long text of three writing systems (rejected).

    Returns the view, the range of the structures and the list of the lengths read behind their pointers.
    """
    letters = "".join(chr(c) for c in [*range(0x0410, 0x0430), *range(0x03B1, 0x03C9), *range(0x0561, 0x0586)])
    text_at = BASE + 16 * count
    headers = b"".join(struct.pack("<HHIQ", 2 * units, 2 * units, 0, text_at + 2 * k) for k in range(count))
    text = (letters * ((units + count) // len(letters) + 1))[:units + count].encode("utf-16-le")
    view = bn.BinaryView(headers + text, start=BASE, segments=None)
    followed = []
    real_read = view.read

    def read(address, length):
        if address >= text_at:
            followed.append(length)
        return real_read(address, length)

    monkeypatch.setattr(view, "read", read)
    return view, [(BASE, text_at)], followed


def test_scan_view_bounds_the_reads_behind_hostile_pointers(monkeypatch):
    view, ranges, followed = _hostile_pointer_view(monkeypatch)
    budget = 0x4000
    monkeypatch.setattr(core_scanner, "MAX_SCAN_FOLLOWED_BYTES", budget)
    config = ScanConfig(delphi=False, max_string_bytes=0x1000)
    progress = []
    outcome = adapter.scan_view(view, config, ranges, max_bytes=1 << 30, chunk=0x400,
                                progress=lambda done, total: progress.append((done, total)))
    # Reported as its own limit, not as a result cap.
    assert outcome.follow_limited and outcome.truncated and not outcome.capped
    assert not outcome.limited and not outcome.cancelled and outcome.results == []
    assert progress == [(0x400 * n, 0x1000) for n in (1, 2, 3, 4)]  # every window was scanned and reported
    window = 0x400 + 0x1000 + 2 * adapter._WINDOW_PREFIX  # the most one window holds
    assert 0 < sum(followed) <= 4 * max(budget, 4 * window)


def test_scan_view_cancellation_is_noticed_while_following_pointers(monkeypatch):
    view, ranges, followed = _hostile_pointer_view(monkeypatch)
    monkeypatch.setattr(core_scanner, "_CANCEL_BYTES", 0x2000)
    polls = []

    def cancelled():
        polls.append(sum(followed))
        return sum(followed) >= 0x5000

    outcome = adapter.scan_view(view, ScanConfig(delphi=False, max_string_bytes=0x1000), ranges, max_bytes=1 << 30,
                                chunk=0x400, cancelled=cancelled)
    assert outcome.cancelled and outcome.results == [] and outcome.scanned == 0x400  # in the first window
    assert len(polls) > 2  # polled while the first window's pointers were followed
    assert sum(followed) <= 0x5000 + 0x2000 + 0x1000  # within one slice (and one read) of the request


def test_scan_view_reads_long_windows_in_pieces(monkeypatch):
    view = make_view()
    long_text = "a long Delphi literal that crosses window boundaries " * 12
    blob, _offset = build_ansi_string(long_text, 8)
    view.write(RDATA + 0x3F0, blob)
    ranges = adapter.scan_ranges(view)
    expected = adapter.scan_view(view, ScanConfig(), ranges, max_bytes=1 << 30, chunk=0x100).results
    assert long_text in [r.value for r in expected] and len(blob) > 0x200
    monkeypatch.setattr(adapter, "MAX_READ_BYTES", 0x100)  # every read now returns at most 0x100 bytes
    assert adapter.scan_view(view, ScanConfig(), ranges, max_bytes=1 << 30, chunk=0x100).results == expected
    assert adapter.scan_view(view, ScanConfig(), ranges, max_bytes=1 << 30).results == expected


def test_recognize_at_and_pointer_string():
    view = make_view()
    config = ScanConfig()
    assert adapter.recognize_at(view, TEXT + 0x1C, config)[0].value == "True"
    assert adapter.recognize_at(view, TEXT + 0x10, config)[0].kind == "delphi-unicode"  # cursor on the header
    assert adapter.recognize_at(view, DATA + 0x20, config)[0].value == "\\Registry\\Machine\\Software"
    assert adapter.recognize_at(view, END + 0x100, config) == ()
    at_start = bn.BinaryView(b"\x05Hello", start=0x1000)
    assert adapter.recognize_at(at_start, 0x1000, config)[0].value == "Hello"  # no bytes before the address
    assert adapter.pointer_string(view, TEXT + 0x4C, config).value == "[Set]"
    assert adapter.pointer_string(view, DATA + 0x20, config).kind == "unicode-string"
    assert adapter.pointer_string(view, TEXT, config) is None
    assert adapter.read_range(view, TEXT + 0x1C, 100, 4) == b"T\x00r\x00"


# --------------------------------------------------------------------------- stack writes


def test_collect_stack_writes_from_mlil_shapes():
    view = make_view()
    view.write(RDATA + 0x300, b"0123456789ABCDEF")
    rsp = il.stack_var(-0x40)
    instructions = [
        il.set_var(il.stack_var(-0x28), il.const(0x6C6C6548), 4, 0x401100),
        il.set_var(il.reg_var(3), il.const(0x41414141), 4, 0x401104),  # register: ignored
        il.set_var_field(il.stack_var(-0x28), 4, il.const(0x6F), 2, 0x401108),
        il.store(il.address_of(il.stack_var(-0x60)), il.const_ptr(0x00636261), 4, 0x40110C),
        il.store(il.address_of_field(il.stack_var(-0x60), 4), il.const(0x64, 1), 1, 0x401110),
        il.store(il.add(il.address_of(rsp), il.const(8)), il.const(0x41, 1), 1, 0x401114),
        il.store(il.add(il.const(9), il.address_of(rsp)), il.const(0x42, 1), 1, 0x401118),
        il.set_var(il.stack_var(-0x80), il.const_data(b"wide const data!"), 16, 0x40111C),
        il.set_var(il.stack_var(-0xA0), il.load(il.const_ptr(RDATA + 0x300), 16), 16, 0x401120),
        il.set_var(il.stack_var(-0xC0), il.var(il.reg_var(0), value=bn.RegisterValue(
            bn.RegisterValueType.ConstantValue, -1)), 2, 0x401124),
        il.set_var(il.stack_var(-0xD0), il.var(il.reg_var(0)), 8, 0x401128),  # undetermined value: ignored
        il.set_var(il.stack_var(-0xE0), il.const(1), 0, 0x40112C),  # size 0: ignored
        il.set_var(il.stack_var(-0xE8), il.load(il.const_ptr(END + 0x1000), 8), 8, 0x401130),  # unreadable
        il.store(il.add(il.address_of(il.reg_var(1)), il.const(4)), il.const(1), 4, 0x401134),  # not stack
        il.store(il.const_ptr(DATA), il.const(1), 4, 0x401138),  # global store: ignored
        il.set_var(il.stack_var(-0xF0), il.const_data(b"ab"), 4, 0x40113C),  # data shorter than the write
        il.call(0x401140),
    ]
    func = il.function(view, 0x401100, instructions)
    writes = adapter.collect_stack_writes(view, func)
    assert [(w.offset, w.data, w.address) for w in writes] == [
        (-0x28, b"Hell", 0x401100), (-0x24, b"o\x00", 0x401108), (-0x60, b"abc\x00", 0x40110C),
        (-0x5C, b"d", 0x401110), (-0x38, b"A", 0x401114), (-0x37, b"B", 0x401118),
        (-0x80, b"wide const data!", 0x40111C), (-0xA0, b"0123456789ABCDEF", 0x401120),
        (-0xC0, b"\xff\xff", 0x401124)]


def test_collect_stack_writes_big_endian_and_edge_cases(monkeypatch):
    view = make_view(endianness=bn.Endianness.BigEndian)
    func = il.function(view, 0x401000, [il.set_var(il.stack_var(-8), il.const(0x41424344), 4, 0x401000)])
    assert adapter.collect_stack_writes(view, func)[0].data == b"ABCD"
    empty = view.add_fake_function(0x401500, mlil=None)
    assert adapter.collect_stack_writes(view, empty) == []

    class Broken:
        operation = bn.MediumLevelILOperation.MLIL_SET_VAR
        address = 0x401010
        size = 4

        @property
        def dest(self):
            raise RuntimeError("bad IL")

    func = il.function(view, 0x401600, [Broken(), il.set_var(il.stack_var(-4), il.const(1), 4, 0x401014)])
    assert len(adapter.collect_stack_writes(view, func)) == 1
    assert any("could not be interpreted" in entry[1] for entry in bn.LOG)
    monkeypatch.setattr(adapter, "MAX_WRITES", 2)
    many = il.function(view, 0x401700, [il.set_var(il.stack_var(-4 * i), il.const(i), 4, 0x401700 + i)
                                        for i in range(1, 6)])
    assert len(adapter.collect_stack_writes(view, many)) == 2
    assert any("stopped after 2 stack writes" in entry[1] for entry in bn.LOG)


def test_collected_writes_feed_stack_string_recovery():
    view = make_view()
    func = il.function(view, 0x401100, [
        il.set_var(il.stack_var(-0x28), il.const(0x6C6C6548), 4, 0x401100),
        il.set_var_field(il.stack_var(-0x28), 4, il.const(0x6F), 2, 0x401108)])
    [item] = stackstring.recover_stack_strings(adapter.collect_stack_writes(view, func))
    assert (item.value, item.address) == ("Hello", 0x401100)


# --------------------------------------------------------------------------- annotations and state


def _result(kind, anchor, value="text", data_start=None, data_length=4, encoding="utf-8", details=()):
    data_start = anchor if data_start is None else data_start
    return RecognizedString(kind, value, anchor - 12, anchor + data_length + 2, anchor, data_start, data_length,
                            encoding, details)


def test_apply_results_comments_types_and_index():
    view = make_view()
    view.set_comment_at(RDATA + 0x10, f"user note\n{MARKER}old line")
    view.define_auto_data_var(RDATA + 0x10, bn.Type.int(4))
    user_var = view.define_user_data_var(RDATA + 0x40, bn.Type.int(8))
    view.add_fake_function(TEXT, TEXT + 0x80)
    results = [
        _result("delphi-unicode", RDATA + 0x10, "Wide", data_length=8, encoding="utf-16-le"),
        _result("delphi-ansi", RDATA + 0x40, "Ansi"),  # a user data variable is never replaced
        _result("delphi-ansi", TEXT + 0x20, "Code"),  # inside a function: comment only
        _result("bstr", RDATA + 0x80, "B", data_length=2, encoding="utf-16-le", details=(("terminated", True),)),
    ]
    summary = adapter.apply_results(view, results)
    assert view.comments[RDATA + 0x10] == f'user note\n{MARKER}Delphi UnicodeString: "Wide"'
    assert summary.comments == 4 and summary.errors == 0
    assert str(view.data_vars[RDATA + 0x10].type) == "wchar16[0x5]"
    assert view.data_vars[RDATA + 0x40] is user_var
    assert TEXT + 0x20 not in view.data_vars
    assert str(view.data_vars[RDATA + 0x80 - 12].type) == "uint32_t" and str(view.data_vars[RDATA + 0x80].type) == \
        "wchar16[0x2]"
    assert summary.data_vars == 3 and summary.skipped_data_vars == 2
    assert view.undo_groups == 1
    state = adapter.load_state(view)
    assert state.annotations.data == tuple(sorted(r.anchor for r in results))
    again = adapter.apply_results(view, results)
    assert again.comments == 0  # idempotent


def test_apply_results_options_and_errors(monkeypatch):
    view = make_view()
    summary = adapter.apply_results(view, [_result("delphi-ansi", RDATA + 0x10)], comments=False,
                                    define_types=False)
    assert summary.comments == 0 and summary.data_vars == 0 and view.comments == {} and view.data_vars == {}
    assert adapter.STATE_KEY not in view.metadata

    def failing(addr, comment):
        raise RuntimeError("read-only")

    monkeypatch.setattr(view, "set_comment_at", failing)

    def failing_define(addr, var_type, name=None):
        raise RuntimeError("no")

    monkeypatch.setattr(view, "define_user_data_var", failing_define)
    summary = adapter.apply_results(view, [_result("delphi-ansi", RDATA + 0x10)])
    assert summary.errors == 2 and summary.comments == 0


def test_bn_types_for_every_element():
    from string_recognizers.core.report import DataDefinition

    assert str(adapter._bn_type(DataDefinition(0, "char", 3))) == "char[0x3]"
    assert str(adapter._bn_type(DataDefinition(0, "wchar32", 2))) == "wchar32[0x2]"
    assert str(adapter._bn_type(DataDefinition(0, "uint8", 1))) == "uint8_t"
    assert str(adapter._bn_type(DataDefinition(0, "uint16", 1))) == "uint16_t"
    assert str(adapter._bn_type(DataDefinition(0, "uint32", 2))) == "uint32_t[0x2]"


def test_stack_string_comments_and_clear():
    view = make_view()
    func = view.add_fake_function(0x401100, 0x401200)
    func.set_comment_at(0x401100, "keep me")
    strings = [StackString(-0x28, "Hello", "utf-8", 5, 0x401100, False),
               StackString(-0x40, "World", "utf-8", 5, 0x401100, False),
               StackString(-0x60, "x\ny", "utf-8", 3, 0x401110, True)]
    assert adapter.apply_stack_strings(view, func, strings) == 2
    assert func.comments[0x401100] == (f'keep me\n{MARKER}stack string (stack -0x28): "Hello"\n'
                                       f'{MARKER}stack string (stack -0x40): "World"')
    assert func.comments[0x401110] == f'{MARKER}decoded stack string (stack -0x60): "x\\ny"'
    assert adapter.apply_stack_strings(view, func, strings) == 0
    assert adapter.load_state(view).annotations.function == ((0x401100, 0x401100), (0x401100, 0x401110))
    assert adapter.annotate_decoded(view, RDATA, [DecodedString(0, 7, "decoded", "utf-8")], "not") == 1
    assert adapter.annotate_decoded(view, RDATA, [], "not") == 0
    view.set_comment_at(TEXT, "untracked")
    adapter.apply_results(view, [_result("delphi-ansi", TEXT + 0x200)])
    changed = adapter.clear_annotations(view)
    assert changed.comments == 4
    assert func.comments == {0x401100: "keep me"}
    assert RDATA not in view.comments and TEXT + 0x200 not in view.comments and view.comments[TEXT] == "untracked"
    assert adapter.load_state(view).annotations == AnnotationIndex()
    assert adapter.clear_annotations(view).comments == 0


def test_clear_skips_vanished_functions():
    view = make_view()
    adapter.save_state(view, State(annotations=AnnotationIndex((), ((0x401234, 0x401240),))))
    assert adapter.clear_annotations(view).comments == 0


def test_state_loading_is_defensive(monkeypatch):
    view = make_view()
    assert adapter.load_state(view) == State()
    view.metadata[adapter.STATE_KEY] = 42
    assert adapter.load_state(view) == State()
    view.metadata[adapter.STATE_KEY] = "{not json"
    assert adapter.load_state(view) == State()
    assert any("corrupt" in entry[1] for entry in bn.LOG)
    good = State((_result("bstr", 0x10),), AnnotationIndex((0x10,)), (("View", "x"),))
    view.metadata[adapter.STATE_KEY] = dump_state(good)
    assert adapter.load_state(view) == good

    def broken(key):
        raise RuntimeError("database closed")

    monkeypatch.setattr(view, "query_metadata", broken)
    assert adapter.load_state(view) == State()


def test_remember_survives_a_full_index(monkeypatch):
    view = make_view()
    monkeypatch.setattr("string_recognizers.core.storage.MAX_ANNOTATIONS", 1)
    summary = adapter.apply_results(view, [_result("delphi-ansi", RDATA + 0x10),
                                           _result("delphi-ansi", RDATA + 0x40)])
    # What fits is recorded (the first comment); the rest is counted, logged and flagged in the index.
    assert summary.comments == 2 and summary.data_vars == 2 and summary.unrecorded == 3
    index = adapter.load_state(view).annotations
    assert index.data == (RDATA + 0x10,) and index.data_vars == () and index.incomplete
    assert any("annotation index of this database is full" in entry[1] and "3 annotations" in entry[1]
               for entry in bn.LOG)
    assert bn.MESSAGES == []  # apply_results leaves telling the user to its caller


# --------------------------------------------------------------------------- decompiler string recognizer


def pointer(target):
    return bn.PointerType(target)


@pytest.mark.parametrize("expr_type, accepted", [
    (pointer(bn.Type.void()), True), (pointer(bn.Type.char()), True), (pointer(bn.Type.wide_char(2)), True),
    (pointer(bn.Type.int(2, False)), True), (pointer(bn.Type.int(4)), False),
    (pointer(bn.StructureType(16, "UNICODE_STRING")), True), (pointer(bn.StructureType(16, "POINT")), False),
    (pointer(bn.StructureType(16)), False), (pointer(bn.NamedTypeReferenceType("ANSI_STRING")), True),
    (pointer(bn.FunctionTypeStub()), False), (bn.Type.int(8), False), (None, False), (object(), False),
    (pointer(pointer(bn.Type.char())), False),
])
def test_accepts_type(expr_type, accepted):
    assert adapter.accepts_type(expr_type) is accepted


def _instr(view):
    return bn.HighLevelILInstruction(bn.HighLevelILFunction(view))


def test_hlil_recognizer_returns_derived_strings():
    view = make_view()
    enabled = {"on": True}
    recognizer = adapter.make_hlil_recognizer(lambda v: enabled["on"], lambda v: ScanConfig(ptrsize=8),
                                              lambda v: False)
    assert isinstance(recognizer, bn.StringRecognizer) and recognizer.recognizer_name == "string_recognizers"
    assert [t.string_prefix for t in bn.CUSTOM_STRING_TYPES] == ["delphi", "short", "bstr", "us", "ansi"]
    assert recognizer.is_valid_for_type(None, pointer(bn.Type.char()))
    assert not recognizer.is_valid_for_type(None, bn.Type.int(2))
    assert recognizer.is_valid_for_type(None, bn.Type.int(4))  # integer constants (recognize_constant)
    derived = recognizer.recognize_constant_pointer(_instr(view), pointer(bn.Type.void()), TEXT + 0x1C)
    assert derived.value == b"True" and derived.custom_type.name == "Delphi string"
    assert (derived.location.location_type, derived.location.address, derived.location.length) == (
        bn.DerivedStringLocationType.DataBackedStringLocation, TEXT + 0x1C, 8)
    us = recognizer.recognize_constant_pointer(_instr(view), pointer(bn.Type.void()), DATA + 0x20)
    assert us.value == "\\Registry\\Machine\\Software".encode() and us.custom_type.string_prefix == "us"
    assert us.location.address == RDATA + 0x100
    assert recognizer.recognize_constant_pointer(_instr(view), pointer(bn.Type.void()), TEXT) is None
    enabled["on"] = False
    assert recognizer.recognize_constant_pointer(_instr(view), pointer(bn.Type.void()), TEXT + 0x1C) is None


def test_hlil_recognizer_is_unavailable_on_old_apis(monkeypatch):
    monkeypatch.delattr(bn, "StringRecognizer")
    assert adapter.make_hlil_recognizer(lambda v: True, lambda v: ScanConfig(), lambda v: False) is None
    assert bn.CUSTOM_STRING_TYPES == []


def test_recognize_at_near_address_zero():
    view = bn.BinaryView(b"\x05Hello" + bytes(16), start=0)
    assert adapter.recognize_at(view, 0, ScanConfig())[0].value == "Hello"


def test_non_integer_register_values_are_ignored():
    view = make_view()
    odd = il.var(il.reg_var(0), value=bn.RegisterValue(bn.RegisterValueType.ConstantValue, None))
    func = il.function(view, 0x401000, [il.set_var(il.stack_var(-8), odd, 4, 0x401000)])
    assert adapter.collect_stack_writes(view, func) == []
