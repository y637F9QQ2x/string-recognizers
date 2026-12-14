import json
import random

import binaryninja as bn
import pytest

import _mlil as il
from _fixtures import DELPHI_ANSI_SET_X64, DELPHI_UNICODE_TRUE_X64, Image
from string_recognizers import bn_adapter as adapter
from string_recognizers import plugin
from string_recognizers.core.errors import ParseError
from string_recognizers.core.report import MARKER
from string_recognizers.core.stackstring import encode_bytes
from string_recognizers.core.winstructs import build_unicode_string

BASE = 0x400000
TEXT, DATA, END = 0x401000, 0x402000, 0x403000


def make_view(**kwargs):
    image = Image(BASE, END - BASE)
    image.put(TEXT + 0x10, DELPHI_UNICODE_TRUE_X64)
    image.put(TEXT + 0x40, DELPHI_ANSI_SET_X64)
    header, buffer = build_unicode_string("\\BaseNamedObjects\\Mutex", buffer_address=DATA + 0x100)
    image.put(DATA + 0x20, header).put(DATA + 0x100, buffer)
    segments = [bn.Segment(BASE, TEXT, bn.SegmentFlag.SegmentReadable),
                bn.Segment(TEXT, DATA, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable),
                bn.Segment(DATA, END, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable)]
    return bn.BinaryView(image.bytes(), start=BASE, segments=segments, filename="C:/samples/delphi.exe", **kwargs)


@pytest.fixture
def settings():
    plugin._register_settings()
    return bn.Settings()


def key(name):
    return f"{plugin.SETTINGS_GROUP}.{name}"


# --------------------------------------------------------------------------- settings and options


def test_settings_schema(settings):
    assert settings.keys() == sorted(key(name) for name, _props in plugin.SETTINGS)
    for name, props in plugin.SETTINGS:
        assert props["title"] and props["description"] and props["type"] in ("boolean", "number", "string")
        if "enum" in props:
            assert props["default"] in props["enum"] and len(props["enum"]) == len(props["enumDescriptions"])
    assert json.loads(json.dumps(dict(plugin.SETTINGS)))  # serializable as Binary Ninja expects


def test_settings_registration_failure_is_logged(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, k, p: False)
    plugin._register_settings()
    assert sum("could not be registered" in entry[1] for entry in bn.LOG) == len(plugin.SETTINGS)


def test_options_defaults_without_registration():
    assert plugin.Options.from_settings() == plugin.Options()


def test_options_read_and_clamp(settings):
    view = make_view()
    settings.set_bool(key("scanBstr"), True)
    settings.set_bool(key("addComments"), False, view)
    settings.set_string(key("stdStringCompiler"), "LIBC++")
    settings.set_integer(key("minLength"), 0)
    settings.set_double(key("minPrintableRatio"), float("nan"))
    settings.set_integer(key("maxScanMiB"), 999999)
    options = plugin.Options.from_settings(view)
    assert options.scan_bstr and not options.add_comments and options.std_compiler == "libc++"
    assert options.min_length == 1 and options.min_printable_ratio == 0.9
    assert options.max_scan_bytes == 4096 * 1024 * 1024
    assert plugin.Options.from_settings().add_comments  # the per-view value does not leak
    settings.set_string(key("stdStringCompiler"), "borland")
    assert plugin.Options.from_settings(view).std_compiler == "auto"


def test_options_fall_back_when_settings_fail(settings):
    bn.Settings.fail_reads = True
    assert plugin.Options.from_settings(make_view()) == plugin.Options()
    assert plugin._clamp("x", 0, 1, 0.5) == 0.5


def test_scan_config_from_options():
    view = make_view(platform=bn.Platform("linux-x86_64"))
    config = plugin.Options(std_compiler="auto").scan_config(view)
    assert config.std_compiler == "libstdc++" and config.ptrsize == 8
    assert plugin.Options(std_compiler="msvc-debug").scan_config(make_view(address_size=4)).ptrsize == 4
    assert plugin.Options().kinds() == ["Delphi strings", "Delphi RTTI names", "UNICODE_STRING/ANSI_STRING",
                                        "PE string tables"]


# --------------------------------------------------------------------------- scan view


def test_scan_view_command_annotates_stores_and_reports(settings):
    bn.STATE["ui"] = True
    view = make_view()
    task = plugin.scan_view_command(view)
    assert task.finished and not task.outcome.cancelled
    assert [r.value for r in task.outcome.results] == ["True", "[Set]", "\\BaseNamedObjects\\Mutex"]
    assert view.comments[TEXT + 0x1C] == f'{MARKER}Delphi UnicodeString: "True"'
    assert view.comments[DATA + 0x20] == f'{MARKER}UNICODE_STRING: "\\\\BaseNamedObjects\\\\Mutex"'
    assert str(view.data_vars[TEXT + 0x4C].type) == "char[0x6]"
    state = adapter.load_state(view)
    assert len(state.results) == 3 and dict(state.info)["View"] == "delphi.exe"
    assert state.annotations.data == (TEXT + 0x1C, TEXT + 0x4C, DATA + 0x20)
    [(report_view, title, markdown, _plain)] = bn.REPORTS
    assert report_view is view and title == "String Recognizers: delphi.exe" and "| UNICODE\\_STRING | 1 |" in markdown
    assert any(entry[1].startswith("3 strings; annotated: 3 comments") for entry in bn.LOG)
    assert task.progress_history[-1].startswith("String Recognizers: annotating")


def test_scan_respects_settings(settings):
    view = make_view()
    settings.set_bool(key("scanDelphi"), False)
    settings.set_bool(key("addComments"), False)
    settings.set_bool(key("defineDataVariables"), False)
    settings.set_bool(key("showReport"), False)
    task = plugin.scan_view_command(view)
    assert [r.kind for r in task.outcome.results] == ["unicode-string"]
    assert view.comments == {} and view.data_vars == {} and bn.REPORTS == []
    settings.set_bool(key("scanDelphi"), True)
    settings.set_bool(key("includeCode"), False)
    assert [r.kind for r in plugin.scan_view_command(view).outcome.results] == ["unicode-string"]


def test_scan_stops_at_the_limit(settings):
    settings.set_integer(key("maxScanMiB"), 1)
    big = bn.BinaryView(bytes(0x180000), segments=None)
    task = plugin.scan_view_command(big)
    assert task.outcome.truncated and task.outcome.scanned == 0x100000
    assert "stopped at the scan limit" in dict(adapter.load_state(big).info)["Scanned"]


def test_cancelled_scan_annotates_nothing():
    view = make_view()
    task = plugin.ScanTask(view, plugin.Options())
    task.cancel()
    task.start()
    assert task.outcome.cancelled and view.comments == {} and task.summary is None
    assert any("cancelled" in entry[1] for entry in bn.LOG)


def test_scan_task_logs_unexpected_errors(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(adapter, "scan_view", broken)
    task = plugin.ScanTask(make_view(), plugin.Options())
    task.start()
    assert any(entry[0] == "error" and "boom" in entry[1] for entry in bn.LOG)


# --------------------------------------------------------------------------- one address


def test_recognize_at_command_without_a_match():
    bn.STATE["ui"] = True
    view = make_view()
    assert plugin.recognize_at_command(view, END - 0x10) == ()
    assert "No string layout matches" in bn.MESSAGES[0][1]


def test_recognize_at_command_annotates_the_best_match_headless():
    view = make_view()
    results = plugin.recognize_at_command(view, TEXT + 0x1C)
    assert results[0].value == "True"
    assert view.comments[TEXT + 0x1C] == f'{MARKER}Delphi UnicodeString: "True"'


def test_recognize_at_command_lets_the_user_choose(settings):
    bn.STATE["ui"] = True
    view = make_view()
    blob = b"\x0a\x00\x00\x00" + "Hello".encode("utf-16-le") + b"\x00\x00"  # a BSTR, also a u32-prefixed string
    view.write(DATA + 0x400, blob)
    bn.queue_response("get_choice_input", 1)
    results = plugin.recognize_at_command(view, DATA + 0x400)
    assert len(results) > 1
    (_name, (prompt, _title, labels)) = bn.PROMPTS[0]
    assert "Several layouts match" in prompt and len(labels) == len(results)
    chosen = results[1]
    assert view.comments[chosen.anchor].endswith(f'"{chosen.value}"')
    assert bn.REPORTS and bn.REPORTS[-1][1] == f"String Recognizers: {DATA + 0x400:#x}"
    view.comments.clear()
    bn.queue_response("get_choice_input", None)  # cancelled: nothing is annotated
    plugin.recognize_at_command(view, DATA + 0x400)
    assert view.comments == {}


def _bstr_blob(text):
    raw = text.encode("utf-16-le")
    return len(raw).to_bytes(4, "little") + raw + b"\x00\x00"


def _error_boxes():
    return [m for m in bn.MESSAGES if m[3] == bn.MessageBoxIcon.ErrorIcon]


@pytest.mark.parametrize("blob", [_bstr_blob("Привет"), _bstr_blob("日本語"), b"\x0aWorld wide"],
                         ids=["bstr-cyrillic", "bstr-cjk", "u8-prefixed-ascii"])
def test_recognize_at_choice_dialog_accepts_any_text(settings, blob):
    # The labels may hold characters above U+00FF (the text itself, or a garbage std::wstring reading of ASCII);
    # the real get_choice_input encodes choices as Latin-1, so they must reach it as ASCII.
    bn.STATE["ui"] = True
    view = make_view()
    view.write(DATA + 0x400, blob)
    bn.queue_response("get_choice_input", 1)
    results = plugin._safe(plugin.recognize_at_command)(view, DATA + 0x400)
    assert results is not None and len(results) > 1
    assert not _error_boxes()
    (_name, (_prompt, _title, labels)) = bn.PROMPTS[0]
    assert len(labels) == len(results) and all(label.isascii() for label in labels)
    assert view.comments[results[1].anchor].startswith(MARKER)


def test_recognize_at_choice_dialog_survives_random_text(settings):
    """Seeded: random BMP and astral text as BSTRs; the choice dialog (cancelled) never fails."""
    bn.STATE["ui"] = True
    settings.set_bool(key("showReport"), False)
    view = make_view()
    rng = random.Random(0x5352)
    # Letters of one writing system (plausible text, so several layouts match) or any BMP / astral character.
    blocks = (0x0041, 0x00C0, 0x0391, 0x0410, 0x0531, 0x05D0, 0x0627, 0x0905, 0x0E01, 0x3041, 0x30A1, 0x4E00,
              0xAC00, 0x1D400)
    dialogs = 0
    for _ in range(2000):
        chars = []
        block = rng.choice(blocks) if rng.random() < 0.5 else None
        for _ in range(rng.randint(1, 11)):
            if block is not None:
                code = block + rng.randrange(0x18)
            else:
                code = rng.choice((rng.randint(0x20, 0xD7FF), rng.randint(0xE000, 0xFFFD),
                                   rng.randint(0x10000, 0x10FFFF)))
            chars.append(chr(code))
        view.write(DATA + 0x400, bytes(64))
        view.write(DATA + 0x400, _bstr_blob("".join(chars)))
        before = len(bn.PROMPTS)
        plugin._safe(plugin.recognize_at_command)(view, DATA + 0x400)  # no queued answer: the choice is cancelled
        dialogs += len(bn.PROMPTS) > before
    assert not _error_boxes()
    assert not [entry for entry in bn.LOG if entry[0] == "error"]
    assert dialogs > 500, dialogs  # the dialog was really shown


# --------------------------------------------------------------------------- stack strings and decoding


def _stack_function(view, plain=b"cmd.exe /c whoami\x00", ops=None):
    data = encode_bytes(ops, plain) if ops else plain
    instructions = [il.set_var(il.stack_var(-0x40 + i), il.const(int.from_bytes(data[i:i + 4], "little")),
                               len(data[i:i + 4]), 0x401200 + i) for i in range(0, len(data), 4)]
    return il.function(view, 0x401200, instructions, name="sub_401200")


def test_stack_strings_command(settings):
    bn.STATE["ui"] = True
    view = make_view()
    func = _stack_function(view)
    task = plugin.stack_strings_command(view, func)
    assert task.completed and [s.value for s in task.strings] == ["cmd.exe /c whoami"]
    assert func.comments[0x401200] == f'{MARKER}stack string (stack -0x40): "cmd.exe /c whoami"'
    assert "stack strings of sub_401200" in bn.REPORTS[0][1]
    assert any("5 constant stack writes, 1 strings" in entry[1] for entry in bn.LOG)


def test_decode_stack_strings_command(settings):
    view = make_view()
    ops = [("xor_const", 0x5A), ("add", 3)]
    func = _stack_function(view, ops=ops)
    bn.queue_response("get_form_input", "xor_const 0x5a; add 3")
    task = plugin.decode_stack_strings_command(view, func)
    assert [s.value for s in task.strings] == ["cmd.exe /c whoami"] and task.strings[0].decoded
    assert "decoded stack string" in func.comments[0x401200]
    assert any("after xor_const 0x5a; add 0x03" in entry[1] for entry in bn.LOG)


def test_decode_commands_handle_cancel_and_bad_input(settings):
    bn.STATE["ui"] = True
    view = make_view()
    func = _stack_function(view)
    assert plugin.decode_stack_strings_command(view, func) is None  # dialog cancelled
    bn.queue_response("get_form_input", "   ")
    assert plugin.decode_range_command(view, TEXT, 16) is None
    bn.queue_response("get_form_input", "xor_const 999")
    assert plugin.decode_range_command(view, TEXT, 16) is None
    assert "Cannot use these operations" in bn.MESSAGES[-1][1]
    bn.queue_response("get_form_input", ";;")
    assert plugin.decode_stack_strings_command(view, func) is None
    assert any(entry[1] == "no operations entered" for entry in bn.LOG)


def test_stack_task_reports_parse_errors_and_crashes(monkeypatch):
    view = make_view()
    func = _stack_function(view)

    def too_many(*args, **kwargs):
        raise ParseError("more than 65536 stack writes")

    monkeypatch.setattr(plugin, "recover_stack_strings", too_many)
    task = plugin.StackStringsTask(view, func, plugin.Options())
    task.start()
    assert not task.completed and any("more than 65536" in entry[1] for entry in bn.LOG)

    def crash(*args, **kwargs):
        raise RuntimeError("kaputt")

    monkeypatch.setattr(adapter, "collect_stack_writes_detailed", crash)
    plugin.StackStringsTask(view, func, plugin.Options()).start()
    assert any(entry[0] == "error" and "kaputt" in entry[1] for entry in bn.LOG)


def test_decode_range_command(settings, monkeypatch):
    bn.STATE["ui"] = True
    view = make_view()
    secret = encode_bytes([("xor_index", 0x10)], b"http://example.invalid/payload\x00")
    view.write(DATA + 0x800, secret)
    bn.queue_response("get_form_input", "xor_index 0x10")
    strings = plugin.decode_range_command(view, DATA + 0x800, len(secret)).strings
    assert [s.value for s in strings] == ["http://example.invalid/payload"]
    assert view.comments[DATA + 0x800] == f'{MARKER}decoded (xor_index 0x10): "http://example.invalid/payload"'
    assert ("| [`0x402800`](binaryninja://?expr=0x402800) | +0x0 | utf-8 | http://example.invalid/payload |"
            in bn.REPORTS[-1][2])
    bn.queue_response("get_form_input", "not")
    assert plugin.decode_range_command(view, DATA + 0xA00, 64).strings == []  # zero bytes decode to 0xff noise
    assert "No plausible strings" in bn.REPORTS[-1][2]
    monkeypatch.setattr(plugin, "MAX_SELECTION", 8)
    bn.queue_response("get_form_input", "xor_index 0x10")
    assert [s.value for s in plugin.decode_range_command(view, DATA + 0x800, len(secret)).strings] == ["http://e"]
    assert any("decoding only the first 0x8" in entry[1] for entry in bn.LOG)


# --------------------------------------------------------------------------- stored report and cleanup


def test_show_last_report_and_clear(settings):
    bn.STATE["ui"] = True
    view = make_view()
    first = plugin.show_last_report_command(view)
    assert "No scan has been stored" in first and "No strings were recognized." in first
    plugin.scan_view_command(view)
    func = _stack_function(view)
    plugin.stack_strings_command(view, func)
    report = plugin.show_last_report_command(view)
    assert "| [`0x40101c`](binaryninja://?expr=0x40101c) | Delphi UnicodeString | 8 | True |" in report
    bn.queue_response("get_choice_input", 0)  # comments, tags and data variables
    assert plugin.clear_command(view).summary.comments == 4
    assert view.comments == {} and func.comments == {}
    assert plugin.show_last_report_command(view).count("Delphi") >= 1  # the stored scan stays available


# --------------------------------------------------------------------------- wrappers and registration


def test_safe_wrappers():
    bn.STATE["ui"] = True

    def explode(bv):
        raise ValueError("bad input")

    assert plugin._safe(explode)(None) is None
    assert any("explode failed: bad input" in entry[1] for entry in bn.LOG)
    assert bn.MESSAGES[-1][1] == "bad input"

    def check(bv):
        raise RuntimeError("no")

    assert plugin._safe_check(check)(None) is False
    assert plugin._safe_check(lambda bv: 1)(None) is True


def test_validity_checks():
    view = make_view()
    assert plugin._has_view(view) and not plugin._has_view(None)
    assert plugin._has_address(view, 5) and not plugin._has_address(view, None)
    assert plugin._has_function(view, object()) and not plugin._has_function(view, None)
    assert plugin._has_range(view, 0, 4) and not plugin._has_range(view, 0, 0) and not plugin._has_range(None, 0, 4)


def test_register_once_with_recognizer(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(plugin, "_RECOGNIZER", None)
    plugin.register()
    plugin.register()
    names = [c["name"] for c in bn.PluginCommand.registered]
    assert names == [f"String Recognizers\\{name}" for _m, name, *_rest in plugin.COMMANDS]
    [recognizer] = bn.RECOGNIZERS
    assert plugin._RECOGNIZER is recognizer
    view = make_view()
    instr = bn.HighLevelILInstruction(bn.HighLevelILFunction(view))
    pointer = bn.PointerType(bn.Type.void())
    assert recognizer.recognize_constant_pointer(instr, pointer, TEXT + 0x4C).value == b"[Set]"
    bn.Settings().set_bool(key("hlilRecognizer"), False, view)
    assert recognizer.recognize_constant_pointer(instr, pointer, TEXT + 0x4C) is None
    bn.Settings.fail_reads = True  # unreadable settings: defaults (enabled, no ShortStrings)
    assert recognizer.recognize_constant_pointer(instr, pointer, TEXT + 0x4C).value == b"[Set]"


def test_register_without_recognizer_api(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.delattr(bn, "StringRecognizer")
    plugin.register()
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS) and bn.RECOGNIZERS == []
    assert any("no string recognizer API" in entry[1] for entry in bn.LOG)


def test_register_survives_recognizer_failure(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)

    def broken(*args):
        raise RuntimeError("core refused")

    monkeypatch.setattr(adapter, "make_hlil_recognizer", broken)
    plugin.register()
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)
    assert any(entry[0] == "error" and "core refused" in entry[1] for entry in bn.LOG)


def test_stack_strings_without_comments_or_report(settings):
    bn.STATE["ui"] = True
    settings.set_bool(key("addComments"), False)
    settings.set_bool(key("showReport"), False)
    view = make_view()
    func = _stack_function(view)
    task = plugin.stack_strings_command(view, func)
    assert task.completed and task.strings and func.comments == {} and bn.REPORTS == []
    secret = encode_bytes([("not", 0)], b"plain text here\x00")
    view.write(DATA + 0x900, secret)
    bn.queue_response("get_form_input", "not")
    assert [s.value for s in plugin.decode_range_command(view, DATA + 0x900, len(secret)).strings] == [
        "plain text here"]
    assert DATA + 0x900 not in view.comments and bn.REPORTS == []
    view.write(DATA + 0x400, b"\x0a\x00\x00\x00" + "Hello".encode("utf-16-le") + b"\x00\x00")
    bn.queue_response("get_choice_input", 0)
    plugin.recognize_at_command(view, DATA + 0x400)
    assert view.comments == {} and bn.REPORTS == []


def test_capped_scan_is_reported(settings, monkeypatch):
    view = make_view()
    original = plugin.Options.scan_config

    def one_result(self, bv):
        config = original(self, bv)
        return plugin.ScanConfig(ptrsize=config.ptrsize, std_compiler=config.std_compiler, max_results=1)

    monkeypatch.setattr(plugin.Options, "scan_config", one_result)
    task = plugin.scan_view_command(view)
    assert task.outcome.capped and len(task.outcome.results) == 1
    info = dict(adapter.load_state(view).info)
    assert info["Results"].startswith("capped at 1") and "scan limit" not in info["Scanned"]
    assert adapter.load_state(view).truncated
    assert "Pointers" not in info


def test_follow_limited_scan_is_reported_apart_from_the_result_cap(settings, monkeypatch):
    # Text of at most 8 bytes may be judged behind pointers: the UNICODE_STRING's 46 bytes are not read.
    monkeypatch.setattr(adapter.core_scanner, "MAX_SCAN_FOLLOWED_BYTES", 8)
    monkeypatch.setattr(adapter.core_scanner, "_FOLLOWED_FACTOR", 0)
    view = make_view()
    task = plugin.scan_view_command(view)
    assert task.outcome.follow_limited and task.outcome.truncated
    assert not task.outcome.capped and not task.outcome.limited and not task.outcome.cancelled
    assert [r.value for r in task.results] == ["True", "[Set]"]  # the Delphi literals in the data itself
    state = adapter.load_state(view)
    info = dict(state.info)
    assert info["Pointers"].startswith("not all followed") and "Results" not in info
    assert "capped" not in " ".join(value for _key, value in state.info) and state.truncated
    monkeypatch.undo()  # the default budgets
    task = plugin.scan_view_command(view)
    assert not task.outcome.truncated and "\\BaseNamedObjects\\Mutex" in [r.value for r in task.results]
    assert "Pointers" not in dict(adapter.load_state(view).info)


def test_work_limited_scan_is_reported_apart_from_the_other_limits(settings, monkeypatch):
    real = adapter.scan_view

    def limited(*args, **kwargs):
        outcome = real(*args, **kwargs)
        outcome.work_limited = True  # as when a window's BSTR or chain pass reached its rejected-text budget
        return outcome

    monkeypatch.setattr(adapter, "scan_view", limited)
    view = make_view()
    task = plugin.scan_view_command(view)
    assert task.outcome.work_limited and task.outcome.truncated and not task.outcome.capped
    state = adapter.load_state(view)
    info = dict(state.info)
    assert info["Work"].startswith("limited") and "Results" not in info and "Pointers" not in info
    assert state.truncated
    monkeypatch.undo()
    plugin.scan_view_command(view)
    assert "Work" not in dict(adapter.load_state(view).info)


def test_decode_range_command_stops_when_cancelled_while_decoding(settings, monkeypatch):
    view = make_view()
    secret = encode_bytes([("xor_index", 0x10)], b"http://example.invalid/payload\x00")
    view.write(DATA + 0x800, secret)
    seen = []

    def decode(ops, data, *, should_cancel=None):
        seen.append(should_cancel)
        task.cancelled = True  # the user pressed Cancel while the bytes were being decoded
        assert should_cancel is not None and should_cancel()
        raise plugin.DecodeCancelled

    monkeypatch.setattr(plugin, "decode_bytes", decode)
    task = plugin.DecodeTask(view, DATA + 0x800, len(secret), plugin.Options.from_settings(view),
                             [("xor_index", 0x10)])
    task.run()
    assert seen and not task.strings and DATA + 0x800 not in view.comments
    assert any("was cancelled" in entry[1] for entry in bn.LOG)
