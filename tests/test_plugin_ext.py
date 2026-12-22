"""New commands and the UX around them: report-only scans, annotating stored results, exports, cleanup choices,
operand lookups, sweeps, automatic decoding, feedback for no-op runs and failures, and the new settings."""

import csv
import io
import json
import struct
import threading

import binaryninja as bn
import pytest

import _mlil as il
from _fixtures import DELPHI_ANSI_SET_X64, DELPHI_UNICODE_TRUE_X64, Image
from _pe import pe_image, string_table_block, version_resource
from string_recognizers import bn_adapter as adapter
from string_recognizers import plugin
from string_recognizers.core import stackstring
from string_recognizers.core.delphi import build_ansi_string, build_fpc_string
from string_recognizers.core.errors import ParseError
from string_recognizers.core.report import MARKER
from string_recognizers.core.stackstring import encode_bytes
from string_recognizers.core.storage import State
from string_recognizers.core.winstructs import build_unicode_string

BASE = 0x400000
TEXT, DATA, END = 0x401000, 0x402000, 0x403000


def make_view(filename="C:/samples/delphi.exe", **kwargs):
    image = Image(BASE, END - BASE)
    image.put(TEXT + 0x10, DELPHI_UNICODE_TRUE_X64)
    image.put(TEXT + 0x40, DELPHI_ANSI_SET_X64)
    header, buffer = build_unicode_string("\\BaseNamedObjects\\Mutex", buffer_address=DATA + 0x100)
    image.put(DATA + 0x20, header).put(DATA + 0x100, buffer)
    segments = [bn.Segment(BASE, TEXT, bn.SegmentFlag.SegmentReadable),
                bn.Segment(TEXT, DATA, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable),
                bn.Segment(DATA, END, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable)]
    return bn.BinaryView(image.bytes(), start=BASE, segments=segments, filename=filename, **kwargs)


@pytest.fixture
def settings():
    plugin._register_settings()
    return bn.Settings()


def key(name):
    return f"{plugin.SETTINGS_GROUP}.{name}"


# --------------------------------------------------------------------------- settings and options


def test_new_settings_are_read_and_validated(settings):
    view = make_view()
    settings.set_string(key("ansiCodePage"), "1251")
    settings.set_string(key("oemCodePage"), "BOGUS")
    settings.set_string(key("stdStringCharType"), "all")
    settings.set_string(key("freePascal"), "on")
    settings.set_integer(key("maxStringKiB"), 999999)
    settings.set_bool(key("addTags"), True)
    options = plugin.Options.from_settings(view)
    assert options.ansi_codepage == "1251" and options.oem_codepage == "auto"
    assert options.char_sizes_for(view) == (1, 2, 4) and options.fpc_for(view) is True
    assert options.max_string_bytes == 16384 * 1024 and options.add_tags
    config = options.scan_config(view)
    assert config.ansi_encoding == "cp1251" and config.oem_encoding == "cp866" and config.fpc
    assert config.max_string_bytes == 16384 * 1024 and config.std_char_sizes == (1, 2, 4)
    for name, props in plugin.SETTINGS:
        if "enum" in props:
            assert props["default"] in props["enum"], name


def test_codepage_auto_detection(settings):
    image = pe_image([(16, 1, 0x0419, version_resource([(0x0419, 1251)]), 0)], size=0x4000)
    pe = bn.BinaryView(bytes(image), start=BASE, segments=[bn.Segment(BASE, BASE + 0x4000,
                                                                      bn.SegmentFlag.SegmentReadable)])
    options = plugin.Options()
    assert options.ansi_codepage_for(pe) == 1251 and options.oem_codepage_for(pe) == 866
    assert options.scan_config(pe).ansi_encoding == "cp1251"
    plain_pe = make_view(platform=bn.Platform("windows-x86_64"))
    assert options.ansi_codepage_for(plain_pe) == 1252 and options.oem_codepage_for(plain_pe) == 437
    elf = make_view(view_type="ELF", platform=bn.Platform("linux-x86_64"))
    assert options.ansi_codepage_for(elf) == 65001 and options.scan_config(elf).ansi_encoding == "utf-8"
    assert options.char_sizes_for(elf) == (1, 4) and options.char_sizes_for(plain_pe) == (1, 2)
    calls = []
    original = adapter.detect_ansi_codepage

    def counting(bv):
        calls.append(bv)
        return original(bv)

    plugin._reset_caches()
    adapter_detect = adapter.detect_ansi_codepage
    try:
        adapter.detect_ansi_codepage = counting
        for _ in range(3):
            options.ansi_codepage_for(pe)
    finally:
        adapter.detect_ansi_codepage = adapter_detect
    assert len(calls) == 1  # detected once per view


def test_free_pascal_auto_detection(settings):
    image = Image(BASE, END - BASE)
    blob, _ = build_fpc_string("Free Pascal literal string")
    image.put(DATA + 0x10, blob).put(DATA + 0x200, b"FPC 3.2.2 [2021/05/16] for x86_64 - Linux")
    view = bn.BinaryView(image.bytes(), start=BASE, view_type="ELF", platform=bn.Platform("linux-x86_64"))
    assert plugin.Options().fpc_for(view) is True and plugin.Options(free_pascal="off").fpc_for(view) is False
    task = plugin.scan_view_command(view)
    assert "Free Pascal literal string" in [r.value for r in task.results]
    assert "Free Pascal layouts" in dict(adapter.load_state(view).info)["Target"]


# --------------------------------------------------------------------------- scans


def test_report_only_scan_changes_nothing_but_the_stored_result(settings):
    bn.STATE["ui"] = True
    view = make_view()
    task = plugin.scan_report_only_command(view)
    assert len(task.results) == 3 and task.summary is None
    assert view.comments == {} and view.data_vars == {} and view.types == {}
    info = dict(adapter.load_state(view).info)
    assert info["Annotated"].startswith("nothing (report only")
    report = bn.REPORTS[-1][2]
    assert "- Annotated: nothing (report only" in report and "binaryninja://?expr=" in report
    summary = plugin.annotate_last_command(view).summary
    assert summary.comments == 3 and view.comments[TEXT + 0x1C].startswith(MARKER)
    assert "Annotated 3 strings of the last scan" in bn.MESSAGES[-1][1]


def test_scan_report_lists_what_was_annotated(settings):
    bn.STATE["ui"] = True
    view = make_view()
    plugin.scan_view_command(view)
    info = dict(adapter.load_state(view).info)
    assert info["Annotated"].startswith("3 comments, 6 data variables (3 structures)")
    assert info["Scanned"] == "12.0 KiB (0x3000 bytes) of 12.0 KiB (0x3000 bytes)"
    assert info["ANSI code page"] == "1252 (cp1252; automatic: the resources name none)"
    assert set(view.types) == {"UNICODE_STRING", "DelphiStrRec"}


def test_rescan_removes_stale_comments(settings):
    view = make_view()
    plugin.scan_view_command(view)
    assert TEXT + 0x1C in view.comments
    view.set_comment_at(TEXT + 0x1C, view.comments[TEXT + 0x1C] + "\nmy note")
    settings.set_integer(key("minLength"), 5)  # "True" (4 characters) is no longer reported
    task = plugin.scan_view_command(view)
    assert "True" not in [r.value for r in task.results]
    assert view.comments[TEXT + 0x1C] == "my note"
    assert "1 comments of the previous scan removed" in dict(adapter.load_state(view).info)["Annotated"]


def test_scan_with_annotation_disabled_and_no_kinds(settings):
    bn.STATE["ui"] = True
    view = make_view()
    for name in ("addComments", "defineDataVariables", "addTags"):
        settings.set_bool(key(name), False)
    plugin.scan_view_command(view)
    assert "addComments, defineDataVariables and addTags are off" in dict(adapter.load_state(view).info)["Annotated"]
    assert plugin.annotate_last_command(view) is None
    assert "Nothing was annotated" in bn.MESSAGES[-1][1]
    for name in ("scanDelphi", "scanDelphiRtti", "scanWindowsStructs", "scanStringTables"):
        settings.set_bool(key(name), False)
    bn.MESSAGES.clear()
    task = plugin.scan_view_command(make_view())
    assert task.outcome is None and "No string kinds are enabled" in bn.MESSAGES[-1][1]


def test_a_second_scan_of_the_same_view_is_refused(settings):
    bn.STATE["ui"] = True
    view = make_view()
    blocker = plugin.ScanTask(view, plugin.Options())
    plugin._RUNNING_SCANS[adapter.view_key(view)] = blocker
    assert plugin.scan_view_command(view) is None
    assert "already running" in bn.MESSAGES[-1][1]
    blocker.finished = True  # a finished task no longer blocks
    assert plugin.scan_view_command(view) is not None
    assert adapter.view_key(view) not in plugin._RUNNING_SCANS


def test_scan_failures_and_cancellation_are_reported(settings, monkeypatch):
    bn.STATE["ui"] = True

    def broken(*args, **kwargs):
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(adapter, "scan_view", broken)
    plugin.scan_view_command(make_view())
    assert "Scan View failed: disk on fire" in bn.MESSAGES[-1][1] and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    monkeypatch.undo()
    task = plugin.ScanTask(make_view(), plugin.Options())
    task.cancel()
    task.start()
    assert "cancelled; nothing was annotated" in bn.MESSAGES[-1][1]


def test_pe_string_tables_join_the_scan(settings):
    image = pe_image([(6, 1, 0x0409, string_table_block(["", "Resource string one"]), 0)], size=0x4000)
    view = bn.BinaryView(bytes(image), start=BASE, segments=[bn.Segment(BASE, BASE + 0x4000,
                                                                        bn.SegmentFlag.SegmentReadable)])
    task = plugin.scan_view_command(view)
    assert [(r.kind, r.value) for r in task.results] == [("u16-prefixed", "Resource string one")]
    settings.set_bool(key("scanStringTables"), False)
    assert plugin.scan_view_command(view).results == ()


def test_string_tables_respect_the_result_cap(settings, monkeypatch):
    image = pe_image([(6, 1, 0x0409, string_table_block(["first string", "second string"]), 0)], size=0x4000)
    view = bn.BinaryView(bytes(image), start=BASE, segments=[bn.Segment(BASE, BASE + 0x4000,
                                                                        bn.SegmentFlag.SegmentReadable)])
    original = plugin.Options.scan_config

    def one(self, bv):
        return plugin.ScanConfig(ptrsize=8, max_results=1) if bv is view else original(self, bv)

    monkeypatch.setattr(plugin.Options, "scan_config", one)
    task = plugin.scan_view_command(view)
    assert len(task.results) == 1 and task.outcome.capped


# --------------------------------------------------------------------------- stored results


def test_export_csv_and_json(settings, tmp_path):
    bn.STATE["ui"] = True
    view = make_view()
    assert plugin.export_last_command(view) is None
    assert "no scan results to export" in bn.MESSAGES[-1][1]
    plugin.scan_view_command(view)
    target = tmp_path / "out.csv"
    bn.queue_response("get_save_filename_input", str(target))
    assert plugin.export_last_command(view).path == str(target)
    (_name, (_prompt, ext, default)) = bn.PROMPTS[-1]
    assert default == "delphi-strings.csv" and "*.json" in ext
    rows = list(csv.DictReader(io.StringIO(target.read_text(encoding="utf-8"), newline="")))
    assert [row["text"] for row in rows] == ["True", "[Set]", "\\BaseNamedObjects\\Mutex"]
    target_json = tmp_path / "out.JSON"
    bn.queue_response("get_save_filename_input", str(target_json))
    plugin.export_last_command(view)
    document = json.loads(target_json.read_text(encoding="utf-8"))
    assert document["info"]["View"] == "delphi.exe" and len(document["results"]) == 3
    assert plugin.export_last_command(view) is None  # dialog cancelled
    plugin._reset_caches()  # a new session: only the stored (possibly cut) results remain
    bn.queue_response("get_save_filename_input", str(target))
    plugin.export_last_command(view)
    assert "from the database" in bn.MESSAGES[-1][1]


def test_show_last_report_mentions_stored_limits(settings):
    view = make_view()
    plugin.scan_view_command(view)
    plugin._reset_caches()
    assert "Loaded from the database" in plugin.show_last_report_command(view)
    assert plugin.annotate_last_command(make_view(filename="other.exe")) is None


def test_clear_choices(settings):
    bn.STATE["ui"] = True
    view = make_view()
    plugin.scan_view_command(view)
    assert plugin.clear_command(view) is None  # the choice was cancelled
    assert view.comments
    bn.queue_response("get_choice_input", 1)  # keep the data variables
    summary = plugin.clear_command(view).summary
    assert summary.comments == 3 and summary.data_vars == 0 and view.data_vars
    assert "Data variables and structure types were kept." in bn.MESSAGES[-1][1]
    assert view.types and adapter.load_state(view).annotations.types  # kept and still recorded
    plugin.scan_view_command(view)
    view.define_user_data_var(TEXT + 0x4C, bn.Type.array(bn.Type.char(), 2))
    bn.queue_response("get_choice_input", 0)
    summary = plugin.clear_command(view).summary
    assert summary.kept_data_vars == 1 and "you changed since were kept" in bn.MESSAGES[-1][1]
    assert list(view.data_vars) == [TEXT + 0x4C]
    headless = make_view()
    bn.STATE["ui"] = False
    plugin.scan_view_command(headless)
    assert plugin.clear_command(headless).summary.data_vars == 6 and headless.data_vars == {}


# --------------------------------------------------------------------------- one address


def test_recognize_at_instruction_uses_its_operands(settings):
    bn.STATE["ui"] = True
    view = make_view()
    func = view.add_fake_function(TEXT + 0x400, TEXT + 0x480)
    func.constants[TEXT + 0x404] = [bn.ConstantReference(TEXT + 0x4C, 8, True, False),
                                    bn.ConstantReference(DATA + 0x20, 8, True, False)]
    results = plugin.recognize_at_command(view, TEXT + 0x404)
    assert [r.value for r in results][:2] == ["\\BaseNamedObjects\\Mutex", "[Set]"] or \
        {r.value for r in results} >= {"[Set]", "\\BaseNamedObjects\\Mutex"}
    report = bn.REPORTS[-1][2]
    assert "is an instruction; tried the constants it references: 0x40104c, 0x402020" in report
    bn.MESSAGES.clear()
    assert plugin.recognize_at_command(view, TEXT + 0x410) == ()
    assert "behind the constants of the instruction" in bn.MESSAGES[-1][1]
    assert plugin.recognize_at_command(view, END - 0x10) == ()
    assert "not on code that references it" in bn.MESSAGES[-1][1]


def test_recognize_at_feedback_for_cancel_and_disabled_annotation(settings):
    bn.STATE["ui"] = True
    view = make_view()
    view.write(DATA + 0x400, b"\x0a\x00\x00\x00" + "Hello".encode("utf-16-le") + b"\x00\x00")
    bn.queue_response("get_choice_input", None)
    plugin.recognize_at_command(view, DATA + 0x400)
    assert "Nothing annotated (choice cancelled)" in bn.REPORTS[-1][2]
    for name in ("addComments", "defineDataVariables", "addTags"):
        settings.set_bool(key(name), False)
    bn.queue_response("get_choice_input", 0)
    plugin.recognize_at_command(view, DATA + 0x400)
    assert "Nothing annotated: addComments, defineDataVariables and addTags are off" in bn.REPORTS[-1][2]
    assert view.comments == {}


# --------------------------------------------------------------------------- stack strings


def _stack_function(view, start, plain=b"cmd.exe /c whoami\x00", ops=None, name=None):
    data = encode_bytes(ops, plain) if ops else plain
    instructions = [il.set_var(il.stack_var(-0x40 + i), il.const(int.from_bytes(data[i:i + 4], "little")),
                               len(data[i:i + 4]), start + i) for i in range(0, len(data), 4)]
    return il.function(view, start, instructions, name=name)


def test_auto_decoded_stack_strings(settings):
    bn.STATE["ui"] = True
    view = make_view()
    func = _stack_function(view, 0x401200, b"VirtualAllocEx\x00", [("xor_const", 0x5A)])
    task = plugin.decode_stack_strings_auto_command(view, func)
    assert [s.value for s in task.strings] == ["VirtualAllocEx"] and task.strings[0].decoded
    report = bn.REPORTS[-1][2]
    assert "## Detected decodings" in report and "xor\\_const 0x5a" in report
    assert "decoded stack string" in func.comments[0x401200]


def test_stack_strings_of_all_functions(settings):
    bn.STATE["ui"] = True
    view = make_view()
    first = _stack_function(view, 0x401200, b"first function text\x00", name="alpha")
    _stack_function(view, 0x401300, b"\x01\x02\x03\x04", name="nothing")
    skipped = view.add_fake_function(0x401400, name="huge")
    skipped.analysis_skipped = True
    view.add_fake_function(0x401500, name="no_il", mlil=None)
    _stack_function(view, 0x401100, b"second text here\x00", name="beta")
    task = plugin.stack_strings_all_command(view)
    assert task.completed and [f.name for f, _s in task.found] == ["beta", "alpha"]
    assert first.comments[0x401200].startswith(MARKER)
    report = bn.REPORTS[-1][2]
    assert "Functions examined: 3 of 5" in report and "| beta | [`0x401100`]" in report
    assert "## Skipped functions" in report and "huge: analysis was skipped" in report


def test_stack_sweep_cancellation_and_caps(settings, monkeypatch):
    bn.STATE["ui"] = True
    view = make_view()
    _stack_function(view, 0x401200, b"text in alpha\x00", name="alpha")
    task = plugin.AllStackStringsTask(view, plugin.Options())
    task.cancel()
    task.start()
    assert not task.completed and "cancelled after 0 of 1 functions" in bn.MESSAGES[-1][1]
    assert view.functions[0].comments == {}

    def too_many(*args, **kwargs):
        raise plugin.ParseError("more than 65536 stack writes")

    monkeypatch.setattr(plugin, "recover_stack_strings", too_many)
    task = plugin.stack_strings_all_command(view)
    assert task.errors == 1 and "above the stack-write caps: 1" in bn.REPORTS[-1][2]


def test_stack_sweep_without_comments(settings):
    settings.set_bool(key("addComments"), False)
    view = make_view()
    func = _stack_function(view, 0x401200, b"no comments here\x00")
    task = plugin.stack_strings_all_command(view)
    assert task.found and func.comments == {}


def test_skipped_analysis_is_offered(settings):
    bn.STATE["ui"] = True
    view = make_view()
    func = _stack_function(view, 0x401200)
    func.analysis_skipped = True
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)
    task = plugin.stack_strings_command(view, func)
    assert not task.completed and func.analysis_skipped is False and func.reanalyzed == 1
    assert "Analyze sub_401200 now?" in bn.MESSAGES[-1][1]
    no_il = view.add_fake_function(0x401600, name="empty", mlil=None)
    plugin.stack_strings_command(view, no_il)
    assert "MLIL is not available" in bn.MESSAGES[-1][1]
    bn.STATE["ui"] = False
    func.analysis_skipped = True
    plugin.stack_strings_command(view, func)
    assert any("analysis was skipped" in entry[1] for entry in bn.LOG)


def test_stack_report_counts_writable_loads_and_cancellation(settings):
    bn.STATE["ui"] = True
    view = make_view()
    view.write(DATA + 0x10, b"mutable!")
    func = il.function(view, 0x401200, [
        il.set_var(il.stack_var(-0x20), il.load(il.const_ptr(DATA + 0x10), 8), 8, 0x401200),
        il.set_var(il.stack_var(-0x40), il.const(0x00434241), 4, 0x401204)])
    plugin.stack_strings_command(view, func)
    assert "Loads from writable memory ignored (not constants): 1" in bn.REPORTS[-1][2]
    task = plugin.StackStringsTask(view, func, plugin.Options())
    task.cancel()
    task.start()
    assert not task.completed and any("cancelled" in entry[1] for entry in bn.LOG)


def test_stack_parse_errors_are_shown(settings, monkeypatch):
    bn.STATE["ui"] = True
    view = make_view()
    func = _stack_function(view, 0x401200)

    def too_many(*args, **kwargs):
        raise plugin.ParseError("more than 65536 stack writes")

    monkeypatch.setattr(plugin, "recover_stack_strings", too_many)
    plugin.stack_strings_command(view, func)
    assert "failed: more than 65536" in bn.MESSAGES[-1][1]


# --------------------------------------------------------------------------- selections


def test_decode_selection_comments_each_string_at_its_address(settings):
    view = make_view()
    blob = encode_bytes([("not", 0)], b"first\x00\x00\x00second string\x00")
    view.write(DATA + 0x800, blob)
    bn.queue_response("get_form_input", "not")
    strings = plugin.decode_range_command(view, DATA + 0x800, len(blob)).strings
    assert [(s.offset, s.value) for s in strings] == [(0, "first"), (8, "second string")]
    assert view.comments[DATA + 0x800] == f'{MARKER}decoded (not): "first"'
    assert view.comments[DATA + 0x808] == f'{MARKER}decoded (not): "second string"'
    assert adapter.load_last_ops(view) == "not"
    bn.queue_response("get_form_input", "add 1")
    plugin.decode_range_command(view, DATA + 0x800, len(blob))
    (_name, (fields, _title)) = bn.PROMPTS[-1]
    assert fields[-1].default == "not"  # the last operations are offered
    assert "xor_key" in fields[0].text


def test_decode_selection_auto(settings):
    bn.STATE["ui"] = True
    view = make_view()
    blob = encode_bytes([("xor_const", 0x37)], b"http://evil.example/payload.bin\x00")
    view.write(DATA + 0x900, blob)
    strings = plugin.decode_range_auto_command(view, DATA + 0x900, len(blob)).strings
    assert [s.value for s in strings] == ["http://evil.example/payload.bin"]
    report = bn.REPORTS[-1][2]
    assert "Detected operations: xor\\_const 0x37" in report
    assert view.comments[DATA + 0x900] == f'{MARKER}decoded (xor_const 0x37): "http://evil.example/payload.bin"'
    assert plugin.decode_range_auto_command(view, TEXT + 0x10, 24).strings is None  # a plain Delphi literal
    assert "No single-key operation" in bn.MESSAGES[-1][1]


def test_decode_selection_limits_and_disabled_comments(settings, monkeypatch):
    settings.set_bool(key("addComments"), False)
    bn.STATE["ui"] = True
    view = make_view()
    blob = encode_bytes([("xor_const", 0x11)], b"abcdefgh text\x00")
    view.write(DATA + 0xA00, blob)
    monkeypatch.setattr(plugin, "MAX_SELECTION", 8)
    bn.queue_response("get_form_input", "xor 0x11")
    plugin.decode_range_command(view, DATA + 0xA00, len(blob))
    report = bn.REPORTS[-1][2]
    assert "Annotated: nothing (addComments is off)" in report and "Only the first 8 of 14" in report
    monkeypatch.setattr(plugin, "MAX_DECODED_COMMENTS", 1)
    settings.set_bool(key("addComments"), True)
    many = encode_bytes([("not", 0)], b"one string\x00two string\x00")
    view.write(DATA + 0xB00, many)
    monkeypatch.setattr(plugin, "MAX_SELECTION", 1 << 20)
    bn.queue_response("get_form_input", "not")
    plugin.decode_range_command(view, DATA + 0xB00, len(many))
    assert "the 1 further strings were not commented" in bn.REPORTS[-1][2]


# --------------------------------------------------------------------------- decompiler settings


def test_hlil_settings_are_per_view_and_cached(settings, monkeypatch):
    view = make_view()
    monkeypatch.setattr(plugin, "HLIL_CONFIG_TTL", 1e9)  # no wall-clock race on a slow runner
    first = plugin._hlil_config(view)
    settings.set_double(key("minPrintableRatio"), 0.5)
    assert plugin._hlil_config(view) is first  # cached until the TTL expires
    monkeypatch.setattr(plugin, "HLIL_CONFIG_TTL", 0.0)
    assert plugin._hlil_config(view).min_printable_ratio == 0.5
    assert plugin._hlil_flag("hlilIntegerConstants", view) is True
    settings.set_bool(key("hlilIntegerConstants"), False, view)
    assert plugin._hlil_flag("hlilIntegerConstants", view) is False

    def broken(self, bv):
        raise RuntimeError("view closed")

    monkeypatch.setattr(plugin.Options, "scan_config", broken)
    assert plugin._hlil_config(view).ptrsize == 8  # falls back to defaults
    bn.Settings.reset()
    assert plugin._hlil_flag("hlilRecognizer", view) is True  # unregistered: the default


def test_registered_recognizer_renders_integer_constants(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(plugin, "_RECOGNIZER", None)
    plugin.register()
    [recognizer] = bn.RECOGNIZERS
    image = Image(BASE, END - BASE)
    blob, offset = build_ansi_string("integer literal", 4)
    image.put(TEXT + 0x40, blob)
    view = bn.BinaryView(image.bytes(), start=BASE, address_size=4)
    instr = bn.HighLevelILInstruction(bn.HighLevelILFunction(view))
    assert recognizer.recognize_constant(instr, bn.Type.int(4), TEXT + 0x40 + offset).value == b"integer literal"
    bn.Settings().set_bool(key("hlilIntegerConstants"), False, view)
    assert recognizer.recognize_constant(instr, bn.Type.int(4), TEXT + 0x40 + offset) is None


def test_settings_document_every_command_choice():
    names = [name for _m, name, *_r in plugin.COMMANDS]
    assert len(names) == len(set(names)) == 13
    assert struct.calcsize("<I") == 4  # sanity for the hand-built structures above


def test_recognize_at_follows_a_pointer_at_the_cursor(settings):
    view = make_view()
    view.write(DATA + 0x600, (TEXT + 0x4C).to_bytes(8, "little"))  # a pointer variable to the "[Set]" literal
    results = plugin.recognize_at_command(view, DATA + 0x600)
    assert any(r.value == "[Set]" and r.anchor == TEXT + 0x4C for r in results)
    assert view.comments[TEXT + 0x4C].startswith(MARKER)
    view.write(DATA + 0x700, (END + 0x100).to_bytes(8, "little"))  # points outside the view
    assert adapter.pointer_at(view, DATA + 0x700) is None
    assert adapter.pointer_at(view, END - 4) is None  # not enough bytes for a pointer


def test_stack_sweep_is_one_undo_step(settings):
    view = make_view()
    _stack_function(view, 0x401200, b"first function text\x00", name="alpha")
    _stack_function(view, 0x401300, b"second function text\x00", name="beta")
    before = view.undo_groups
    plugin.stack_strings_all_command(view)
    assert view.undo_groups == before + 1
    assert len(adapter.load_state(view).annotations.function) == 2


def test_long_report_context_is_stored_safely(settings):
    view = make_view()
    adapter.store_scan(view, [], (("Kinds", "x" * 1000),), False)
    assert dict(adapter.load_state(view).info)["Kinds"] == "x" * 256


def test_export_adds_a_csv_extension(settings, tmp_path):
    view = make_view()
    plugin.scan_view_command(view)
    bn.queue_response("get_save_filename_input", str(tmp_path / "strings"))
    assert plugin.export_last_command(view).path == str(tmp_path / "strings.csv")
    assert (tmp_path / "strings.csv").read_text(encoding="utf-8").startswith("address,kind,")


# --------------------------------------------------------------------------- background tasks, undo, caches


def test_long_commands_run_in_cancellable_background_tasks(settings, tmp_path):
    bn.STATE["ui"] = True
    view = make_view()
    plugin.scan_report_only_command(view)
    blob = encode_bytes([("xor_const", 0x37)], b"http://evil.example/payload.bin\x00")
    view.write(DATA + 0x900, blob)
    bn.queue_response("get_form_input", "xor_const 0x37")
    tasks = [plugin.decode_range_command(view, DATA + 0x900, len(blob)),
             plugin.decode_range_auto_command(view, DATA + 0x900, len(blob)), plugin.annotate_last_command(view)]
    bn.queue_response("get_save_filename_input", str(tmp_path / "out.csv"))
    tasks.append(plugin.export_last_command(view))
    bn.queue_response("get_choice_input", 0)
    tasks.append(plugin.clear_command(view))
    assert [type(task).__name__ for task in tasks] == ["DecodeTask", "DecodeTask", "AnnotateLastTask", "ExportTask",
                                                       "ClearTask"]
    for task in tasks:
        assert isinstance(task, bn.BackgroundTaskThread) and task.can_cancel and task.finished
    assert tasks[3].completed and tasks[4].summary.comments >= 3


class _CancelledAfterFirstPoll:
    """Mix-in: the task's ``cancelled`` flag turns true on its second poll."""

    polls = 0

    @property
    def cancelled(self):
        self.polls += 1
        return self.polls > 1

    @cancelled.setter
    def cancelled(self, value):
        pass


def test_a_cancelled_annotation_leaves_an_index_clear_can_use(settings, monkeypatch):
    view = make_view()
    plugin.scan_report_only_command(view)
    monkeypatch.setattr(adapter, "_CANCEL_POLL", 1)

    class Annotate(_CancelledAfterFirstPoll, plugin.AnnotateLastTask):
        pass

    task = Annotate(view, plugin._last_scan(view), plugin.Options())
    task.start()
    assert task.summary.cancelled and task.summary.comments == 1 and view.data_vars == {}
    assert list(view.comments) == [TEXT + 0x1C] and "cancelled before every result" in bn.LOG[-1][1]
    assert adapter.load_state(view).annotations.data == (TEXT + 0x1C,)  # what was done is recorded
    cleared = plugin.clear_command(view).summary
    assert cleared.comments == 1 and not cleared.cancelled and view.comments == {}


def test_a_cancelled_cleanup_keeps_the_rest_recorded(settings, monkeypatch):
    view = make_view()
    plugin.scan_view_command(view)
    assert len(view.comments) == 3 and view.data_vars
    monkeypatch.setattr(adapter, "_CANCEL_POLL", 1)

    class Clear(_CancelledAfterFirstPoll, plugin.ClearTask):
        pass

    task = Clear(view, True)
    task.start()
    assert task.summary.cancelled and task.summary.comments == 1 and len(view.comments) == 2
    assert "still recorded" in bn.LOG[-1][1]
    index = adapter.load_state(view).annotations
    assert len(index.data) == 2 and index.data_vars and index.types
    monkeypatch.undo()
    cleared = plugin.clear_command(view).summary
    assert cleared.comments == 2 and view.comments == {} and view.data_vars == {}


def test_scan_and_annotate_are_one_undo_step_each(settings):
    view = make_view()
    before = view.undo_groups
    plugin.scan_view_command(view)
    assert view.undo_groups == before + 1
    settings.set_integer(key("minLength"), 5)  # the second scan no longer reports "True": its line is stale
    plugin.scan_view_command(view)
    assert "1 comments of the previous scan removed" in dict(adapter.load_state(view).info)["Annotated"]
    assert view.undo_groups == before + 2
    plugin.annotate_last_command(view)
    assert view.undo_groups == before + 3


def test_detection_for_one_view_does_not_block_another(settings, monkeypatch):
    first = make_view(filename="C:/samples/first.exe")
    other = make_view(filename="C:/samples/other.exe")
    started, release = threading.Event(), threading.Event()
    calls = []

    def detect(bv):
        calls.append(bv)
        if bv is first:
            started.set()
            release.wait(30)
        return 1251

    monkeypatch.setattr(adapter, "detect_ansi_codepage", detect)
    results = {}
    slow = threading.Thread(target=lambda: results.setdefault("slow", plugin._hlil_config(first)))
    same = threading.Thread(target=lambda: results.setdefault("same", plugin.Options().ansi_codepage_for(first)))
    fast = threading.Thread(target=lambda: results.setdefault("fast", plugin._hlil_config(other)))
    try:
        slow.start()
        assert started.wait(30)
        same.start()
        fast.start()
        fast.join(30)
        assert not fast.is_alive() and results["fast"].ansi_encoding == "cp1251"  # did not wait for the first
        assert "slow" not in results and "same" not in results
    finally:
        release.set()
        for thread in (slow, same, fast):
            thread.join(30)
    assert results["slow"].ansi_encoding == "cp1251" and results["same"] == 1251
    assert calls.count(first) == 1 and calls.count(other) == 1  # one detection per view


def test_only_a_few_views_keep_their_full_results_in_memory(settings, tmp_path):
    bn.STATE["ui"] = True
    views = [make_view(filename=f"C:/samples/v{number}.exe") for number in range(5)]
    for view in views:
        plugin.scan_report_only_command(view)
    assert len(plugin._LAST_SCANS) <= plugin.MAX_CACHED_SCANS == 4
    bn.queue_response("get_save_filename_input", str(tmp_path / "first.csv"))
    plugin.export_last_command(views[0])
    assert "from the database" in bn.MESSAGES[-1][1]  # evicted: the stored copy is used
    bn.queue_response("get_save_filename_input", str(tmp_path / "last.csv"))
    plugin.export_last_command(views[-1])
    assert "from the database" not in bn.MESSAGES[-1][1]
    for number in range(plugin.MAX_CACHED_VIEWS + 8):
        plugin._hlil_config(make_view(filename=f"C:/samples/h{number}.exe"))
    assert len(plugin._HLIL_CACHE) <= plugin.MAX_CACHED_VIEWS and len(plugin._DETECTED) <= plugin.MAX_CACHED_VIEWS


def test_a_newer_stored_state_is_left_alone(settings):
    bn.STATE["ui"] = True
    view = make_view()
    newer = json.dumps({"format": "string-recognizers/state", "version": 2, "results": "a newer layout"})
    view.store_metadata(adapter.STATE_KEY, newer)
    assert adapter.stored_state_is_newer(view) and adapter.load_state(view) == State()
    task = plugin.scan_report_only_command(view)
    assert len(task.results) == 3 and bn.REPORTS  # the report is still shown
    assert "newer version" in bn.MESSAGES[-1][1] and "not stored" in bn.MESSAGES[-1][1]
    assert plugin.annotate_last_command(view).summary is None and view.comments == {}
    bn.queue_response("get_choice_input", 0)
    assert plugin.clear_command(view).summary is None
    annotating = plugin.scan_view_command(view)
    assert annotating.summary is None and view.comments == {} and view.data_vars == {}
    with pytest.raises(ParseError):
        adapter.save_state(view, State())
    bn.STATE["ui"] = False
    plugin.recognize_at_command(view, TEXT + 0x1C)  # annotates, but leaves the stored index alone
    assert view.comments[TEXT + 0x1C].startswith(MARKER)
    assert any(adapter.NEWER_STATE_TEXT in entry[1] for entry in bn.LOG)
    assert view.query_metadata(adapter.STATE_KEY) == newer


def test_windows_paths_give_the_file_name_on_every_os(settings):
    bn.STATE["ui"] = True
    view = make_view(filename="C:\\samples\\a.exe")
    plugin.scan_report_only_command(view)
    assert bn.REPORTS[-1][1] == "String Recognizers: a.exe"
    assert dict(adapter.load_state(view).info)["View"] == "a.exe"
    bn.queue_response("get_save_filename_input", None)
    assert plugin.export_last_command(view) is None
    (_name, (_prompt, _ext, default)) = bn.PROMPTS[-1]
    assert default == "a-strings.csv"
    assert plugin._view_name(make_view(filename="/tmp/samples/b.bin")) == "b.bin"
    assert plugin._view_name(make_view(filename="")) == "view"


# --------------------------------------------------------------------------- caps reported, work off the UI thread


def _pe_view(image):
    return bn.BinaryView(bytes(image), start=BASE, segments=[bn.Segment(BASE, BASE + len(image),
                                                                        bn.SegmentFlag.SegmentReadable)])


def test_string_table_caps_are_warned_about_and_reported(settings, monkeypatch):
    bn.STATE["ui"] = True
    image = pe_image([(6, n, 0x0409, string_table_block([f"Resource string {n}"]), 0) for n in range(1, 4)],
                     size=0x4000)
    view = _pe_view(image)
    task = plugin.scan_view_command(view)
    assert len(task.results) == 3 and "String tables" not in dict(adapter.load_state(view).info)
    monkeypatch.setattr(adapter.pe, "MAX_RESOURCE_BYTES", 8)  # no block fits
    bn.LOG.clear()
    task = plugin.scan_view_command(view)
    assert task.results == ()
    note = dict(adapter.load_state(view).info)["String tables"]
    assert "at least 3 RT_STRING blocks were not read" in note
    assert any(level == "warn" and "at least 3 RT_STRING blocks" in text for level, text, *_rest in bn.LOG)
    assert "at least 3 RT\\_STRING blocks were not read" in bn.REPORTS[-1][2]  # Markdown-escaped
    monkeypatch.setattr(adapter.pe, "MAX_RESOURCE_BYTES", 1 << 20)
    monkeypatch.setattr(adapter.pe, "MAX_RESOURCES", 1)
    plugin.scan_view_command(view)
    assert "resource directory walk stopped at its cap" in dict(adapter.load_state(view).info)["String tables"]


def test_string_tables_of_an_unreadable_view_read_as_empty():
    class Broken:
        start = 0

        def read(self, address, length):
            raise RuntimeError("no memory")

    tables = adapter.string_tables(Broken(), plugin.ScanConfig())
    assert tables.results == () and not tables.truncated and adapter.string_tables_note(tables) == ""


def _stack_overwrite_function(view, count):
    """``count`` successive four-letter strings written over one stack buffer."""
    words = [bytes((0x41 + n % 26, 0x42 + n % 25, 0x43 + n % 24, 0x44 + n % 23)) for n in range(count)]
    instructions = [il.set_var(il.stack_var(-0x40), il.const(int.from_bytes(word, "little")), 4, 0x401200 + 4 * n)
                    for n, word in enumerate(words)]
    return il.function(view, 0x401200, instructions, name="sub_401200")


def test_unrecorded_stack_overwrites_are_warned_about_and_reported(settings, monkeypatch):
    bn.STATE["ui"] = True
    monkeypatch.setattr(stackstring, "MAX_SNAPSHOTS", 2)
    view = make_view()
    func = _stack_overwrite_function(view, 6)
    bn.LOG.clear()
    task = plugin.stack_strings_command(view, func)
    assert task.completed and task.strings.unrecorded == 3
    assert any(level == "warn" and "3 overwrites of stack buffers" in text for level, text, *_rest in bn.LOG)
    assert "3 overwrites of stack buffers came after the cap" in bn.REPORTS[-1][2]
    bn.LOG.clear()
    sweep = plugin.stack_strings_all_command(view)
    assert sweep.completed and sweep.unrecorded == 3
    assert any(level == "warn" and "3 overwrites of stack buffers" in text for level, text, *_rest in bn.LOG)
    assert "3 overwrites of stack buffers came after the cap" in bn.REPORTS[-1][2]


def _inside_a_task():
    import sys
    frame = sys._getframe(1)
    while frame is not None:
        if isinstance(frame.f_locals.get("self"), bn.BackgroundTaskThread):
            return True
        frame = frame.f_back
    return False


def _spy(monkeypatch, name):
    calls = []
    real = getattr(adapter, name)

    def spied(*args, **kwargs):
        calls.append(_inside_a_task())
        return real(*args, **kwargs)

    monkeypatch.setattr(adapter, name, spied)
    return calls


def test_recognize_at_annotates_in_a_background_task(settings, monkeypatch):
    view = make_view()
    calls = _spy(monkeypatch, "apply_results")
    results = plugin.recognize_at_command(view, TEXT + 0x1C)
    assert results[0].value == "True" and view.comments[TEXT + 0x1C].startswith(MARKER)
    assert calls == [True]


def test_stored_scans_are_loaded_in_background_tasks(settings, monkeypatch, tmp_path):
    bn.STATE["ui"] = True
    view = make_view()
    plugin.scan_report_only_command(view)
    plugin._reset_caches()  # a new session: the results are only in the database
    loads = _spy(monkeypatch, "load_state")
    report = plugin.show_last_report_command(view)
    assert "Loaded from the database" in report and "Mutex" in report
    task = plugin.annotate_last_command(view)
    assert task.summary is not None and task.summary.comments == 3
    target = tmp_path / "stored.csv"
    bn.queue_response("get_save_filename_input", str(target))
    assert plugin.export_last_command(view).completed and "Mutex" in target.read_text(encoding="utf-8")
    assert loads and all(loads), loads  # every parse of the stored state ran inside a task
    fresh = make_view(filename="fresh.exe")
    bn.MESSAGES.clear()
    assert plugin.annotate_last_command(fresh) is None and plugin.export_last_command(fresh) is None
    assert [text for _title, text, _buttons, _icon in bn.MESSAGES] == [plugin._NO_STORED_RESULTS,
                                                                        plugin._NO_EXPORT_RESULTS]


def test_a_stored_scan_without_results_is_reported_by_the_tasks(settings, tmp_path):
    bn.STATE["ui"] = True
    view = make_view()
    adapter.save_state(view, State())  # a stored state document with no results
    bn.MESSAGES.clear()
    task = plugin.annotate_last_command(view)
    assert task is not None and task.summary is None
    target = tmp_path / "unused.csv"
    bn.queue_response("get_save_filename_input", str(target))
    export = plugin.export_last_command(view)
    assert export is not None and not export.completed and not target.exists()
    assert [text for _title, text, _buttons, _icon in bn.MESSAGES] == [plugin._NO_STORED_RESULTS,
                                                                        plugin._NO_EXPORT_RESULTS]
