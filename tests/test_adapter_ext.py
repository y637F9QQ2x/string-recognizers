"""Adapter features: structure types, tags, cleanup of data variables, stale scan comments, operand targets,
data-flow stack stores, Free Pascal / code page detection, the integer-constant decompiler path and dialogs."""

import struct

import binaryninja as bn
import pytest

import _mlil as il
from _fixtures import DELPHI_ANSI_SET_X64, Image
from _pe import pe_image, string_table_block, version_resource
from string_recognizers import bn_adapter as adapter
from string_recognizers.core.delphi import build_ansi_string, build_short_string
from string_recognizers.core.models import RecognizedString
from string_recognizers.core.report import MARKER
from string_recognizers.core.scanner import ScanConfig
from string_recognizers.core.storage import AnnotationIndex, State
from string_recognizers.core.winstructs import build_unicode_string

BASE = 0x400000
TEXT, RDATA, DATA, END = 0x401000, 0x402000, 0x403000, 0x404000
RX = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable
R = bn.SegmentFlag.SegmentReadable
RW = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable


def make_view(image=None, **kwargs):
    image = image or Image(BASE, END - BASE)
    segments = [bn.Segment(BASE, TEXT, R), bn.Segment(TEXT, RDATA, RX), bn.Segment(RDATA, DATA, R),
                bn.Segment(DATA, END, RW)]
    return bn.BinaryView(image.bytes(), start=BASE, segments=segments, **kwargs)


def counted_view():
    image = Image(BASE, END - BASE)
    header, buffer = build_unicode_string("\\Device\\Afd", buffer_address=RDATA + 0x100)
    image.put(RDATA + 0x20, header).put(RDATA + 0x100, buffer)
    image.put(RDATA + 0x200, DELPHI_ANSI_SET_X64)
    return make_view(image)


# --------------------------------------------------------------------------- structure types and tags


def test_structures_are_defined_once_and_applied():
    view = counted_view()
    config = ScanConfig()
    results = list(adapter.scan_view(view, config, adapter.scan_ranges(view), max_bytes=1 << 30).results)
    summary = adapter.apply_results(view, results, structures=True, tags=True)
    assert summary.structures == 2 and summary.tags == 2 and summary.errors == 0
    assert set(view.types) == {"UNICODE_STRING", "DelphiStrRec"}
    assert "wchar16* Buffer" in view.types["UNICODE_STRING"].source
    assert str(view.data_vars[RDATA + 0x20].type) == "UNICODE_STRING"
    assert str(view.data_vars[RDATA + 0x100].type) == "wchar16[0xc]"  # Buffer plus the NUL inside MaximumLength
    assert str(view.data_vars[RDATA + 0x200].type) == "DelphiStrRec"
    assert [t.data for t in view.tags[RDATA + 0x20]] == ['UNICODE_STRING: "\\\\Device\\\\Afd"']
    assert view.tag_types[adapter.TAG_TYPE].icon
    state = adapter.load_state(view)
    assert dict(state.annotations.data_vars)[RDATA + 0x20] == "UNICODE_STRING"
    assert state.annotations.tags == (RDATA + 0x20, RDATA + 0x20C)
    again = adapter.apply_results(view, results, structures=True, tags=True)
    assert again.comments == 0 and view.types.keys() == {"UNICODE_STRING", "DelphiStrRec"}


def test_library_types_are_preferred_and_checked():
    view = counted_view()
    view.library_types["UNICODE_STRING"] = bn.StructureType(16, "UNICODE_STRING")
    result = adapter.recognize_at(view, RDATA + 0x20, ScanConfig())[0]
    adapter.apply_results(view, [result], structures=True)
    assert view.types["UNICODE_STRING"].width == 16 and not hasattr(view.types["UNICODE_STRING"], "source")
    assert str(view.data_vars[RDATA + 0x20].type) == "UNICODE_STRING"
    other = counted_view()
    other.types["UNICODE_STRING"] = bn.StructureType(24, "UNICODE_STRING")  # a different, user-defined type
    summary = adapter.apply_results(other, [result], structures=True)
    assert RDATA + 0x20 not in other.data_vars and summary.skipped_data_vars == 1
    assert any("is 24 bytes, not 16" in entry[1] for entry in bn.LOG)


def test_type_definition_failures_are_skipped(monkeypatch):
    view = counted_view()

    def refuse(name, type_obj):
        raise SyntaxError("no platform")

    monkeypatch.setattr(view, "define_user_type", refuse)
    result = adapter.recognize_at(view, RDATA + 0x20, ScanConfig())[0]
    summary = adapter.apply_results(view, [result], structures=True)
    assert summary.structures == 0 and summary.skipped_data_vars == 1 and summary.data_vars == 1
    assert any("could not be defined" in entry[1] for entry in bn.LOG)
    assert adapter._bn_type(adapter.data_definitions(result, ptrsize=8)[0]) is None  # structures need a view


def test_tag_failures_are_counted(monkeypatch):
    view = counted_view()
    result = adapter.recognize_at(view, RDATA + 0x20, ScanConfig())[0]

    def broken(addr, name, data, user=True):
        raise RuntimeError("tags locked")

    monkeypatch.setattr(view, "add_tag", broken)
    assert adapter.apply_results(view, [result], tags=True).errors == 1

    def no_types(name):
        raise RuntimeError("no tag types")

    monkeypatch.setattr(view, "get_tag_type", no_types)
    assert adapter.apply_results(view, [result], tags=True).tags == 0


def test_clear_removes_unchanged_data_variables_and_tags():
    view = counted_view()
    results = list(adapter.scan_view(view, ScanConfig(), adapter.scan_ranges(view), max_bytes=1 << 30).results)
    adapter.apply_results(view, results, structures=True, tags=True)
    view.define_user_data_var(RDATA + 0x100, bn.Type.array(bn.Type.char(), 4))  # the user changed this one
    view.define_auto_data_var(RDATA + 0x200, bn.Type.int(4))  # analysis replaced this one
    summary = adapter.clear_annotations(view)
    assert (summary.comments, summary.data_vars, summary.kept_data_vars, summary.tags) == (2, 2, 2, 2)
    assert set(view.data_vars) == {RDATA + 0x100, RDATA + 0x200} and view.tags == {}
    assert adapter.load_state(view).annotations == AnnotationIndex()
    keep = counted_view()
    adapter.apply_results(keep, results, structures=True)
    kept = adapter.clear_annotations(keep, data_vars=False, tags=False)
    assert kept.data_vars == 0 and len(keep.data_vars) == 4
    assert adapter.load_state(keep).annotations.data_vars  # still recorded for a later cleanup
    assert adapter.clear_annotations(keep).data_vars == 4


def test_clear_survives_tag_removal_errors(monkeypatch):
    view = counted_view()
    adapter.save_state(view, State(annotations=AnnotationIndex(tags=(RDATA,))))

    def broken(addr, tag_type):
        raise RuntimeError("no")

    monkeypatch.setattr(view, "remove_user_data_tags_of_type", broken)
    assert adapter.clear_annotations(view).tags == 0


def test_stale_scan_comments():
    view = counted_view()
    view.set_comment_at(RDATA + 0x30, f"mine\n{MARKER}BSTR: \"old\"")
    view.set_comment_at(RDATA + 0x40, f"{MARKER}BSTR: \"kept\"")
    adapter.save_state(view, State(annotations=AnnotationIndex((RDATA + 0x30, RDATA + 0x40, RDATA + 0x50))))
    adapter.set_scan_addresses(view, [RDATA + 0x30, RDATA + 0x40, RDATA + 0x50, RDATA + 0x60])
    # RDATA + 0x60 has no recorded comment line: the scan list only holds commented addresses
    assert adapter.load_state(view).annotations.scan == (RDATA + 0x30, RDATA + 0x40, RDATA + 0x50)
    adapter.set_scan_addresses(view, [RDATA + 0x30], keep_previous=True)
    assert adapter.load_state(view).annotations.scan == (RDATA + 0x30, RDATA + 0x40, RDATA + 0x50)
    adapter.set_scan_addresses(view, [RDATA + 0x30, RDATA + 0x40, RDATA + 0x50])
    assert adapter.strip_stale_scan_comments(view, {RDATA + 0x40}) == 1
    assert view.comments[RDATA + 0x30] == "mine" and RDATA + 0x40 in view.comments

    def broken(addr):
        raise RuntimeError("gone")

    view.set_comment_at(RDATA + 0x30, f"{MARKER}x")
    view.get_comment_at = broken
    assert adapter.strip_stale_scan_comments(view, set()) == 0


# --------------------------------------------------------------------------- operands and stack stores


def test_operand_targets():
    view = make_view()
    func = view.add_fake_function(TEXT, TEXT + 0x100)
    func.constants[TEXT + 4] = [bn.ConstantReference(RDATA + 0x10, 8, True, False),
                                bn.ConstantReference(5, 4, False, False), bn.ConstantReference(RDATA + 0x10, 8, True,
                                                                                               False),
                                bn.ConstantReference(0, 4, False, False)]
    assert adapter.operand_targets(view, TEXT + 4) == [RDATA + 0x10, 5]
    assert adapter.operand_targets(view, DATA) == []

    def broken(addr, arch=None):
        raise RuntimeError("no IL")

    func.get_constants_referenced_by = broken
    assert adapter.operand_targets(view, TEXT + 4) == []
    view.get_functions_containing = lambda addr, plat=None: (_ for _ in ()).throw(RuntimeError("x"))
    assert adapter.operand_targets(view, TEXT + 4) == []


def test_stores_through_stack_pointers_in_registers():
    view = make_view()
    rax = il.reg_var(0)
    instructions = [
        il.store(il.add(il.frame_pointer(rax, -0x30), il.const(4)), il.const(0x6C6C6548), 4, 0x401100),
        il.store(il.frame_pointer(rax, -0x30), il.const(0x41414141), 4, 0x401104),
        il.store_struct(il.frame_pointer(rax, -0x30), 8, il.const(0x6F), 2, 0x401108),
        il.store_struct(il.address_of(il.stack_var(-0x50)), 2, il.const(0x42), 1, 0x40110C),
        il.store(il.frame_pointer(rax, -0x60, possible=True), il.const(0x44434241), 4, 0x401110),
        il.store_struct(il.const_ptr(DATA), 0, il.const(1), 4, 0x401114),  # a global: ignored
    ]
    func = il.function(view, 0x401100, instructions)
    writes = adapter.collect_stack_writes(view, func)
    assert [(w.offset, w.data) for w in writes] == [(-0x2C, b"Hell"), (-0x30, b"AAAA"), (-0x28, b"o\x00"),
                                                     (-0x4E, b"B"), (-0x60, b"ABCD")]


def test_loads_from_writable_memory_are_not_constants():
    view = make_view()
    view.write(DATA + 0x10, b"mutable!")
    view.write(RDATA + 0x10, b"constant")
    func = il.function(view, 0x401100, [
        il.set_var(il.stack_var(-0x20), il.load(il.const_ptr(DATA + 0x10), 8), 8, 0x401100),
        il.set_var(il.stack_var(-0x40), il.load(il.const_ptr(RDATA + 0x10), 8), 8, 0x401104)])
    collected = adapter.collect_stack_writes_detailed(view, func)
    assert [(w.offset, w.data) for w in collected.writes] == [(-0x40, b"constant")]
    assert collected.writable_loads == 1
    assert any("loads from writable memory" in entry[1] for entry in bn.LOG)


def test_collection_cancellation_and_function_il():
    view = make_view()
    func = il.function(view, 0x401100, [il.set_var(il.stack_var(-8), il.const(1), 4, 0x401100)])
    assert adapter.collect_stack_writes_detailed(view, func, cancelled=lambda: True).cancelled
    assert adapter.function_il(func)[0] is not None
    func.analysis_skipped = True
    il_, reason = adapter.function_il(func)
    assert il_ is None and "skipped" in reason
    assert adapter.collect_stack_writes(view, func) == []
    broken = view.add_fake_function(0x401500, mlil=RuntimeError("out of memory"))
    assert "could not be generated" in adapter.function_il(broken)[1]
    empty = view.add_fake_function(0x401600, mlil=None)
    assert adapter.function_il(empty) == (None, "MLIL is not available for this function")

    class Odd:
        name = "odd"

        @property
        def analysis_skipped(self):
            raise RuntimeError("no core")

        mlil = None

    assert adapter.function_il(Odd())[0] is None


# --------------------------------------------------------------------------- detection


def test_detect_free_pascal():
    plain = make_view()
    assert adapter.detect_free_pascal(plain) is False
    by_symbol = make_view()
    by_symbol.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, TEXT, "fpc_ansistr_assign"))
    assert adapter.detect_free_pascal(by_symbol) is True
    image = Image(BASE, END - BASE)
    image.put(RDATA + 0x10, b"FPC Pascal? no").put(RDATA + 0x40, b"FPC 3.2.2 [2021/05/16] for x86_64 - Win64")
    assert adapter.detect_free_pascal(make_view(image)) is True
    noisy = Image(BASE, END - BASE)
    for index in range(100):
        noisy.put(RDATA + 8 * index, b"FPC xyz!")
    assert adapter.detect_free_pascal(make_view(noisy)) is False  # gives up after a few probes

    class Broken:
        start = 0

        def get_symbols_by_name(self, name):
            raise RuntimeError("closed")

        def find_next_data(self, start, data):
            raise RuntimeError("closed")

    assert adapter.detect_free_pascal(Broken()) is False


def pe_view(resources, **kwargs):
    image = pe_image(resources, size=0x4000)
    return bn.BinaryView(bytes(image), start=BASE, segments=[bn.Segment(BASE, BASE + 0x4000, R)], **kwargs)


def test_pe_detection_string_tables_and_codepage():
    view = pe_view([(6, 1, 0x0419, string_table_block(["", "Открыть файл"]), 0),
                    (16, 1, 0x0419, version_resource([(0x0419, 1251)]), 0)])
    assert adapter.is_pe(view) and not adapter.is_pe(make_view())
    assert adapter.detect_ansi_codepage(view) == 1251 and adapter.detect_ansi_codepage(make_view()) is None
    [table] = adapter.string_table_results(view, ScanConfig())
    assert table.value == "Открыть файл" and table.detail("string_id") == 1
    assert adapter.string_table_results(make_view(), ScanConfig()) == []
    assert adapter.is_pe(object()) is False

    class Exploding:
        start = BASE

        def read(self, address, length):
            raise MemoryError

    assert adapter.detect_ansi_codepage(Exploding()) is None


def test_string_tables_survive_errors(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("bad resources")

    monkeypatch.setattr(adapter.pe, "string_table_strings", broken)
    monkeypatch.setattr(adapter.pe, "detect_ansi_codepage", broken)
    assert adapter.string_table_results(make_view(), ScanConfig()) == []
    assert adapter.detect_ansi_codepage(make_view()) is None


# --------------------------------------------------------------------------- scanning


def test_rtti_names_outside_the_window_are_kept_once():
    image = Image(BASE, END - BASE)
    vmt = TEXT + 0x100
    image.put(vmt - 88, struct.pack("<I", vmt)).put(vmt - 56, struct.pack("<I", DATA + 0x800))
    image.put(DATA + 0x800, build_short_string("TFarAwayClassName"))
    view = make_view(image, address_size=4)
    config = ScanConfig(ptrsize=4, delphi_rtti=True, delphi=False, windows_structs=False)
    for chunk in (0x100, 0x1000, adapter.CHUNK_BYTES):
        outcome = adapter.scan_view(view, config, adapter.scan_ranges(view), max_bytes=1 << 30, chunk=chunk)
        assert [r.value for r in outcome.results] == ["TFarAwayClassName"], chunk


# --------------------------------------------------------------------------- decompiler


def _instr(view):
    return bn.HighLevelILInstruction(bn.HighLevelILFunction(view))


def test_integer_constants_in_the_decompiler():
    image = Image(BASE, END - BASE)
    blob, offset = build_ansi_string("integer literal", 4)
    image.put(TEXT + 0x40, blob)
    view = make_view(image, address_size=4)
    flags = {"ints": True}
    recognizer = adapter.make_hlil_recognizer(lambda v: True, lambda v: ScanConfig(ptrsize=4), lambda v: False,
                                              lambda v: flags["ints"])
    target = TEXT + 0x40 + offset
    derived = recognizer.recognize_constant(_instr(view), bn.Type.int(4), target)
    assert derived.value == b"integer literal" and derived.location.address == target
    assert recognizer.recognize_constant(_instr(view), bn.Type.int(4), target - (1 << 32)).value == b"integer literal"
    assert recognizer.recognize_constant(_instr(view), bn.Type.int(8), target) is None  # not pointer-sized
    assert recognizer.recognize_constant(_instr(view), bn.Type.int(2), target) is None
    assert recognizer.recognize_constant(_instr(view), bn.Type.int(4), END + 0x10) is None  # unmapped
    assert recognizer.recognize_constant(_instr(view), bn.Type.int(4), TEXT + 0x200) is None  # no string there
    hidden = make_view(image, address_size=4)
    hidden.segments[1] = bn.Segment(TEXT, RDATA, bn.SegmentFlag.SegmentExecutable)
    assert recognizer.recognize_constant(_instr(hidden), bn.Type.int(4), target) is None  # not readable
    flags["ints"] = False
    assert recognizer.recognize_constant(_instr(view), bn.Type.int(4), target) is None
    default = adapter.make_hlil_recognizer(lambda v: True, lambda v: ScanConfig(ptrsize=4), lambda v: False)
    assert default.recognize_constant(_instr(view), bn.Type.int(4), target) is None  # off unless asked for
    assert adapter.accepts_integer_type(bn.Type.int(8)) and not adapter.accepts_integer_type(object())


def test_oem_string_pointers_use_the_oem_codepage():
    image = Image(BASE, END - BASE)
    text = "Привет"
    image.put(RDATA + 0x20, struct.pack("<HHIQ", 6, 7, 0, RDATA + 0x40)).put(RDATA + 0x40, text.encode("cp866"))
    view = make_view(image)
    config = ScanConfig(ansi_encoding="cp1251", oem_encoding="cp866")
    recognizer = adapter.make_hlil_recognizer(lambda v: True, lambda v: config, lambda v: False)
    oem = bn.PointerType(bn.NamedTypeReferenceType("OEM_STRING"))
    assert recognizer.recognize_constant_pointer(_instr(view), oem, RDATA + 0x20).value == text.encode()
    ansi = bn.PointerType(bn.NamedTypeReferenceType("ANSI_STRING"))
    assert recognizer.recognize_constant_pointer(_instr(view), ansi, RDATA + 0x20).value == \
        text.encode("cp866").decode("cp1251").encode()
    assert adapter._is_oem_pointer(object()) is False


# --------------------------------------------------------------------------- dialogs and small helpers


def test_dialog_helpers():
    bn.queue_response("get_form_input", "xor 1")
    assert adapter.ask_text_default("Operations", "Title", "add 2", "help") == "xor 1"
    (_name, (fields, title)) = bn.PROMPTS[-1]
    assert title == "Title" and isinstance(fields[0], bn.LabelField) and fields[1].default == "add 2"
    assert adapter.ask_text_default("Operations", "Title") is None  # cancelled
    assert adapter.ask_yes_no("T", "question?") is False  # no UI
    bn.STATE["ui"] = True
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)
    assert adapter.ask_yes_no("T", "question?") is True
    assert bn.MESSAGES[-1][2] == bn.MessageBoxButtonSet.YesNoButtonSet
    assert adapter.ask_yes_no("T", "again?") is False  # default answer OK is not Yes
    bn.queue_response("get_save_filename_input", "C:/out.csv")
    assert adapter.ask_save_filename("p", "*.csv", "x.csv") == "C:/out.csv"
    bn.queue_response("get_save_filename_input", "")
    assert adapter.ask_save_filename("p", "*.csv", "x.csv") is None
    assert adapter.ask_save_filename("p", "*.csv", "x.csv") is None


def test_last_ops_and_view_key(monkeypatch):
    view = make_view()
    assert adapter.load_last_ops(view) == ""
    adapter.save_last_ops(view, "xor 1")
    assert adapter.load_last_ops(view) == "xor 1"
    view.metadata[adapter.LAST_OPS_KEY] = 5
    assert adapter.load_last_ops(view) == ""

    def refuse(key, value, flags=None, isAuto=None):
        raise RuntimeError("read-only database")

    monkeypatch.setattr(view, "store_metadata", refuse)
    adapter.save_last_ops(view, "add 1")
    assert any("could not remember" in entry[1] for entry in bn.LOG)
    assert adapter.view_key(view) == (1, "sample.exe", "PE", BASE)
    assert adapter.view_key(None) == (None, "", "", None)


def test_results_without_definitions_are_not_recorded():
    view = make_view()
    result = RecognizedString("std-string", "abc", RDATA, RDATA + 32, RDATA, RDATA, 3, "utf-8", ())
    summary = adapter.apply_results(view, [result], comments=False)
    assert summary.data_vars == 0 and adapter.STATE_KEY not in view.metadata


@pytest.mark.parametrize("element, size", [("char", 1), ("wchar16", 2), ("wchar32", 4), ("uint64", 8)])
def test_definition_sizes(element, size):
    assert adapter._definition_bytes(adapter.DataDefinition(0, element, 3)) == 3 * size


def test_integer_types_are_offered_only_when_enabled():
    view = make_view()
    flags = {"ints": False}
    recognizer = adapter.make_hlil_recognizer(lambda v: True, lambda v: ScanConfig(), lambda v: False,
                                              lambda v: flags["ints"])
    func = bn.HighLevelILFunction(view)
    assert recognizer.is_valid_for_type(func, bn.Type.int(8)) is False
    flags["ints"] = True
    assert recognizer.is_valid_for_type(func, bn.Type.int(8)) is True
    assert recognizer.is_valid_for_type(func, bn.PointerType(bn.Type.char())) is True
    assert recognizer.is_valid_for_type(func, bn.Type.int(2)) is False


# --------------------------------------------------------------------------- high-half (kernel) addresses

KBASE = 0xFFFFF80000000000


def _kernel_view():
    image = Image(KBASE, 0x3000)
    header, buffer = build_unicode_string("KernelString", buffer_address=KBASE + 0x2100)
    image.put(KBASE + 0x2000, header).put(KBASE + 0x2100, buffer)
    segments = [bn.Segment(KBASE, KBASE + 0x1000, RX), bn.Segment(KBASE + 0x1000, KBASE + 0x3000, R)]
    return bn.BinaryView(image.bytes(), start=KBASE, segments=segments)


def _signed64(value):
    return value - (1 << 64) if value >= 1 << 63 else value


def test_constant_pointer_in_the_high_half_arrives_signed_and_is_still_recognized():
    view = _kernel_view()
    recognizer = adapter.make_hlil_recognizer(lambda v: True, lambda v: ScanConfig(ptrsize=8), lambda v: False)
    instr = bn.HighLevelILInstruction(bn.HighLevelILFunction(view))
    val = _signed64(KBASE + 0x2000)  # the core passes recognizeConstantPointer's val as a c_longlong
    assert val < 0
    derived = recognizer.recognize_constant_pointer(instr, bn.PointerType(bn.Type.void()), val)
    assert derived is not None and derived.value == b"KernelString"
    assert derived.custom_type.string_prefix == "us"


def test_operand_targets_masks_signed_high_half_constants():
    view = _kernel_view()
    func = view.add_fake_function(KBASE, KBASE + 0x100)
    func.constants[KBASE + 4] = [bn.ConstantReference(_signed64(KBASE + 0x2000), 8, True, False),
                                 bn.ConstantReference(0, 8, False, False)]
    assert adapter.operand_targets(view, KBASE + 4) == [KBASE + 0x2000]


# --------------------------------------------------------------------------- window boundaries


def test_a_prefix_candidate_of_the_next_window_does_not_suppress_its_own_strings():
    """Q (Delphi) ends 16 bytes before the boundary; R (a BSTR whose length prefix is Q's last character and
    terminator) starts in the 32-byte prefix of the next window and is dropped for Q; S (a BSTR whose prefix is
    R's last character and terminator) overlaps only R and must be kept, as one scan of the whole data keeps it."""
    from string_recognizers.core import delphi
    chunk = 0x1000
    data = bytearray(3 * chunk)
    blob, _ = delphi.build_unicode_string("Hello World Text Q@")
    qend = chunk - 16
    data[qend - len(blob):qend] = blob
    r_at = qend - 4
    assert data[r_at:r_at + 4] == b"@\x00\x00\x00"
    data[r_at + 4:r_at + 68] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdeP".encode("utf-16-le")
    s_at = r_at + 66
    assert data[s_at:s_at + 4] == b"P\x00\x00\x00"
    data[s_at + 4:s_at + 84] = "The real string S that must be reported!".encode("utf-16-le")
    config = ScanConfig(bstr=True, windows_structs=False, delphi_rtti=False)
    whole = adapter.scan(bytes(data), base=BASE, config=config).results
    view = bn.BinaryView(bytes(data), start=BASE)
    windowed = adapter.scan_view(view, config, [(BASE, BASE + len(data))], max_bytes=1 << 30, chunk=chunk)
    assert [(r.kind, r.start) for r in whole] == [("delphi-unicode", BASE + qend - len(blob)), ("bstr", BASE + s_at)]
    assert [(r.kind, r.start, r.value) for r in windowed.results] == [(r.kind, r.start, r.value) for r in whole]
    assert not windowed.truncated


def test_scan_view_reports_a_work_limited_window(monkeypatch):
    block = b"\xff\x7f" + b"A\x00" * 4 + b"\x01\x00"
    data = block * (0x20000 // len(block))
    monkeypatch.setattr(adapter.core_scanner, "MAX_SCAN_REJECTED_BYTES", 1 << 16)
    monkeypatch.setattr(adapter.core_scanner, "_REJECTED_FACTOR", 0)
    view = bn.BinaryView(data, start=BASE)
    config = ScanConfig(prefixed_chains=True, delphi=False, windows_structs=False)
    outcome = adapter.scan_view(view, config, [(BASE, BASE + len(data))], max_bytes=1 << 30, chunk=0x10000)
    assert outcome.work_limited and outcome.truncated and not outcome.capped and not outcome.follow_limited
