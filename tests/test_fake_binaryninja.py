"""The offline Binary Ninja stand-in behaves like the parts of the real API the plugin relies on."""

import binaryninja as bn
import pytest


def test_view_reads_stop_at_unmapped_bytes_and_writes_stay_inside():
    segments = [bn.Segment(0x1000, 0x1004, bn.SegmentFlag.SegmentReadable),
                bn.Segment(0x1004, 0x1008, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable)]
    view = bn.FakeBinaryView(b"abcdefghij", start=0x1000, segments=segments)
    assert view.read(0x1002, 4) == b"cdef"  # adjacent segments read through
    assert view.read(0x1006, 10) == b"gh"  # 0x1008.. is not covered by a segment
    assert view.read(0x0FFF, 4) == b"" and view.read(0x1000, 0) == b""
    assert view.write(0x1006, b"XYZ") == 3 and view.read(0x1006, 2) == b"XY"
    assert view.write(0x2000, b"x") == 0
    assert (view.start, view.end, view.length, len(view)) == (0x1000, 0x100A, 10, 10)
    assert view.get_segment_at(0x1005) is segments[1] and view.get_segment_at(0x2000) is None
    assert segments[1].writable and not segments[0].executable and segments[0].length == 4
    view.fail_reads_at.add(0x1000)
    with pytest.raises(RuntimeError):
        view.read(0x1000, 1)


def test_view_sections_functions_and_symbols():
    section = bn.Section(".rdata", 0x10, 0x20, bn.SectionSemantics.ReadOnlyDataSectionSemantics)
    view = bn.BinaryView(bytes(0x40), sections=[section])
    assert view.sections == {".rdata": section} and section.length == 0x10
    func = view.add_fake_function(0x20, 0x30, name="main")
    assert view.get_function_at(0x20) is func and view.get_functions_containing(0x2F) == [func]
    assert view.get_functions_containing(0x30) == [] and func.name == "main" and func.view is view
    sym = bn.Symbol(bn.SymbolType.DataSymbol, 0x10, "g_name")
    view.define_user_symbol(sym)
    assert view.get_symbol_at(0x10) is sym and view.symbols == {"g_name": [sym]}
    assert view.get_symbols_by_name("g_name") == [sym]
    assert view.get_symbols_by_name("g_name", ordered_filter=[bn.SymbolType.FunctionSymbol]) == []
    assert view.get_symbols(0x10, 1) == [sym] and view.get_symbols(0x11) == []
    view.undefine_user_symbol(sym)
    assert view.get_symbol_at(0x10) is None
    with pytest.raises(TypeError):
        view.define_user_symbol("g_name")


def test_view_metadata_comments_data_vars_and_undo():
    view = bn.BinaryView(bytes(16))
    with pytest.raises(KeyError):
        view.query_metadata("missing")
    view.store_metadata("key", "value")
    assert view.query_metadata("key") == "value"
    with pytest.raises(TypeError):
        view.store_metadata("key", object())
    view.remove_metadata("key")
    view.remove_metadata("key")
    view.set_comment_at(4, "note")
    assert view.get_comment_at(4) == "note"
    view.set_comment_at(4, "")
    assert view.get_comment_at(4) == "" and 4 not in view.comments
    var = view.define_user_data_var(8, bn.Type.array(bn.Type.char(), 4))
    assert view.get_data_var_at(8) is var and not var.auto_discovered and str(var.type) == "char[0x4]"
    assert view.define_auto_data_var(0, bn.Type.int(4)).auto_discovered
    with pytest.raises(TypeError):
        view.define_user_data_var(0, "char")
    with view.undoable_transaction():
        pass
    assert view.undo_groups == 1
    func = view.add_fake_function(0, 4)
    func.set_comment_at(1, "x")
    func.set_comment_at(1, "")
    assert func.get_comment_at(1) == ""


def test_types():
    assert str(bn.Type.int(2, False)) == "uint16_t" and str(bn.Type.int(4)) == "int32_t"
    assert bn.Type.wide_char(2).type_class == bn.TypeClass.WideCharTypeClass
    assert bn.Type.void().type_class == bn.TypeClass.VoidTypeClass
    pointer = bn.Type.pointer(bn.Architecture("x86", 4), bn.Type.char())
    assert pointer.width == 4 and str(pointer) == "char*" and pointer.target == bn.Type.char()
    assert bn.Type.array(bn.Type.wide_char(2), 3).width == 6
    assert str(bn.StructureType(8)) == "struct <anonymous>" and str(bn.StructureType(8, "S")) == "struct S"
    assert str(bn.NamedTypeReferenceType("UNICODE_STRING")) == "UNICODE_STRING"
    assert hash(bn.Type.char()) == hash(bn.Type.char()) and str(bn.FunctionTypeStub()) == "void ()"


def test_settings_are_dict_backed_and_typed():
    settings = bn.Settings()
    assert settings.register_setting("nogroup.key", '{"title": "t", "type": "boolean", "description": "d"}') is False
    settings.register_group("grp", "Group")
    assert settings.register_setting("grp.flag", '{"title": "t", "type": "boolean", "default": true, '
                                                 '"description": "d"}')
    with pytest.raises(ValueError):
        settings.register_setting("grp.bad", '{"title": "t", "type": "boolean"}')
    with pytest.raises(ValueError):
        settings.register_setting("grp.bad", '{"title": "t", "type": "tuple", "description": "d"}')
    with pytest.raises(ValueError):
        settings.register_setting("grp.bad", '{"title": "t", "type": "string", "description": "d", '
                                             '"default": "x", "enum": ["a"]}')
    view = bn.BinaryView(b"")
    assert settings.get_bool("grp.flag") is True
    settings.set_bool("grp.flag", False, view)
    assert settings.get_bool("grp.flag", view) is False and settings.get_bool("grp.flag") is True
    with pytest.raises(TypeError):
        settings.get_string("grp.flag")
    with pytest.raises(TypeError):
        settings.set_string("grp.flag", "x")
    with pytest.raises(KeyError):
        settings.get_bool("grp.missing")
    assert settings.contains("grp.flag") and settings.keys() == ["grp.flag"]


def test_plugin_commands_are_recorded():
    bn.PluginCommand.register("A", "desc", lambda bv: None)
    bn.PluginCommand.register_for_address("B", "desc", lambda bv, a: None, lambda bv, a: True)
    assert [c["kind"] for c in bn.PluginCommand.registered] == ["view", "address"]
    assert bn.PluginCommand.find("B")["name"] == "B"
    with pytest.raises(KeyError):
        bn.PluginCommand.find("C")
    with pytest.raises(TypeError):
        bn.PluginCommand.register(1, "desc", lambda bv: None)
    with pytest.raises(TypeError):
        bn.PluginCommand.register("D", "desc", lambda bv: None, "not callable")


def test_background_task_thread_runs_synchronously():
    ran = []

    class Task(bn.BackgroundTaskThread):
        def run(self):
            ran.append(self.progress)
            self.progress = "done"

    task = Task("starting", True)
    task.start()
    assert ran == ["starting"] and task.finished and task.progress_history == ["starting", "done"]
    with pytest.raises(RuntimeError):
        task.start()
    assert task.join() is None
    plain = bn.BackgroundTaskThread()
    plain.start()
    plain.cancel()
    assert plain.cancelled and plain.finished


def test_interaction_and_logging_stubs():
    bn.log_info("hello", "logger")
    bn.log_alert("alarm")
    assert bn.LOG == [("info", "hello", "logger"), ("alert", "alarm", "")]
    assert bn.get_text_line_input("p", "t") is None
    bn.queue_response("get_text_line_input", "typed")
    assert bn.get_text_line_input("p", "t") == b"typed"  # bytes, like the ctypes-backed original
    assert bn.show_message_box("T", "text") == bn.MessageBoxButtonResult.OKButton
    bn.show_markdown_report("t", "c", "p")
    bn.show_plain_text_report("t", "c")
    assert bn.REPORTS == [(None, "t", "c", "p"), (None, "t", "c", "c")]
    assert not bn.core_ui_enabled()


def test_enum_values_match_binary_ninja():
    assert bn.SymbolType.DataSymbol == 3 and bn.HighlightStandardColor.OrangeHighlightColor == 7
    assert bn.MediumLevelILOperation.MLIL_CONST == 17 and bn.MediumLevelILOperation.MLIL_STORE == 8
    assert bn.VariableSourceType.StackVariableSourceType == 0 and bn.TypeClass.PointerTypeClass == 6
    assert bn.SymbolBinding.GlobalBinding == 2 and bn.Endianness.BigEndian == 1


def test_string_recognizer_stubs():
    class Unnamed(bn.StringRecognizer):
        pass

    with pytest.raises(ValueError):
        Unnamed().register()

    class Named(bn.StringRecognizer):
        recognizer_name = "named"

    recognizer = Named()
    recognizer.register()
    assert bn.RECOGNIZERS == [recognizer] and recognizer.name == "named"
    assert recognizer.is_valid_for_type(None, None) is True
    assert recognizer.recognize_constant(None, None, 0) is None
    assert recognizer.recognize_constant_pointer(None, None, 0) is None
    assert recognizer.recognize_extern_pointer(None, None, 0, 0) is None
    assert recognizer.recognize_import(None, None, 0) is None
    custom = bn.CustomStringType.register("Kind", "k")
    assert repr(custom) == "<CustomStringType: Kind>" and bn.CUSTOM_STRING_TYPES == [custom]
    derived = bn.DerivedString("téxt", None, custom)
    assert derived.value == "téxt".encode("utf-8")
    assert bn.DerivedString(b"raw", None, None).value == b"raw"


def test_il_stubs():
    var = bn.Variable(None, bn.VariableSourceType.StackVariableSourceType, 0, -0x28)
    assert var.name == "var_28" and var.source_type == bn.VariableSourceType.StackVariableSourceType
    assert bn.Variable(None, bn.VariableSourceType.StackVariableSourceType, 0, 8).name == "arg_8"
    assert bn.Variable(None, bn.VariableSourceType.RegisterVariableSourceType, 0, 3).name == "reg_3"
    instr = bn.MediumLevelILInstruction(bn.MediumLevelILOperation.MLIL_CONST, 0x10, 4, constant=5)
    assert instr.constant == 5 and instr.value.type == bn.RegisterValueType.UndeterminedValue
    assert list(bn.MediumLevelILFunction([instr]).instructions) == [instr]
    view = bn.BinaryView(b"")
    func = view.add_fake_function(0, 4, mlil=RuntimeError("no IL"))
    with pytest.raises(RuntimeError):
        func.mlil
    assert func.mlil_requests == 1 and func.arch.name == "x86_64"
    assert bn.ConstantData(b"ab").data == b"ab"
