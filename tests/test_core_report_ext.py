"""Report links and formatting, exports, structure definitions, typedefs, storage of the new index fields and the
64-bit / ULEB128 length prefixes."""

import csv
import io
import json

import pytest

from string_recognizers.core import prefixed, storage, typedefs
from string_recognizers.core.errors import ParseError
from string_recognizers.core.models import RecognizedString
from string_recognizers.core.reader import FlatMemory
from string_recognizers.core.report import (DETAIL_LABELS, MAX_REPORT_ROWS, DataDefinition, auto_decoded_markdown,
                                            data_definitions, decoded_markdown, format_size, link,
                                            recognition_markdown, results_csv, results_json, results_markdown,
                                            results_plaintext, stack_comment_line, stack_markdown)
from string_recognizers.core.stackstring import BlockDecoding, DecodedString, DecodeGuess, StackString
from string_recognizers.core.storage import (AnnotationIndex, State, dump_state, load_state, merge_annotations,
                                             replace_scan_addresses)

# --------------------------------------------------------------------------- formatting


def test_links_and_sizes():
    assert link(0x401000) == "[`0x401000`](binaryninja://?expr=0x401000)"
    assert format_size(0) == "0 bytes (0x0)" and format_size(1023) == "1023 bytes (0x3ff)"
    assert format_size(0x3A2000) == "3.6 MiB (0x3a2000 bytes)"
    assert format_size(1536) == "1.5 KiB (0x600 bytes)" and format_size(3 << 30) == "3.0 GiB (0xc0000000 bytes)"
    with pytest.raises(TypeError):
        format_size(1.5)  # type: ignore[arg-type]


def test_recognition_report_fields_and_context():
    result = RecognizedString("delphi-ansi", "Text", 0x1000, 0x1011, 0x100C, 0x100C, 4, "cp1251",
                              (("refcount", -1), ("codepage", 1251), ("codepage_known", False), ("origin", 0x2000),
                               ("custom", None)))
    text = recognition_markdown(0x100C, [result], context=["Annotated: 1 comments"])
    assert "- Annotated: 1 comments" in text
    assert "- Structure: [`0x1000`](binaryninja://?expr=0x1000), 17 bytes (up to `0x1011`, exclusive)" in text
    assert "- Characters: [`0x100c`](binaryninja://?expr=0x100c), 4 bytes of cp1251" in text
    assert "- Reference count: -1" in text and "- Code page has a codec: no" in text
    assert "- Found from: 0x2000" in text and "- custom: none" in text
    assert set(DETAIL_LABELS) >= {"refcount", "codepage", "header", "layout", "string_id", "role"}


def test_results_report_more_hint_and_plaintext():
    results = [RecognizedString("bstr", "x", i, i + 8, i + 4, i + 4, 2, "utf-16-le") for i in
               range(0, 8 * (MAX_REPORT_ROWS + 2), 8)]
    markdown = results_markdown(results, title="t", more_hint=" Use Export.")
    assert "2 more results are not shown. Use Export." in markdown
    plain = results_plaintext(results, title="t", more_hint=" Use Export.")
    assert "2 more results are not shown. Use Export." in plain


def test_stack_reports():
    strings = [StackString(-0x30, "first", "utf-8", 5, 0x401000, False, True),
               StackString(-0x20, "second", "utf-8", 6, 0x402000, True)]
    table = stack_markdown(strings, title="Stack", show_function={0x401000: "sub_401000"})
    assert "| Function | Instruction | Stack offset | Encoding | Text | Notes |" in table
    assert "| sub\\_401000 | [`0x401000`](binaryninja://?expr=0x401000) | `-0x30` | utf-8 | first | " \
           "overwritten later |" in table
    assert "| ? | [`0x402000`](binaryninja://?expr=0x402000) | `-0x20` | utf-8 | second | decoded |" in table
    many = [StackString(-i, "abcd", "utf-8", 4, i, False) for i in range(MAX_REPORT_ROWS + 1)]
    assert "1 more stack strings are not shown." in stack_markdown(many, title="t")
    assert "Nothing here." in stack_markdown([], title="t", empty="Nothing here.")
    assert stack_comment_line(strings[0]) == '[SR] stack string (stack -0x30, overwritten later): "first"'


def test_decoded_and_auto_reports():
    strings = [DecodedString(0x10, 4, "abcd", "utf-8"), DecodedString(0x20, 8, "wide", "utf-16-le")]
    text = decoded_markdown(0x401000, 0x40, "xor_const 0x5a", b"\x01\x02", strings, context=["Annotated: 2"])
    assert "| [`0x401010`](binaryninja://?expr=0x401010) | +0x10 | utf-8 | abcd |" in text
    assert "- Annotated: 2" in text and "- Operations: xor\\_const 0x5a" in text
    assert "No plausible strings" in decoded_markdown(0, 1, "not", b"\x00", [])
    many = [DecodedString(i, 1, "x", "utf-8") for i in range(MAX_REPORT_ROWS + 4)]
    assert "4 more strings are not shown." in decoded_markdown(0, 1, "not", b"", many)
    guess = DecodeGuess((("xor_const", 0x5A), ("per_string", 0)), 14, 3, 28.0, 6.0)
    table = auto_decoded_markdown([BlockDecoding(-0x40, 15, guess)])
    assert "| `-0x40` | 15 | xor\\_const 0x5a; per\\_string | 3 / 14 |" in table
    assert "No stack block decoded" in auto_decoded_markdown([])


# --------------------------------------------------------------------------- exports


def _results():
    return [RecognizedString("delphi-unicode", 'Comma, "quote"\nnewline', 0x1000, 0x1030, 0x100C, 0x100C, 36,
                             "utf-16-le", (("refcount", -1), ("codepage", 1200))),
            RecognizedString("bstr", " padded ", 0x2000, 0x2014, 0x2004, 0x2004, 16, "utf-16-le")]


def test_csv_export_round_trips_through_the_csv_module():
    text = results_csv(_results())
    assert text.startswith("address,kind,label,start,end,data_start,data_length,encoding,text,details\r\n")
    rows = list(csv.DictReader(io.StringIO(text, newline="")))
    assert rows[0]["text"] == 'Comma, "quote"\nnewline' and rows[0]["address"] == "0x100c"
    assert json.loads(rows[0]["details"]) == {"codepage": 1200, "refcount": -1}
    assert rows[1]["text"] == " padded " and rows[1]["label"] == "BSTR" and rows[1]["details"] == "{}"
    assert results_csv([]).count("\r\n") == 1


def test_csv_export_neutralizes_spreadsheet_formulas():
    values = ["=HYPERLINK(1)", "+1", "-v", "@SUM(1)", "\tTab", "\rCR", '=HYPERLINK("http://x/",A1)']
    results = [RecognizedString("bstr", value, 0x1000 + 0x20 * i, 0x1010 + 0x20 * i, 0x1004 + 0x20 * i,
                                0x1004 + 0x20 * i, 2 * len(value), "utf-16-le") for i, value in enumerate(values)]
    rows = list(csv.DictReader(io.StringIO(results_csv(results), newline="")))
    assert [row["text"] for row in rows] == ["'" + value for value in values]
    assert all(not row[column].startswith(("=", "+", "@")) for row in rows for column in row if column != "text")
    plain = list(csv.DictReader(io.StringIO(results_csv(_results()), newline="")))
    assert [row["text"] for row in plain] == ['Comma, "quote"\nnewline', " padded "]  # ordinary text unchanged
    assert json.loads(results_json(results))["results"][0]["text"] == "=HYPERLINK(1)"  # JSON keeps the text


def test_json_export():
    document = json.loads(results_json(_results(), (("View", "a.exe"),)))
    assert document["info"] == {"View": "a.exe"}
    first = document["results"][0]
    assert first["address"] == 0x100C and first["details"] == {"refcount": -1, "codepage": 1200}
    assert first["text"] == 'Comma, "quote"\nnewline' and first["label"] == "Delphi UnicodeString"


# --------------------------------------------------------------------------- structure definitions


def _counted(kind, size, data_length, maximum, buffer=0x9000):
    return RecognizedString(kind, "x" * (data_length // (2 if kind == "unicode-string" else 1)), 0x5000,
                            0x5000 + size, 0x5000, buffer, data_length, "utf-16-le" if kind == "unicode-string"
                            else "cp1252", (("length", data_length), ("maximum_length", maximum), ("buffer", buffer)))


def test_counted_string_structures_and_terminators():
    memory = FlatMemory(b"a\x00b\x00\x00\x00", base=0x9000)
    result = _counted("unicode-string", 16, 4, 6)
    defs = data_definitions(result, ptrsize=8, memory=memory)
    assert [(d.address, d.element, d.count, d.type_name, d.size) for d in defs] == [
        (0x5000, "struct", 1, "UNICODE_STRING", 16), (0x9000, "wchar16", 3, "", 0)]
    assert "wchar16* Buffer;" in defs[0].declaration and "uint32_t Padding;" in defs[0].declaration
    assert data_definitions(result, ptrsize=8)[1].count == 2  # without memory: no terminator check
    assert data_definitions(_counted("unicode-string", 16, 4, 4), ptrsize=8, memory=memory)[1].count == 2
    cross = data_definitions(_counted("unicode-string", 8, 4, 6), ptrsize=8, memory=memory)
    assert cross[0].type_name == "UNICODE_STRING32" and "uint32_t Buffer;" in cross[0].declaration
    assert cross[0].size == 8
    ansi = data_definitions(_counted("ansi-string", 8, 3, 8), ptrsize=4, memory=FlatMemory(b"abc\x00", 0x9000))
    assert [(d.type_name, d.element, d.count) for d in ansi] == [("ANSI_STRING", "struct", 1), ("", "char", 4)]
    assert "char* Buffer;" in ansi[0].declaration and "Padding" not in ansi[0].declaration
    empty = _counted("ansi-string", 16, 0, 0, buffer=0)
    assert [d.type_name for d in data_definitions(empty, ptrsize=8)] == ["ANSI_STRING"]

    class Failing:
        def read(self, address, length):
            raise OSError("unreadable")

    assert data_definitions(result, ptrsize=8, memory=Failing())[1].count == 2


@pytest.mark.parametrize("header, name, size", [("2009", "DelphiStrRec", 12), ("legacy", "DelphiStrRecLegacy", 8),
                                                ("fpc64", "FpcStrRec64", 24),
                                                ("fpc64-legacy", "FpcStrRec64Legacy", 16)])
def test_delphi_header_structures(header, name, size):
    result = RecognizedString("delphi-ansi", "abc", 0x100, 0x100 + size + 4, 0x100 + size, 0x100 + size, 3,
                              "cp1252", (("header", header),))
    defs = data_definitions(result, ptrsize=8)
    assert [(d.address, d.type_name, d.size) for d in defs[:1]] == [(0x100, name, size)]
    assert defs[1] == DataDefinition(0x100 + size, "char", 4)
    assert data_definitions(result) == (DataDefinition(0x100 + size, "char", 4),)  # no ptrsize: arrays only
    unknown = RecognizedString("delphi-unicode", "ab", 0, 18, 12, 12, 4, "utf-16-le", (("header", "other"),))
    assert data_definitions(unknown, ptrsize=4) == (DataDefinition(12, "wchar16", 3),)


@pytest.mark.parametrize("kind, layout, char_size, ptrsize, name, size", [
    ("std-string", "msvc-sso", 1, 8, "std_string_msvc", 32),
    ("std-string", "msvc-debug-heap", 1, 4, "std_string_msvc_debug", 28),
    ("std-u16string", "libstdc++-sso", 2, 8, "std_u16string_libstdcxx", 32),
    ("std-string", "libstdc++-cow", 1, 8, "std_string_libstdcxx_cow", 8),
    ("std-u32string", "libc++-long", 4, 8, "std_u32string_libcxx", 24),
    ("std-string", "libc++-alt-short", 1, 4, "std_string_libcxx_alt", 12),
])
def test_std_string_structures(kind, layout, char_size, ptrsize, name, size):
    details = (("layout", layout),) + ((("char_size", char_size),) if char_size > 1 else ())
    result = RecognizedString(kind, "x", 0x40, 0x40 + size, 0x40, 0x90, char_size, "utf-8", details)
    [definition] = data_definitions(result, ptrsize=ptrsize)
    assert (definition.type_name, definition.size, definition.element) == (name, size, "struct")
    assert definition.declaration.startswith(f"struct {name} {{") and definition.declaration.endswith("};")
    assert data_definitions(result) == ()
    wrong_size = RecognizedString(kind, "x", 0x40, 0x40 + size + 1, 0x40, 0x90, 1, "utf-8", details)
    assert data_definitions(wrong_size, ptrsize=ptrsize) == ()
    unknown = RecognizedString(kind, "x", 0x40, 0x40 + size, 0x40, 0x90, 1, "utf-8", (("layout", "borland"),))
    assert data_definitions(unknown, ptrsize=ptrsize) == ()


def test_prefixed_definitions_for_new_widths():
    q = prefixed.read_prefixed(b"\x03\x00\x00\x00\x00\x00\x00\x00abc", 0, 8)
    assert data_definitions(q) == (DataDefinition(0, "uint64", 1), DataDefinition(8, "char", 3))
    leb = prefixed.read_uleb128_prefixed(prefixed.build_uleb128_prefixed("x" * 200), 0)
    assert data_definitions(leb) == (DataDefinition(0, "uint8", 2), DataDefinition(2, "char", 200))


def test_typedefs():
    name, source, size = typedefs.std_string_type("libc++", 2, 8)
    assert name == "std_u16string_libcxx" and size == 24
    assert "uint8_t __padding_[1];" in source and "wchar16 __data_[11];" in source
    alt = typedefs.std_string_type("libc++-alt", 4, 4)[1]
    assert "wchar32 __data_[2]; uint8_t __padding_[3]; uint8_t __size_;" in alt
    assert "void* _Myproxy;" in typedefs.std_string_type("msvc-debug", 1, 8)[1]
    with pytest.raises(ValueError):
        typedefs.std_string_type("borland", 1, 8)
    with pytest.raises(ValueError):
        typedefs.std_string_type("msvc", 3, 8)
    with pytest.raises(ValueError):
        typedefs.counted_string_type(True, 2, 8)
    assert typedefs.counted_string_type(False, 8, 4)[0] == "ANSI_STRING64"
    assert typedefs.delphi_header_type("none") is None
    for detected, layout in (("msvc-debug-sso", "msvc-debug"), ("libstdc++-cow", "libstdc++-cow"),
                             ("libc++-alt-long", "libc++-alt"), ("other", None)):
        assert typedefs.std_layout_of(detected) == layout


# --------------------------------------------------------------------------- storage of the new index fields


def test_annotation_index_new_fields_round_trip():
    index = merge_annotations(AnnotationIndex((1,)), data_vars=[(0x10, "char[0x4]"), (0x20, "UNICODE_STRING")],
                              tags=[0x30, 0x10])
    index = merge_annotations(index, data_vars=[(0x10, "wchar16[0x2]")])  # the later type wins
    index = replace_scan_addresses(index, [5, 1, 5])  # 5 carries no recorded comment: the scan list is a subset
    assert index == AnnotationIndex((1,), (), ((0x10, "wchar16[0x2]"), (0x20, "UNICODE_STRING")), (0x10, 0x30),
                                    (1,))
    assert len(index) == 1 + 2 + 2
    state = State(annotations=index)
    assert load_state(dump_state(state)) == state
    old_document = json.loads(dump_state(State(annotations=AnnotationIndex((7,)))))
    for key in ("data_vars", "tags", "scan"):
        del old_document["annotations"][key]
    assert load_state(json.dumps(old_document)).annotations == AnnotationIndex((7,))  # older databases still load


@pytest.mark.parametrize("annotations", [
    {"data_vars": [[1]]}, {"data_vars": [[1, 2]]}, {"data_vars": [["1", "t"]]}, {"data_vars": [[1, "x" * 300]]},
    {"tags": [-1]}, {"tags": "x"}, {"scan": [1.5]},
])
def test_malformed_new_index_fields(annotations):
    document = json.loads(dump_state(State()))
    document["annotations"].update(annotations)
    with pytest.raises(ParseError):
        load_state(json.dumps(document))


def test_index_cap_counts_every_field(monkeypatch):
    monkeypatch.setattr(storage, "MAX_ANNOTATIONS", 3)
    with pytest.raises(ValueError):
        storage.merge_annotations(AnnotationIndex((1, 2)), data_vars=[(5, "t")], tags=[6])
    document = json.loads(storage.dump_state(State(annotations=AnnotationIndex((1, 2), (), ((3, "t"),), (4,)))))
    with pytest.raises(ParseError, match="more than 3"):
        storage.load_state(json.dumps(document))


# --------------------------------------------------------------------------- length prefixes


def test_u64_and_uleb128_prefixes():
    assert prefixed.parse_u32_prefixed(b"\x02\x00\x00\x00hi", 0) == "hi"
    result = prefixed.read_prefixed(b"\x00\x00\x00\x00\x00\x00\x00\x02hi", 0, 8, byteorder="big")
    assert result.kind == "u64-prefixed" and result.value == "hi"
    assert prefixed.build_prefixed("hi", 8) == b"\x02" + bytes(7) + b"hi"
    raw = prefixed.build_uleb128_prefixed("x" * 300)
    assert raw[:2] == b"\xac\x02"  # 300 = 0b10_0101100
    result = prefixed.read_uleb128_prefixed(raw, 0, base=0x100)
    assert (result.start, result.data_start, result.end, result.detail("prefix_bytes")) == (0x100, 0x102, 0x100 + 302,
                                                                                            2)
    wide = prefixed.build_uleb128_prefixed("wide", encoding="utf-16-le", length_units="code_units", terminator=True)
    assert wide[0] == 4 and prefixed.read_uleb128_prefixed(wide, 0, encoding="utf-16-le", length_units="code_units",
                                                           require_terminator=True).value == "wide"
    assert prefixed.build_uleb128_prefixed("") == b"\x00"
    for bad, message in [(b"\x80\x00ab", "not minimally"), (b"\xff\xff\xff\xff\xff\x01", "longer than 5"),
                         (b"\x85", "outside"), (b"\x05abc", "outside")]:
        with pytest.raises(ParseError, match=message):
            prefixed.read_uleb128_prefixed(bad, 0)
    with pytest.raises(ValueError):
        prefixed.read_prefixed(b"", 0, 3)
