import pytest

from string_recognizers.core.models import KIND_LABELS, RecognizedString, value_or_none
from string_recognizers.core.report import (MARKER, MAX_REPORT_ROWS, DataDefinition, comment_line, data_definitions,
                                            decoded_comment_line, escape_text, format_stack_offset, hex_preview,
                                            is_marker_line, md_escape, merge_comment, recognition_markdown,
                                            results_markdown, results_plaintext, stack_comment_line, stack_markdown,
                                            strip_comment)
from string_recognizers.core.stackstring import StackString
from string_recognizers.core.typefilter import pointer_target_accepted


def make(kind="delphi-unicode", value="Hello", start=0x1000, data_length=10, encoding="utf-16-le", details=()):
    return RecognizedString(kind, value, start, start + 24, start + 12, start + 12, data_length, encoding, details)


def test_model_helpers():
    result = make(details=(("refcount", -1), ("codepage", 1200)))
    assert result.label == "Delphi UnicodeString" and result.size == 24
    assert result.detail("refcount") == -1 and result.detail("missing", "x") == "x"
    assert RecognizedString("custom", "v", 0, 1, 0, 0, 1, "ascii").label == "custom"
    assert set(KIND_LABELS) >= {"bstr", "std-string", "unicode-string"}

    def failing():
        from string_recognizers.core.errors import ParseError

        raise ParseError("no")

    assert value_or_none(failing) is None


@pytest.mark.parametrize("text, expected", [
    ("plain", "plain"),
    ('say "hi"\\now', 'say \\"hi\\"\\\\now'),
    ("tab\tnew\nline\r", "tab\\tnew\\nline\\r"),
    ("\x00\x1b\x7f", "\\x00\\x1b\\x7f"),
    ("​", "\\u200b\\ue000"),
    ("\U000e0001", "\\U000e0001"),
    ("中文 café", "中文 café"),
    ("nbsp ", "nbsp\\xa0"),
])
def test_escape_text(text, expected):
    assert escape_text(text) == expected


def test_escape_text_truncates_without_splitting_escapes():
    assert escape_text("a" * 10, limit=10) == "a" * 10
    assert escape_text("a" * 11, limit=10) == "a" * 7 + "..."
    cut = escape_text("\x00" * 10, limit=12)
    assert cut == "\\x00\\x00..." and len(cut) <= 12
    with pytest.raises(ValueError):
        escape_text("abc", limit=3)
    with pytest.raises(TypeError):
        escape_text(b"abc")  # type: ignore[arg-type]


def test_comment_lines():
    assert comment_line(make(value='quote"d')) == f'{MARKER}Delphi UnicodeString: "quote\\"d"'
    stack = StackString(-0x28, "cmd.exe", "utf-8", 7, 0x401000, False)
    assert stack_comment_line(stack) == f'{MARKER}stack string (stack -0x28): "cmd.exe"'
    decoded = StackString(0x10, "x", "utf-8", 1, 0, True)
    assert stack_comment_line(decoded) == f'{MARKER}decoded stack string (stack +0x10): "x"'
    assert decoded_comment_line("abc", "xor_const 0x5a") == f'{MARKER}decoded (xor_const 0x5a): "abc"'
    assert format_stack_offset(0) == "+0x0" and format_stack_offset(-1) == "-0x1"


def test_merge_and_strip_comments():
    ours = f"{MARKER}BSTR: \"old\""
    assert merge_comment("", ["a"]) == "a"
    assert merge_comment(None, ["a", "a", "b"]) == "a\nb"
    assert merge_comment(f"user note\n{ours}", [f"{MARKER}BSTR: \"new\""]) == f"user note\n{MARKER}BSTR: \"new\""
    assert strip_comment(f"user note\n{ours}") == "user note"
    assert strip_comment(ours) == "" and strip_comment(None) == ""
    assert is_marker_line(ours) and not is_marker_line("user")


def test_md_escape_neutralizes_markup():
    assert md_escape("<script>alert(1)</script>") == "&lt;script&gt;alert(1)&lt;/script&gt;"
    assert md_escape("a|b*c_d`e[f]#g&h\\") == "a\\|b\\*c\\_d\\`e\\[f\\]\\#g&amp;h\\\\"


def test_results_reports():
    results = [make(), make("bstr", "Wide", 0x2000, 8), make("bstr", "pipe|<b>", 0x3000, 16)]
    markdown = results_markdown(results, title="Scan <x>", context=["View: a.exe"])
    assert markdown.startswith("# Scan &lt;x&gt;\n")
    assert "- View: a.exe" in markdown
    assert "| BSTR | 2 |" in markdown and "| Delphi UnicodeString | 1 |" in markdown
    assert "| [`0x100c`](binaryninja://?expr=0x100c) | Delphi UnicodeString | 10 | Hello |" in markdown
    assert "| Address | Kind | Text bytes | Text |" in markdown
    assert "pipe\\|&lt;b&gt;" in markdown
    plain = results_plaintext(results, title="Scan", context=["View: a.exe"])
    assert plain.splitlines()[:4] == ["Scan", "====", "View: a.exe", "3 strings"]
    assert '0x200c  BSTR  "Wide"' in plain
    assert "No strings were recognized." in results_markdown([], title="t")


def test_reports_cap_rows():
    results = [make(start=i * 0x100) for i in range(MAX_REPORT_ROWS + 3)]
    assert "3 more results are not shown." in results_markdown(results, title="t")
    assert "3 more results are not shown." in results_plaintext(results, title="t")


def test_recognition_and_stack_reports():
    result = make("unicode-string", "\\Device", details=(("length", 14), ("buffer", 0x4010), ("flag", True)))
    text = recognition_markdown(0x1000, [result])
    assert "## 1. UNICODE\\_STRING" in text and "- Buffer: 0x4010" in text and "- Length field: 14" in text
    assert "- flag: yes" in text
    assert "- Structure: [`0x1000`](binaryninja://?expr=0x1000), 24 bytes (up to `0x1018`, exclusive)" in text
    assert "No string layout matched." in recognition_markdown(0x1000, [])
    strings = [StackString(-0x30, "abc|", "utf-16-le", 8, 0x401000, False)]
    table = stack_markdown(strings, title="Stack", context=["Function: f"])
    assert "| [`0x401000`](binaryninja://?expr=0x401000) | `-0x30` | utf-16-le | abc\\| |  |" in table
    assert "No stack strings were found." in stack_markdown([], title="Stack")


def test_hex_preview():
    assert hex_preview(b"\x01\x02") == "01 02"
    assert hex_preview(bytes(70), limit=4) == "00 00 00 00 ..."


@pytest.mark.parametrize("result, expected", [
    (make("delphi-ansi", data_length=5), (DataDefinition(0x100C, "char", 6),)),
    (make("delphi-unicode", data_length=10), (DataDefinition(0x100C, "wchar16", 6),)),
    (RecognizedString("delphi-short", "abc", 0x10, 0x14, 0x10, 0x11, 3, "utf-8"),
     (DataDefinition(0x10, "uint8", 1), DataDefinition(0x11, "char", 3))),
    (RecognizedString("delphi-short", "", 0x10, 0x11, 0x10, 0x11, 0, "utf-8"), (DataDefinition(0x10, "uint8", 1),)),
    (RecognizedString("bstr", "ab", 0x20, 0x2A, 0x24, 0x24, 4, "utf-16-le", (("terminated", True),)),
     (DataDefinition(0x20, "uint32", 1), DataDefinition(0x24, "wchar16", 3))),
    (RecognizedString("bstr", "", 0x20, 0x24, 0x24, 0x24, 0, "utf-16-le", (("terminated", False),)),
     (DataDefinition(0x20, "uint32", 1),)),
    (RecognizedString("u16-prefixed", "ab", 0x30, 0x34, 0x30, 0x32, 2, "utf-8", (("terminated", False),)),
     (DataDefinition(0x30, "uint16", 1), DataDefinition(0x32, "char", 2))),
    (RecognizedString("u32-prefixed", "a", 0x30, 0x3C, 0x30, 0x34, 4, "utf-32-le", (("terminated", True),)),
     (DataDefinition(0x30, "uint32", 1), DataDefinition(0x34, "wchar32", 2))),
    (RecognizedString("u8-prefixed", "", 0x30, 0x31, 0x30, 0x31, 0, "utf-16-le"), (DataDefinition(0x30, "uint8", 1),)),
    (RecognizedString("unicode-string", "ab", 0x40, 0x50, 0x40, 0x90, 4, "utf-16-le"),
     (DataDefinition(0x90, "wchar16", 2),)),
    (RecognizedString("ansi-string", "ab", 0x40, 0x50, 0x40, 0x90, 2, "cp1252"), (DataDefinition(0x90, "char", 2),)),
    (RecognizedString("unicode-string", "", 0x40, 0x50, 0x40, 0, 0, "utf-16-le"), ()),
    (RecognizedString("std-string", "ab", 0x40, 0x60, 0x40, 0x90, 2, "utf-8"), ()),
])
def test_data_definitions(result, expected):
    assert data_definitions(result) == expected


@pytest.mark.parametrize("target, width, name, accepted", [
    ("void", 0, None, True), ("wide_char", 2, None, True), ("integer", 1, None, True), ("integer", 2, None, True),
    ("integer", 4, None, False), ("structure", 16, "UNICODE_STRING", True), ("structure", 16, "_STRING", True),
    ("named_reference", 0, " ANSI_STRING ", True), ("structure", 16, "POINT", False), ("structure", 16, None, False),
    ("function", 0, None, False), ("other", 0, None, False),
])
def test_pointer_target_filter(target, width, name, accepted):
    assert pointer_target_accepted(target, width, name) is accepted
