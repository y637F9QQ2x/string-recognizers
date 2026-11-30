import random

import pytest

from string_recognizers.core import stackstring
from string_recognizers.core.errors import ParseError
from string_recognizers.core.stackstring import (OPCODES, StackWrite, assemble_stack_writes, compile_opcodes,
                                                 decode_bytes, encode_bytes, evaluate_decode_loop, extract_strings,
                                                 format_opcodes, invert_opcodes, parse_opcodes, recover_stack_strings,
                                                 split_at_nul)

# --------------------------------------------------------------------------- per-operation known answers


@pytest.mark.parametrize("ops, data, expected", [
    ([("xor_const", 0x5A)], bytes.fromhex("123f363635"), b"Hello"),
    ([("xor_const", 0x00)], b"same", b"same"),
    ([("add", 0x10)], b"\xf8", b"\x08"),
    ([("sub", 0x01)], b"\x00", b"\xff"),
    ([("rol", 3)], b"\x81", b"\x0c"),
    ([("rol", 11)], b"\x81", b"\x0c"),  # counts are taken modulo 8
    ([("rol", 0)], b"\x81", b"\x81"),
    ([("ror", 1)], b"\x01", b"\x80"),
    ([("ror", 4)], b"\xab", b"\xba"),
    ([("not", 0)], b"\x0f\x00", b"\xf0\xff"),
    ([("xor_index", 0)], bytes(4), b"\x00\x01\x02\x03"),
    ([("xor_index", 5)], bytes(3), b"\x05\x06\x07"),
    ([("add_index", 0)], bytes(3), b"\x00\x01\x02"),
    ([("add_index", 0xFE)], bytes(3), b"\xfe\xff\x00"),
    ([("sub_index", 1)], bytes(3), b"\xff\xfe\xfd"),
    ([("xor_const", 0x01), ("add", 1)], b"\x41", b"\x41"),  # applied in order: (0x41 ^ 1) + 1
    ([("add", 1), ("xor_const", 0x01)], b"\x41", b"\x43"),  # (0x41 + 1) ^ 1
    ([], b"untouched", b"untouched"),
])
def test_operation_semantics(ops, data, expected):
    assert evaluate_decode_loop(ops, data) == expected


def test_index_wraps_at_256():
    decoded = evaluate_decode_loop([("xor_index", 0)], bytes(258))
    assert decoded[255] == 0xFF and decoded[256] == 0x00 and decoded[257] == 0x01


def test_classic_single_byte_xor_stack_string():
    key = 0x37
    plain = b"kernel32.dll\x00"
    encoded = bytes(b ^ key for b in plain)
    decoded = evaluate_decode_loop([("xor_const", key)], encoded)
    assert decoded == plain
    assert split_at_nul(decoded) == [(0, b"kernel32.dll")]


def test_evaluate_returns_none_for_bad_operations():
    for bad in ([("xor_const", 256)], [("xor_const", -1)], [("bogus", 1)], [("xor_const",)], [("add", "1")],
                [("add", True)], [(1, 2)], "xor_const 1", None, [("not", 1)], [("xor_const", 1)] * 65):
        assert evaluate_decode_loop(bad, b"abc") is None, bad


def test_evaluate_returns_none_for_oversized_data(monkeypatch):
    monkeypatch.setattr(stackstring, "MAX_DECODE_BYTES", 4)
    assert stackstring.evaluate_decode_loop([("not", 0)], b"abcde") is None
    assert stackstring.evaluate_decode_loop([("not", 0)], b"abcd") == bytes(b ^ 0xFF for b in b"abcd")
    with pytest.raises(TypeError):
        stackstring.evaluate_decode_loop([("not", 0)], "text")  # type: ignore[arg-type]


def test_compile_canonicalizes_aliases_and_case():
    assert compile_opcodes([("XOR", 1), (" rotl ", 2), ("RotR", 3), ["Add", 4]]) == (
        ("xor_const", 1), ("rol", 2), ("ror", 3), ("add", 4))
    with pytest.raises(ParseError, match="unknown"):
        compile_opcodes([("xorr", 1)])
    with pytest.raises(ParseError, match="pair"):
        compile_opcodes([("xor", 1, 2)])
    with pytest.raises(ParseError, match="name must be a str"):
        compile_opcodes([(None, 1)])
    with pytest.raises(ParseError, match="list"):
        compile_opcodes(b"xor")  # type: ignore[arg-type]


def test_table_path_matches_direct_path(monkeypatch):
    rng = random.Random(42)
    data = bytes(rng.randrange(256) for _ in range(5000))
    ops = [("xor_index", 7), ("add", 3), ("rol", 5), ("sub_index", 2), ("not", 0)]
    direct = evaluate_decode_loop(ops, data)
    monkeypatch.setattr(stackstring, "DIRECT_LIMIT", 100)
    assert stackstring.evaluate_decode_loop(ops, data) == direct
    no_index = [("xor_const", 9), ("ror", 2)]
    assert stackstring.evaluate_decode_loop(no_index, data) == bytes(
        stackstring._apply("ror", 2, b ^ 9, 0) for b in data)


def test_encode_is_the_inverse_of_decode():
    rng = random.Random(42)
    names = sorted(OPCODES)
    for _ in range(500):
        ops = []
        for _ in range(rng.randint(0, 6)):
            name = rng.choice(names)
            operand = 0 if name == "not" else rng.randrange(256)
            ops.append((name, operand))
        plain = bytes(rng.randrange(256) for _ in range(rng.randint(0, 300)))
        encoded = encode_bytes(ops, plain)
        assert len(encoded) == len(plain)
        assert decode_bytes(ops, encoded) == plain
        assert evaluate_decode_loop(invert_opcodes(ops), plain) == encoded


def test_invert_opcodes():
    assert invert_opcodes([("add", 1), ("rol", 2), ("xor_index", 3), ("add_index", 4)]) == (
        ("sub_index", 4), ("xor_index", 3), ("ror", 2), ("sub", 1))


# --------------------------------------------------------------------------- text form


@pytest.mark.parametrize("text, expected", [
    ("xor_const 0x5a", (("xor_const", 0x5A),)),
    ("xor 90; add 3", (("xor_const", 90), ("add", 3))),
    ("rol(1), ror=2\nnot", (("rol", 1), ("ror", 2), ("not", 0))),
    ("  XOR_INDEX  ;  ", (("xor_index", 0),)),
    ("xor_index 0x10; add_index; sub_index 0", (("xor_index", 16), ("add_index", 0), ("sub_index", 0))),
    ("add 0X0F", (("add", 15),)),
    ("", ()),
    (";;", ()),
])
def test_parse_opcodes(text, expected):
    assert parse_opcodes(text) == expected


@pytest.mark.parametrize("text, message", [
    ("xor_const", "needs an operand"), ("add", "needs an operand"), ("nope 1", "unknown"),
    ("add (3", "unbalanced"), ("add 3)", "unbalanced"), ("add = (3)", "cannot parse"), ("add -1", "cannot parse"),
    ("add 256", "outside"), ("not 1", "outside"), ("add 0x" + "f" * 40, "too long"), ("add 1 2", "cannot parse"),
    ("x" * 5000, "longer than"), ("; ".join(["not"] * 65), "more than 64"), ("add 3.5", "cannot parse"),
])
def test_parse_opcodes_errors(text, message):
    with pytest.raises(ParseError, match=message):
        parse_opcodes(text)


def test_parse_opcodes_type_error():
    with pytest.raises(TypeError):
        parse_opcodes(b"xor 1")  # type: ignore[arg-type]


def test_format_round_trips():
    rng = random.Random(42)
    names = sorted(OPCODES)
    for _ in range(300):
        ops = tuple((name, 0 if name == "not" else rng.randrange(256))
                    for name in (rng.choice(names) for _ in range(rng.randint(0, 8))))
        assert parse_opcodes(format_opcodes(ops)) == ops
    assert format_opcodes([("xor_const", 0x5A), ("not", 0), ("xor_index", 0), ("add_index", 2)]) == (
        "xor_const 0x5a; not; xor_index; add_index 0x02")


# --------------------------------------------------------------------------- splitting and extraction


def test_split_at_nul():
    assert split_at_nul(b"abc\x00\x00de\x00f") == [(0, b"abc"), (5, b"de"), (8, b"f")]
    assert split_at_nul(b"abc\x00de", min_units=3) == [(0, b"abc")]
    assert split_at_nul(b"") == []
    assert split_at_nul(b"\x00\x00") == []
    wide = "AB".encode("utf-16-le") + b"\x00\x00" + "C".encode("utf-16-le") + b"\x00"
    assert split_at_nul(wide, unit=2) == [(0, b"A\x00B\x00"), (6, b"C\x00")]  # trailing half unit ignored
    assert split_at_nul(b"\x00A\x00\x00", unit=2) == [(0, b"\x00A")]  # 0x4100 is not NUL
    assert split_at_nul("Hi".encode("utf-32-le") + bytes(4), unit=4) == [(0, "Hi".encode("utf-32-le"))]
    with pytest.raises(ValueError):
        split_at_nul(b"abc", unit=3)
    with pytest.raises(ValueError):
        split_at_nul(b"abc", min_units=0)
    with pytest.raises(TypeError):
        split_at_nul(b"abc", unit=True)  # type: ignore[arg-type]


def test_extract_strings_mixed_buffer():
    data = (b"\x01\x02Hello World\x00" + "Wide text".encode("utf-16-le") + b"\x00\x00" + b"\xff\xfe\x00ok\x00"
            + "日本語テキスト".encode("utf-8") + b"\x00")
    found = extract_strings(data)
    values = [(s.value, s.encoding) for s in found]
    assert values == [("Hello World", "utf-8"), ("Wide text", "utf-16-le"), ("日本語テキスト", "utf-8")]
    first = found[0]
    assert (first.offset, first.length) == (2, 11)
    wide = found[1]
    assert data[wide.offset:wide.offset + wide.length].decode("utf-16-le") == "Wide text"


def test_extract_strings_never_reads_ascii_as_utf16():
    found = extract_strings(b"ABCDEFGHIJKL\x00\x00")
    assert [(s.value, s.encoding) for s in found] == [("ABCDEFGHIJKL", "utf-8")]


def test_extract_strings_breaks_runs_at_bad_bytes():
    found = extract_strings(b"good\xffpart\xe2\x82more")
    assert [s.value for s in found] == ["good", "part", "more"]
    assert [s.offset for s in found] == [0, 5, 11]
    surrogate = "abcd".encode("utf-16-le") + b"\x00\xd8" + "efgh".encode("utf-16-le")
    assert [s.value for s in extract_strings(surrogate, encodings=["utf-16-le"])] == ["abcd", "efgh"]
    pair = "ab\U0001F600cd".encode("utf-16-le")
    assert [s.value for s in extract_strings(pair, encodings=["utf-16-le"])] == ["ab\U0001F600cd"]


def test_extract_strings_options():
    assert extract_strings(b"abc\x00") == []
    assert [s.value for s in extract_strings(b"abc\x00", min_length=3)] == ["abc"]
    assert [s.value for s in extract_strings(b"caf\xe9!", encodings=("cp1252",))] == ["café!"]
    assert extract_strings(b"caf\xe9!", encodings=("ascii",)) == []
    assert extract_strings(b"ab\x01cdef\x02gh", min_length=8, min_printable_ratio=0.8) == []
    assert [s.encoding for s in extract_strings("wide!".encode("utf-16-le"), encodings=("utf-16-le", "utf-16le"))] \
        == ["utf-16-le"]
    with pytest.raises(ValueError):
        extract_strings(b"abc", encodings=())
    with pytest.raises(ValueError):
        extract_strings(b"abc", encodings="utf-8")
    with pytest.raises(ValueError):
        extract_strings(b"abc", encodings=("zlib",))
    with pytest.raises(ValueError):
        extract_strings(b"abc", min_printable_ratio=1.5)


# --------------------------------------------------------------------------- stack frames


def test_stack_write_validation():
    write = StackWrite(-0x28, bytearray(b"ab"), 0x401000)
    assert write.data == b"ab" and isinstance(write.data, bytes)
    assert StackWrite.from_int(-8, 4, 0x6C6C6548) == StackWrite(-8, b"Hell", 0)
    assert StackWrite.from_int(0, 2, -1).data == b"\xff\xff"
    assert StackWrite.from_int(0, 2, 0x4142, byteorder="big").data == b"AB"
    for args, error in [((0, b""), ValueError), ((0, b"x" * 65), ValueError), ((0, "ab"), TypeError),
                        ((0.5, b"a"), TypeError), ((0, b"a", -1), ValueError), ((2 ** 63, b"a"), ValueError)]:
        with pytest.raises(error):
            StackWrite(*args)
    with pytest.raises(ValueError):
        StackWrite.from_int(0, 0, 1)
    with pytest.raises(ValueError):
        StackWrite.from_int(0, 4, 1, byteorder="native")
    with pytest.raises(TypeError):
        StackWrite.from_int(0, 4, 1.0)  # type: ignore[arg-type]


def test_assemble_overlaps_gaps_and_sources():
    writes = [StackWrite(-0x20, b"AAAA", 0x10), StackWrite(-0x1E, b"bb", 0x14), StackWrite(-0x10, b"zz", 0x18),
              StackWrite(-0x21, b"<", 0x1C)]
    blobs = assemble_stack_writes(writes)
    assert [(b.offset, b.data) for b in blobs] == [(-0x21, b"<AAbb"), (-0x10, b"zz")]
    assert blobs[0].sources == (3, 0, 0, 1, 1)
    assert assemble_stack_writes([]) == ()


def test_assemble_caps(monkeypatch):
    with pytest.raises(ParseError, match="more than 8 bytes"):
        assemble_stack_writes([StackWrite(0, b"x" * 9)], max_bytes=8)
    with pytest.raises(ValueError):
        assemble_stack_writes([], max_bytes=0)
    monkeypatch.setattr(stackstring, "MAX_WRITES", 3)
    with pytest.raises(ParseError, match="more than 3 stack writes"):
        stackstring.assemble_stack_writes([StackWrite(i, b"x") for i in range(4)])
    with pytest.raises(TypeError):
        stackstring.assemble_stack_writes([(0, b"x")])  # type: ignore[list-item]


def test_recover_msvc_style_stack_string():
    # mov dword ptr [rsp+20h], 6C6C6548h ; mov word ptr [rsp+24h], 6Fh
    writes = [StackWrite.from_int(-0x28, 4, 0x6C6C6548, 0x140001000),
              StackWrite.from_int(-0x24, 2, 0x006F, 0x140001008)]
    [item] = recover_stack_strings(writes)
    assert (item.value, item.offset, item.address, item.encoding, item.decoded) == (
        "Hello", -0x28, 0x140001000, "utf-8", False)


def test_recover_reports_the_earliest_writing_instruction():
    text = b"cmd.exe\x00"
    writes = [StackWrite(-0x40 + i, bytes([b]), 0x1000 + 4 * (len(text) - i)) for i, b in reversed(
        list(enumerate(text)))]
    [item] = recover_stack_strings(writes)
    # Bytes are written last-to-first; the terminator (index 7) is outside the string, so the earliest
    # instruction that writes one of its bytes is the one storing byte 6 at 0x1008.
    assert item.value == "cmd.exe" and item.address == 0x1008


def test_recover_wide_and_multiple_strings():
    wide = "ntdll.dll".encode("utf-16-le") + b"\x00\x00"
    writes = [StackWrite(-0x80 + i, wide[i:i + 4], 0x2000 + i) for i in range(0, len(wide), 4)]
    writes += [StackWrite(-0x20, b"Open\x00Save\x00", 0x3000)]
    found = recover_stack_strings(writes)
    assert [(s.value, s.encoding, s.offset) for s in found] == [
        ("ntdll.dll", "utf-16-le", -0x80), ("Open", "utf-8", -0x20), ("Save", "utf-8", -0x1B)]


def test_recover_with_decode_operations():
    plain = b"VirtualAlloc\x00"
    ops = [("xor_index", 0x11), ("add", 7)]
    encoded = encode_bytes(ops, plain)
    writes = [StackWrite(-0x30 + i, encoded[i:i + 4], 0x4000 + i) for i in range(0, len(encoded), 4)]
    assert all(s.value != "VirtualAlloc" for s in recover_stack_strings(writes, min_length=1))
    [item] = recover_stack_strings(writes, opcodes=ops)
    assert item.value == "VirtualAlloc" and item.decoded and item.address == 0x4000
    with pytest.raises(ParseError):
        recover_stack_strings(writes, opcodes=[("bogus", 1)])
    assert recover_stack_strings([]) == ()
