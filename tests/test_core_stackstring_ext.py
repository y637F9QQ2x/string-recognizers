"""Key, word and chained operations, directives, automatic decode detection and overwritten stack buffers."""

import os
import random
import time

import pytest

from string_recognizers.core import stackstring
from string_recognizers.core.errors import ParseError
from string_recognizers.core.stackstring import (DIRECTIVES, KEY_OPCODES, OPCODES, StackWrite, assemble_stack_history,
                                                 compile_opcodes, decode_bytes, encode_bytes, format_opcodes,
                                                 guess_decoding, invert_opcodes, operation_names, parse_opcodes,
                                                 rank_decodings, recover_stack_strings, recover_stack_strings_auto)

# --------------------------------------------------------------------------- new operations


@pytest.mark.parametrize("ops, data, expected", [
    ([("xor_key", (0x12, 0x34))], b"\x12\x34\x12\x35", b"\x00\x00\x00\x01"),
    ([("add_key", (1, 2, 3))], bytes(5), b"\x01\x02\x03\x01\x02"),
    ([("sub_key", (1,))], b"\x00\x05", b"\xff\x04"),
    ([("xor_mul_index", 3)], bytes(4), b"\x00\x03\x06\x09"),
    ([("xor_mul_index", 0x80)], bytes(3), b"\x00\x80\x00"),
    ([("xor16", 0x1234)], b"\x34\x12\x00\x00\x07", b"\x00\x00\x34\x12\x07"),  # odd trailing byte untouched
    ([("add16", 1)], b"\xff\xff\x01\x00", b"\x00\x00\x02\x00"),
    ([("sub16", 1)], b"\x00\x00", b"\xff\xff"),
    ([("chain_xor", 0x10)], b"\x11\x22\x33", b"\x01\x33\x11"),
    ([("running_xor", 0x10)], b"\x11\x22\x33", b"\x01\x23\x10"),
    ([("skip", 2), ("xor_index", 0)], b"\xaa\xbb\x00\x00\x00", b"\xaa\xbb\x00\x01\x02"),
    ([("per_string", 0), ("xor_index", 0)], b"\x00\x00\x00\x00\x00\x00", b"\x00\x00\x00\x00\x00\x00"),
    ([("per_string", 0), ("add_index", 0)], b"\x01\x01\x00\x01\x01", b"\x01\x02\x00\x01\x02"),
    ([("skip", 0)], b"same", b"same"),
    ([("xor_const", 1), ("xor16", 0x0101), ("chain_xor", 0), ("add", 1)], b"\x00\x00", b"\x01\x01"),
])
def test_new_operation_semantics(ops, data, expected):
    assert decode_bytes(ops, data) == expected


def test_key_period_tables_match_the_direct_loop(monkeypatch):
    rng = random.Random(1)
    data = bytes(rng.randrange(256) for _ in range(9000))
    ops = [("xor_key", (1, 2, 3, 4, 5, 6, 7)), ("add_index", 3), ("rol", 1)]
    direct = decode_bytes(ops, data)
    monkeypatch.setattr(stackstring, "DIRECT_LIMIT", 100)
    assert stackstring.decode_bytes(ops, data) == direct  # period lcm(7, 256) = 1792 residue tables
    long_key = [("xor_key", tuple(range(1, 30)))]  # lcm(29, 256) is above the table limit: byte by byte
    assert stackstring.decode_bytes(long_key + [("xor_index", 0)], data) == bytes(
        b ^ (i % 29 + 1) ^ (i & 0xFF) for i, b in enumerate(data))


def test_inverses_of_every_operation():
    rng = random.Random(2)
    plain = bytes(rng.randrange(256) for _ in range(301))
    for ops in ([("xor_key", (9, 8, 7))], [("add_key", (200, 1))], [("sub_key", (3,))], [("xor16", 0xBEEF)],
                [("add16", 0x1234)], [("sub16", 0xFFFF)], [("chain_xor", 5)], [("running_xor", 0)],
                [("xor_mul_index", 7), ("skip", 3)], [("add_key", (1, 2)), ("chain_xor", 1), ("xor16", 3)]):
        assert decode_bytes(ops, encode_bytes(ops, plain)) == plain, ops
    assert invert_opcodes([("add_key", (1,)), ("skip", 2), ("chain_xor", 4)]) == (
        ("running_xor", 4), ("sub_key", (1,)), ("skip", 2))


def test_compile_validates_keys_and_directives():
    assert compile_opcodes([("xor_key", b"ab"), ("XOR_BYTES", [1, 2])]) == (("xor_key", (97, 98)),
                                                                           ("xor_key", (1, 2)))
    for bad, message in [([("xor_key", ())], "1 to 256"), ([("xor_key", (256,))], "0..255"),
                         ([("xor_key", (True,))], "0..255"), ([("xor_key", 5)], "1 to 256"),
                         ([("xor_key", tuple(range(257)))], "1 to 256"), ([("skip", -1)], "outside"),
                         ([("per_string", 1)], "outside"), ([("skip", 1), ("skip", 2)], "given twice"),
                         ([("xor16", 0x10000)], "outside"), ([("frobnicate", 1)], "valid: xor_const")]:
        with pytest.raises(ParseError, match=message):
            compile_opcodes(bad)


# --------------------------------------------------------------------------- text form


@pytest.mark.parametrize("text, expected", [
    ("xor_key 0x12 0x34 0x56", (("xor_key", (0x12, 0x34, 0x56)),)),
    ("xor_key(0x12, 0x34); add 1", (("xor_key", (0x12, 0x34)), ("add", 1))),
    ("xor_key [1, 2,3]", (("xor_key", (1, 2, 3)),)),
    ('xor_key "Key;,!"', (("xor_key", tuple(b"Key;,!")),)),
    ("add_key = 7", (("add_key", (7,)),)),
    ("sub_key 'é'", (("sub_key", (0xE9,)),)),
    ("xor_key '中'", (("xor_key", tuple("中".encode("utf-8"))),)),
    ("xor16 0x1234\nadd16 5, sub16(0xffff)", (("xor16", 0x1234), ("add16", 5), ("sub16", 0xFFFF))),
    ("chain_xor; running_xor 3", (("chain_xor", 0), ("running_xor", 3))),
    ("skip 0x10; per_string; xor_mul_index 3", (("skip", 16), ("per_string", 0), ("xor_mul_index", 3))),
])
def test_parse_new_forms(text, expected):
    assert parse_opcodes(text) == expected
    assert parse_opcodes(format_opcodes(expected)) == expected


@pytest.mark.parametrize("text, message", [
    ("xor_key", "needs an operand"), ("xor_key 0x1234", "0-255"), ('xor_key ""', "empty"),
    ("add 'x'", "takes a number"), ("xor_key [1, 2", "unbalanced"), ("xor_key (1, 2]", "unbalanced"),
    ("xor_key 1 zz", "cannot parse"), ("add=", "cannot parse"), ("add3", "unknown operation 'add3'"),
    ("skip", "needs an operand"), ("xor_key ()", "cannot parse"), ("add#1", "cannot parse"),
    ("12", "cannot parse"),
])
def test_parse_new_errors(text, message):
    with pytest.raises(ParseError, match=message):
        parse_opcodes(text)


def test_unknown_names_list_the_valid_ones():
    with pytest.raises(ParseError) as error:
        parse_opcodes("xr 1")
    for name in ("xor_const", "xor_index", "xor_key", "xor16", "chain_xor", "skip", "per_string"):
        assert name in str(error.value)
    assert set(operation_names()) == set(OPCODES) | KEY_OPCODES | set(DIRECTIVES)
    assert format_opcodes([("xor_key", (1, 255)), ("skip", 0x20), ("xor16", 7)]) == (
        "xor_key 0x01 0xff; skip 0x20; xor16 0x0007")


# --------------------------------------------------------------------------- automatic detection


@pytest.mark.parametrize("plain", [b"cmd.exe /c whoami\x00", b"http://evil.example/payload.bin\x00",
                                   b"GetProcAddress\x00", "wide text here".encode("utf-16-le") + b"\x00\x00",
                                   b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\x00"])
@pytest.mark.parametrize("ops", [[("xor_const", 0x37)], [("xor_const", 0x5A)], [("add", 5)], [("xor_index", 3)],
                                 [("add_index", 9)], [("xor_const", 0x20)], [("xor_const", 0xAA)]])
def test_guess_decoding_finds_single_key_encodings(plain, ops):
    encoded = encode_bytes(ops, plain)
    guess = guess_decoding(encoded)
    assert guess is not None and decode_bytes(guess.ops, encoded) == plain
    assert guess.coverage >= len(plain.rstrip(b"\x00")) - 1 and guess.quality > guess.baseline_quality


def test_guess_decoding_rejects_text_and_noise():
    assert guess_decoding(b"already plain text\x00") is None
    assert guess_decoding(b"") is None and guess_decoding(b"\x00\x00\x00") is None
    rng = random.Random(3)
    false_positives = sum(1 for _ in range(150)
                          if guess_decoding(bytes(rng.randrange(256) for _ in range(rng.randint(8, 96)))))
    assert false_positives == 0


def test_rank_decodings_options_and_samples():
    encoded = encode_bytes([("xor_const", 0x41)], (b"some text here\x00" * 3000))
    ranked = rank_decodings(encoded, limit=2)
    assert ranked[0].ops == (("xor_const", 0x41),) and len(ranked) <= 2
    assert ranked[0].coverage <= stackstring.GUESS_SAMPLE_BYTES  # ranked on a sample
    assert rank_decodings(encode_bytes([("add", 3)], b"abc\x00"), min_length=4) == ()  # too short
    with pytest.raises(ValueError):
        rank_decodings(b"x", limit=0)
    with pytest.raises(ValueError):
        rank_decodings(b"x", min_printable_ratio=2)
    with pytest.raises(TypeError):
        rank_decodings("text")  # type: ignore[arg-type]


# --------------------------------------------------------------------------- overwritten stack buffers


def _writes(offset, text, address):
    data = text + b"\x00"
    return [StackWrite(offset + i, data[i:i + 4], address + i) for i in range(0, len(data), 4)]


def test_reused_buffer_keeps_the_overwritten_string():
    writes = _writes(-0x40, b"first secret", 0x1000) + _writes(-0x40, b"second one", 0x2000)
    final, overwritten = assemble_stack_history(writes)
    assert [b.data for b in final] == [b"second one\x00t\x00"]
    assert [b.data for b in overwritten] == [b"first secret\x00"]
    found = recover_stack_strings(writes)
    assert [(s.value, s.overwritten, s.address) for s in found] == [
        ("second one", False, 0x2000), ("first secret", True, 0x1000)]


def test_identical_overlapping_and_terminator_writes_are_not_versions():
    # clang-style overlapping stores of the same bytes, a terminator written over the last character and a
    # zeroed buffer filled afterwards do not create overwritten versions.
    writes = [StackWrite(-0x20, b"abcdefgh", 1), StackWrite(-0x1B, b"fghijk\x00\x00", 2),
              StackWrite(-0x14, b"\x00", 3), StackWrite(-0x60, bytes(8), 4), StackWrite(-0x60, b"later!\x00\x00", 5)]
    final, overwritten = assemble_stack_history(writes)
    assert overwritten == () and len(final) == 2
    assert [s.value for s in recover_stack_strings(writes)] == ["later!", "abcdefghijk"]


def test_history_cap_and_duplicates(monkeypatch):
    monkeypatch.setattr(stackstring, "MAX_SNAPSHOTS", 2)
    writes = []
    for index, word in enumerate((b"aaaa", b"bbbb", b"cccc", b"dddd", b"aaaa", b"eeee")):
        writes += _writes(-0x10, word, 0x100 * (index + 1))
    _final, overwritten = stackstring.assemble_stack_history(writes)
    assert [b.data for b in overwritten] == [b"aaaa\x00", b"bbbb\x00"]
    found = stackstring.recover_stack_strings(writes)
    assert [(s.value, s.overwritten) for s in found] == [("eeee", False), ("aaaa", True), ("bbbb", True)]
    with pytest.raises(ValueError):
        assemble_stack_history([], max_bytes=0)


def test_recover_stack_strings_auto():
    secret = encode_bytes([("xor_const", 0x5A)], b"VirtualAllocEx\x00")
    plain = b"plain stack text\x00"
    writes = ([StackWrite(-0x80 + i, secret[i:i + 4], 0x1000 + i) for i in range(0, len(secret), 4)]
              + [StackWrite(-0x20 + i, plain[i:i + 4], 0x2000 + i) for i in range(0, len(plain), 4)])
    strings, decodings = recover_stack_strings_auto(writes)
    assert [(s.value, s.decoded) for s in strings] == [("VirtualAllocEx", True), ("plain stack text", False)]
    assert [(d.offset, d.length, d.guess.ops) for d in decodings] == [(-0x80, len(secret),
                                                                       (("xor_const", 0x5A),))]
    reused = _writes(-0x40, encode_bytes([("add", 7)], b"first payload"), 0x10) + _writes(
        -0x40, encode_bytes([("add", 7)], b"second payload"), 0x20)
    strings, decodings = recover_stack_strings_auto(reused)
    assert {(s.value, s.overwritten) for s in strings} >= {("second payload", False), ("first payload", True)}
    assert recover_stack_strings_auto([]) == ((), ())


# --------------------------------------------------------------------------- history: reference, bounds, cancellation


def _reference_history(writes, max_snapshots=stackstring.MAX_SNAPSHOTS):
    """The overwrite history as the plugin computed it before blocks were tracked incrementally (an oracle)."""

    def blob(run, cells):
        return stackstring.StackBlob(run[0], bytes(cells[o][0] for o in run), tuple(cells[o][1] for o in run))

    def run_around(cells, offset):
        lo = hi = offset
        while lo - 1 in cells:
            lo -= 1
        while hi + 1 in cells:
            hi += 1
        return list(range(lo, hi + 1))

    cells, dirty, snapshots, seen = {}, set(), [], set()
    for index, write in enumerate(writes):
        replaced = [write.offset + k for k, value in enumerate(write.data)
                    if cells.get(write.offset + k) is not None and cells[write.offset + k][0] and value
                    and cells[write.offset + k][0] != value]
        if replaced:
            run = run_around(cells, replaced[0])
            if replaced[0] in dirty or not dirty.intersection(run):
                dirty.difference_update(run)
                if len(snapshots) < max_snapshots:
                    version = blob(run, cells)
                    if (version.offset, version.data) not in seen:
                        seen.add((version.offset, version.data))
                        snapshots.append(version)
            dirty.update(replaced)
        for k, value in enumerate(write.data):
            cells[write.offset + k] = (value, index)
    final, run = [], []
    for offset in sorted(cells):
        if run and offset != run[-1] + 1:
            final.append(blob(run, cells))
            run = []
        run.append(offset)
    if run:
        final.append(blob(run, cells))
    return tuple(final), tuple(snapshots)


def test_history_matches_the_reference_on_random_writes():
    rng = random.Random(77)
    alphabet = b"\x00\x00abcXYZ"
    for _ in range(2000):
        writes = []
        for _ in range(rng.randint(0, 40)):
            if writes and rng.random() < 0.3:  # reuse a buffer: write again where an earlier write went
                offset = rng.choice(writes).offset + rng.randint(-2, 2)
            else:
                offset = rng.randrange(-96, 0)
            data = bytes(rng.choice(alphabet) for _ in range(rng.randint(1, 8)))
            writes.append(StackWrite(offset, data, rng.randrange(1 << 20)))
        assert assemble_stack_history(writes) == _reference_history(writes), writes


def test_many_overwrites_of_one_large_block_stay_fast(monkeypatch):
    blobs = []
    real = stackstring._blob

    def counting(run, cells):
        blobs.append(len(run))
        return real(run, cells)

    monkeypatch.setattr(stackstring, "_blob", counting)
    size = 16 * 1024
    writes = []
    for sweep, text in enumerate((b"AAAAAAAA", b"BBBBBBBB", b"CCCCCCCC")):  # a 16 KiB buffer, rewritten twice
        writes += [StackWrite(-size + offset, text, 0x1000 * sweep + offset) for offset in range(0, size, 8)]
    writes = writes[:2048 + 4000]  # 4000 eight-byte overwrites over the block
    started = time.monotonic()
    final, overwritten = assemble_stack_history(writes)
    if os.environ.get("STRING_RECOGNIZERS_PERF"):  # wall-clock budgets are opt-in
        assert time.monotonic() - started < 30.0  # algorithmic guard, not a benchmark
    assert len(final) == 1 and len(final[0].data) == size
    assert [b.data[:8] for b in overwritten] == [b"AAAAAAAA", b"BBBBBBBB"]
    assert len(blobs) == len(overwritten) + len(final)  # one block walk per recorded version, none per write


def test_snapshot_assembly_is_capped(monkeypatch):
    monkeypatch.setattr(stackstring, "_MAX_SNAPSHOT_BUILD_BYTES", 10)
    writes = []
    for index, word in enumerate((b"aaaa", b"bbbb", b"cccc", b"dddd")):
        writes += _writes(-0x10, word, 0x100 * (index + 1))
    _final, overwritten = assemble_stack_history(writes)
    assert [b.data for b in overwritten] == [b"aaaa\x00", b"bbbb\x00"]  # 5 + 5 bytes assembled, then no more


def test_stack_string_recovery_can_be_cancelled_between_blocks():
    texts = [b"first block text\x00", b"second block text\x00", b"third block text\x00"]
    writes = []
    for number, text in enumerate(texts):
        writes += [StackWrite(-0x400 + 0x100 * number + i, text[i:i + 4], 0x1000 * (number + 1) + i)
                   for i in range(0, len(text), 4)]
    full, _decodings = recover_stack_strings_auto(writes, should_cancel=lambda: False)
    assert [s.value for s in full] == ["first block text", "second block text", "third block text"]
    polls = []

    def after_one_block():
        polls.append(1)
        return len(polls) > 1

    strings, _chosen = recover_stack_strings_auto(writes, should_cancel=after_one_block)
    assert [s.value for s in strings] == ["first block text"] and len(polls) == 2  # polled before each block
    assert recover_stack_strings(writes, should_cancel=lambda: True) == ()
    plain = [StackWrite(-0x40 + i, b"abcdefgh\x00"[i:i + 4], 0x10 + i) for i in range(0, 9, 4)]
    assert [s.value for s in recover_stack_strings(plain, should_cancel=lambda: False)] == ["abcdefgh"]


def _direct(ops, data):
    out = bytearray()
    for i, b in enumerate(data):
        for name, k in ops:
            b = stackstring._apply(name, k, b, i)
        out.append(b)
    return bytes(out)


def test_residue_tables_only_when_cheaper_than_the_bytes(monkeypatch):
    rng = random.Random(7)
    ops = [("xor_key", tuple(range(1, 16))), ("xor_index", 1)] + [("add", 1)] * 62  # period lcm(15, 256) = 3840
    data = bytes(rng.randrange(256) for _ in range(65537))
    tables = []
    real_table = stackstring._table
    monkeypatch.setattr(stackstring, "_table", lambda o, i: tables.append(i) or real_table(o, i))
    assert decode_bytes(ops, data) == _direct(ops, data)
    assert len(tables) <= 2  # the fused add run only: 3840 * 256 table entries would exceed the 65537 bytes
    tables.clear()
    small = [("xor_index", 3), ("add", 5), ("rol", 3)]  # period 256: tables pay off above 64 KiB
    big = bytes(rng.randrange(256) for _ in range(70000))
    assert decode_bytes(small, big) == _direct(small, big)
    assert len(tables) == 257  # the fused (add, rol) table and one per residue


def test_index_free_runs_are_fused(monkeypatch):
    ops = [("xor_index", 1), ("xor_key", tuple(range(1, 256)))] + [("add", 1)] * 62
    data = bytes(range(256)) * 4
    expected = _direct(ops, data)
    calls = []
    real_apply = stackstring._apply
    monkeypatch.setattr(stackstring, "_apply", lambda *a: calls.append(a[0]) or real_apply(*a))
    assert decode_bytes(ops, data) == expected
    assert calls.count("add") == 62 * 256  # once per table entry, not once per byte and operation
    assert len(calls) == 62 * 256 + 2 * len(data)


@pytest.mark.parametrize("ops, size", [
    ([("xor_index", 1), ("add", 3)], 200000),  # residue tables
    ([("xor_key", tuple(range(1, 30))), ("xor_index", 0)], 200000),  # byte by byte (period above the limit)
    ([("xor16", 1), ("add", 1)], 1000),  # a word operation
])
def test_decode_bytes_polls_cancellation(ops, size):
    data = bytes(size)
    polls = []

    def cancel():
        polls.append(1)
        return True

    with pytest.raises(stackstring.DecodeCancelled):
        decode_bytes(ops, data, should_cancel=cancel)
    assert polls == [1]
    assert decode_bytes(ops, data, should_cancel=lambda: False) == decode_bytes(ops, data)
