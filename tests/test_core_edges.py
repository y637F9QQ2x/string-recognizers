"""Edge cases of the new scanner, PE and history code paths."""

import struct

from _fixtures import Image
from _pe import pe_image, string_table_block
from string_recognizers.core import pe, prefixed, scanner, stackstring
from string_recognizers.core.delphi import build_fpc_string, build_short_string, build_unicode_string
from string_recognizers.core.reader import MAX_ADDRESS, FlatMemory
from string_recognizers.core.scanner import ScanConfig, recognize_pointer, scan
from string_recognizers.core.stackstring import StackWrite
from string_recognizers.core.stdstring import build_std_string

BASE = 0x400000
ONLY = dict(delphi=False, windows_structs=False)


def test_free_pascal_candidates_that_fail():
    junk = b"\x00" * 8 + b"\xff" * 8 + struct.pack("<q", 3) + b"ab"  # length runs past the end
    assert scan(junk, config=ScanConfig(fpc=True)).results == ()
    control, _ = build_fpc_string("\x01\x02\x03\x04\x05")  # valid layout, not text
    assert scan(b"\x00" * 8 + control, config=ScanConfig(fpc=True, min_length=1)).results == ()


def test_heap_candidates_that_are_not_text():
    blob, _ = build_unicode_string("\x01\x02\x03\x04", refcount=1)
    assert scan(b"\x00" * 4 + blob, config=ScanConfig(delphi_heap=True, delphi=False)).results == ()


def test_rtti_edge_cases():
    p = 4
    image = Image(BASE, 0x400)
    # A self pointer in the last slot: the VMT fields lie past the end of memory.
    image.put(BASE + 0x3FC, struct.pack("<I", BASE + 0x3FC + 88))
    # A VMT whose class name pointer is NULL, one whose name is empty, one with invalid UTF-8, one with a
    # name that is not plausible text, and one whose type information names an invalid ShortString.
    for slot, name_ptr in ((0x40, 0), (0x80, BASE + 0x300), (0xC0, BASE + 0x310), (0x100, BASE + 0x320),
                           (0x140, BASE + 0x330)):
        vmt = BASE + slot + 88
        image.put(BASE + slot, struct.pack("<I", vmt)).put(vmt - 56, struct.pack("<I", name_ptr))
    image.put(BASE + 0x300, b"\x00")
    image.put(BASE + 0x310, b"\x02\xff\xfe")
    image.put(BASE + 0x320, build_short_string("_"))
    image.put(BASE + 0x330, build_short_string("TGood"))
    image.put(BASE + 0x140 + 88 - 72, struct.pack("<I", BASE + 0x340))
    image.put(BASE + 0x340, b"\x07\x02\xff\xfe")  # tkClass with an invalid name
    found = scan(image.bytes(), base=BASE, config=ScanConfig(ptrsize=p, delphi_rtti=True, **ONLY)).results
    assert [r.value for r in found] == ["TGood"]
    assert scan(b"\x00" * 3, config=ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY)).results == ()
    fpc = Image(BASE, 0x40)
    fpc.put(BASE, struct.pack("<qqQQ", 0x40, -0x40, 0, 0))  # Free Pascal VMT without a class name
    assert scan(fpc.bytes(), base=BASE, config=ScanConfig(delphi_rtti=True, fpc=True, **ONLY)).results == ()


def test_chain_cap(monkeypatch):
    data = b"\x00" + b"\x04abcd" * 10
    monkeypatch.setattr(scanner, "_MAX_CHAIN", 4)
    found = scanner.scan(data, config=ScanConfig(prefixed_chains=True, **ONLY)).results
    # The cap splits the chain, but every entry is still reported (the walk goes on where the cap stopped it).
    assert [r.start for r in found] == [1 + 5 * n for n in range(10)]


def test_std_layout_candidates_that_are_not_text():
    obj, _ = build_std_string("\x01\x02\x03\x04\x05", "x64", "msvc", address=0x1000)
    assert scan(obj, base=0x1000, config=ScanConfig(std_strings=True, min_length=1, **ONLY)).results == ()


def test_pointer_free_pascal_variants_that_fail():
    unicode_header = struct.pack("<HHIqq", 1200, 2, 0, -1, 2) + b"\x00\xd8\x00\xd8\x00\x00"  # lone surrogates
    assert recognize_pointer(FlatMemory(unicode_header, base=0), 24, config=ScanConfig(fpc=True)) is None
    bad_cp = struct.pack("<HHIqq", 4242, 1, 0, -1, 2) + b"\x01\x02\x00"  # neither header form gives text
    assert recognize_pointer(FlatMemory(bad_cp, base=0), 24, config=ScanConfig(fpc=True)) is None
    legacy_ok = struct.pack("<HHIqq", 4242, 1, 0, -1, 2) + b"ab\x00"  # not a 2.7+ header, but a pre-2.7 one
    assert recognize_pointer(FlatMemory(legacy_ok, base=0), 24,
                             config=ScanConfig(fpc=True)).detail("header") == "fpc64-legacy"


def test_pointer_counted_falls_back_to_ansi():
    image = Image(0x1000, 0x80)
    image.put(0x1000, struct.pack("<HHIQ", 4, 4, 0, 0x1040)).put(0x1040, "\x01\x02".encode("utf-16-le"))
    # UTF-16 control characters (implausible); the ANSI reading then contains NULs: nothing.
    assert recognize_pointer(FlatMemory(image.bytes(), base=0x1000), 0x1000, config=ScanConfig(min_length=1)) is None


def test_pe_addresses_past_the_address_space():
    image = pe_image([(6, 1, 0x0409, string_table_block(["text"]), 0)])
    struct.pack_into("<I", image, 0x98 + 96 + 16, 0xFFFFF000)
    base = MAX_ADDRESS - 0x3FFF
    assert pe.read_resources(FlatMemory(bytes(image), base), base) == []


def test_short_string_tables_end_early():
    block = string_table_block(["only", "two"])[:2 + 8 + 2 + 6]  # the other 14 entries are missing
    image = pe_image([(6, 1, 0x0409, block, 0)])
    assert [s.value for s in pe.string_table_strings(FlatMemory(bytes(image), BASE), BASE)] == ["only", "two"]


def test_rtti_name_past_the_end_of_memory():
    image = Image(BASE, 0x200)
    vmt = BASE + 0x40 + 88
    image.put(BASE + 0x40, struct.pack("<I", vmt)).put(vmt - 56, struct.pack("<I", BASE + 0x1FF))
    image.put(BASE + 0x1FF, b"\x05")  # a length byte whose characters are not there
    assert scan(image.bytes(), base=BASE, config=ScanConfig(ptrsize=4, delphi_rtti=True, **ONLY)).results == ()


def test_repeated_versions_are_kept_once():
    writes = [StackWrite(0, b"aaaa", 1), StackWrite(0, b"bbbb", 2), StackWrite(0, b"aaaa", 3),
              StackWrite(0, b"bbbb", 4), StackWrite(0, b"cccc", 5)]
    _final, overwritten = stackstring.assemble_stack_history(writes)
    assert [b.data for b in overwritten] == [b"aaaa", b"bbbb"]


def test_history_cap_reached(monkeypatch):
    monkeypatch.setattr(stackstring, "MAX_SNAPSHOTS", 1)
    writes = [StackWrite(0, b"aaaa", 1), StackWrite(0, b"bbbb", 2), StackWrite(0, b"cccc", 3)]
    final, overwritten = stackstring.assemble_stack_history(writes)
    assert [b.data for b in overwritten] == [b"aaaa"] and final[0].data == b"cccc"


def test_fpc_vmt_on_big_endian_targets():
    for p, word in ((8, "q"), (4, "i")):
        for order, endian in (("little", "<"), ("big", ">")):
            image = Image(BASE, 0x100)
            vmt = struct.pack(f"{endian}{word}{word}{word.upper()}{word.upper()}", 0x40, -0x40, 0, BASE + 0x80)
            image.put(BASE + 0x10, vmt).put(BASE + 0x80, build_short_string("TMyFancyClass"))
            config = ScanConfig(ptrsize=p, delphi_rtti=True, fpc=True, byteorder=order, **ONLY)
            found = scan(image.bytes(), base=BASE, config=config).results
            assert [r.value for r in found] == ["TMyFancyClass"], (p, order)


def _counting_plausibility(monkeypatch):
    calls = []
    real = scanner.is_plausible_text

    def counted(text, **kwargs):
        calls.append(len(text))
        return real(text, **kwargs)

    monkeypatch.setattr(scanner, "is_plausible_text", counted)
    return calls


def test_chain_pass_stops_at_its_budget_for_rejected_text(monkeypatch):
    # Every 12 bytes a 16-bit count of 0x7FFF units precedes a short printable UTF-16 run: each run starts a
    # 64 KiB entry whose text decodes cleanly but is not plausible, and no chain ever forms.
    block = b"\xff\x7f" + b"A\x00" * 4 + b"\x01\x00"
    data = block * (0x20000 // len(block))
    monkeypatch.setattr(scanner, "MAX_SCAN_REJECTED_BYTES", 1 << 20)
    monkeypatch.setattr(scanner, "_REJECTED_FACTOR", 1)
    calls = _counting_plausibility(monkeypatch)
    outcome = scan(data, config=ScanConfig(prefixed_chains=True, **ONLY))
    assert outcome.results == () and outcome.work_limited and outcome.truncated
    assert not outcome.capped and not outcome.follow_limited
    assert sum(calls) <= (1 << 20) // 2 + 0x8000  # about 1 MiB of UTF-16 text judged, not 5000 entries of it


def test_bstr_pass_stops_at_its_budget_for_rejected_text(monkeypatch):
    fast = struct.pack("<I", 8) + "!!!!".encode("utf-16-le") + b"\x00\x00"  # Latin-1 run without a letter
    aligned = struct.pack("<I", 8) + b"\x01\x00\x02\x00\x01\x00\x02\x00\x00\x00\x00\x00"  # control characters
    monkeypatch.setattr(scanner, "MAX_SCAN_REJECTED_BYTES", 64)
    monkeypatch.setattr(scanner, "_REJECTED_FACTOR", 0)
    config = ScanConfig(bstr=True, **ONLY)
    for blob in (fast, aligned):
        outcome = scan(blob * 64, config=config)
        assert outcome.results == () and outcome.work_limited and outcome.truncated
    monkeypatch.setattr(scanner, "MAX_SCAN_REJECTED_BYTES", 1 << 20)
    assert not scan(fast * 64, config=config).work_limited


def test_rejected_text_budget_polls_cancellation(monkeypatch):
    block = b"\xff\x7f" + b"A\x00" * 4 + b"\x01\x00"
    data = block * (0x20000 // len(block))
    monkeypatch.setattr(scanner, "_CANCEL_EVERY", 1 << 30)  # only the budget polls
    polls = []

    def cancel():
        polls.append(1)
        return len(polls) > 1

    outcome = scan(data, config=ScanConfig(prefixed_chains=True, **ONLY), should_cancel=cancel)
    assert outcome.cancelled and not outcome.work_limited and len(polls) == 2


def test_chains_are_still_found_with_the_budget():
    data = b"\x00" + b"\x05Alpha\x04Beta\x05Gamma\x05Delta" + b"\x00" * 8
    found = scan(data, config=ScanConfig(prefixed_chains=True, **ONLY))
    assert [r.value for r in found.results] == ["Alpha", "Beta", "Gamma", "Delta"] and not found.work_limited


# --------------------------------------------------------------------------- probes of long texts


def _whole_reads(monkeypatch):
    """Offsets of every BSTR bstr._read is asked to read (and decode) whole."""
    calls = []
    real = scanner.bstr._read

    def counted(reader, offset, *args):
        calls.append(offset)
        return real(reader, offset, *args)

    monkeypatch.setattr(scanner.bstr, "_read", counted)
    return calls


def _counted_decodes(monkeypatch):
    """(encoding, byte count) of every UNICODE_STRING / ANSI_STRING text decoded whole."""
    calls = []
    real = scanner.winstructs.decode

    def counted(raw, encoding, what="string"):
        calls.append((encoding, len(raw)))
        return real(raw, encoding, what)

    monkeypatch.setattr(scanner.winstructs, "decode", counted)
    return calls


def test_bstr_texts_with_a_nul_in_their_first_bytes_are_not_read_whole(monkeypatch):
    # Every 16 bytes: a length of 0xFFF8 (aligned, so the structural pass checks it), a run of four UTF-16
    # letters (so the fast path checks it too), then zeros, where the length's terminator lands.  Each text
    # has a NUL eight bytes in, so reading 64 KiB of it would only find that out again.
    block = struct.pack("<I", 0xFFF8) + "ABCD".encode("utf-16-le") + bytes(4)
    data = block * 0x2000
    assert data[16 + 4 + 0xFFF8:16 + 4 + 0xFFFA] == b"\x00\x00"
    calls = _whole_reads(monkeypatch)
    outcome = scan(data, base=0x10000, config=ScanConfig(bstr=True, **ONLY))
    assert outcome.results == () and not outcome.truncated
    assert calls == []


def test_bstr_texts_rejected_past_the_probe_count_against_the_budget(monkeypatch):
    # Every 128 bytes a length whose terminator is the next length's high half: 124 bytes of clean UTF-16
    # pass the probe, and the whole 64 KiB text is read before its first embedded NUL rejects it.
    block = struct.pack("<I", 65406) + ("A" * 62).encode("utf-16-le")
    data = block * 0x400
    config = ScanConfig(bstr=True, **ONLY)
    assert scan(data, base=0x10000, config=config).results == ()
    assert not scan(data, base=0x10000, config=config).work_limited
    monkeypatch.setattr(scanner, "MAX_SCAN_REJECTED_BYTES", 1 << 18)
    monkeypatch.setattr(scanner, "_REJECTED_FACTOR", 0)
    calls = _whole_reads(monkeypatch)
    outcome = scan(data, base=0x10000, config=config)
    assert outcome.results == () and outcome.work_limited and outcome.truncated
    assert len(calls) == 5  # four texts of 65406 bytes fit the 256 KiB budget, the fifth exceeds it


def test_counted_buffers_with_a_nul_in_their_first_bytes_are_not_decoded_whole(monkeypatch):
    # {Length = MaximumLength = 0xFFFE, Buffer = &self + k}: every Buffer differs (no verdict is reused) and
    # Length == MaximumLength (no terminator is checked first), but each text holds a NUL in its first bytes.
    base = 0x10000000
    data = b"".join(struct.pack("<HHIQ", 0xFFFE, 0xFFFE, 0, base + off) for off in range(0, 0x20000, 16))
    calls = _counted_decodes(monkeypatch)
    outcome = scan(data, base=base, config=ScanConfig(delphi=False))
    assert outcome.results == () and not outcome.truncated
    assert calls == []


def test_counted_buffers_rejected_past_the_probe_count_against_the_budget(monkeypatch):
    # Buffers into a region whose UTF-16 text has a NUL 200 bytes in: each passes the probe and is decoded whole
    # before it is rejected (the ANSI probe then sees the NUL of "A\x00" at once).  None of it was judged, so the
    # budget for reads behind pointers is untouched, but the one for rejected text is used up.
    base = 0x10000000
    count = 0x400
    region = (("A" * 100).encode("utf-16-le") + b"\x00\x00") * 400
    headers = b"".join(struct.pack("<HHIQ", 0x8000, 0x8000, 0, base + 16 * count + 2 * i) for i in range(count))
    data = headers + region
    config = ScanConfig(delphi=False)
    clean = scan(data, base=base, config=config)
    assert clean.results == () and not clean.truncated
    monkeypatch.setattr(scanner, "MAX_SCAN_REJECTED_BYTES", 1 << 20)
    monkeypatch.setattr(scanner, "_REJECTED_FACTOR", 0)
    calls = _counted_decodes(monkeypatch)
    outcome = scan(data, base=base, config=config)
    assert outcome.results == () and outcome.work_limited and outcome.truncated and not outcome.follow_limited
    # 32 texts of 32 KiB fit the 1 MiB budget, the 33rd exceeds it; no ANSI text is decoded whole.
    assert calls == [("utf-16-le", 0x8000)] * ((1 << 20) // 0x8000 + 1)


def _probe_fixture(rng, base, size):
    """Long and short BSTRs and UNICODE_STRING / ANSI_STRING structures, valid or rejected before or after the
    first 64 bytes of their text, then a few random byte flips."""
    image = Image(base, size)
    clean = "The quick brown fox jumps over the lazy dog, again and again. "
    texts = [clean, clean[:20], clean[:40] + "\x00" + clean[:30], "\x00" + clean, clean[:50] + "\ud800" + clean,
             "\ud800" + clean, clean[:70] + "\x81" + clean, "\x81" + clean, "Grüße aus Köln, " * 6]
    pos = base + 0x10
    slot = base + size // 2
    for text in texts:
        raw = text.encode("utf-16-le", "surrogatepass")
        image.put(pos, struct.pack("<I", len(raw)) + raw + b"\x00\x00")
        pos += (len(raw) + 13) & ~3
        image.put(slot, struct.pack("<HHIQ", len(raw), len(raw) + 2, 0, pos)).put(pos, raw + b"\x00\x00")
        pos += (len(raw) + 9) & ~7
        slot += 16
        try:
            ansi = text.encode("cp1252")
        except UnicodeEncodeError:
            ansi = text.encode("latin-1", "replace")  # 0x81 is not defined in cp1252
        image.put(slot, struct.pack("<HHIQ", len(ansi), len(ansi) + 1, 0, pos)).put(pos, ansi + b"\x00")
        pos += (len(ansi) + 8) & ~7
        slot += 16
    data = image.data
    for _ in range(rng.randrange(8)):
        data[rng.randrange(size)] ^= 1 << rng.randrange(8)
    return bytes(data)


def test_probes_never_change_what_a_scan_finds(monkeypatch):
    import random

    base = 0x500000
    configs = [ScanConfig(bstr=True, delphi=False, min_length=2),
               ScanConfig(bstr=True, delphi=False, relaxed_counted=True, ansi_encoding="utf-8"),
               ScanConfig(bstr=True, delphi=False, ansi_encoding="cp932", max_string_bytes=1 << 17)]
    found = 0
    for seed in range(120):
        data = _probe_fixture(random.Random(seed), base, 0x2000)
        for config in configs:
            monkeypatch.setattr(scanner, "_PROBE_BYTES", scanner.MAX_SCAN_REJECTED_BYTES)  # no probes
            whole = scan(data, base=base, config=config)
            monkeypatch.undo()
            probed = scan(data, base=base, config=config)
            assert probed == whole, (seed, config)
            found += len(probed.results)
    assert found > 120 * 6


# --------------------------------------------------------------------------- reads behind UNICODE_STRING buffers


class _CountingMemory:
    """A :class:`FlatMemory` that records the byte count of every read it is asked for and returns."""

    def __init__(self, data, base, broken=False):
        self.flat = FlatMemory(data, base)
        self.broken = broken
        self.asked = []
        self.returned = 0

    def read(self, address, length):
        self.asked.append(length)
        raw = self.flat.read(address, length)
        self.returned += len(raw)
        return None if self.broken else raw


def _self_pointing_headers(base, count, ptrsize):
    """``count`` structures {Length = MaximumLength = 0xFFFE, Buffer = &self + k}: every Buffer differs (no verdict
    is reused), Length == MaximumLength (no terminator is read first) and each text holds a NUL in its first
    bytes, so none is plausible."""
    if ptrsize == 8:
        return b"".join(struct.pack("<HHIQ", 0xFFFE, 0xFFFE, 0, base + 16 * i) for i in range(count))
    return b"".join(struct.pack("<HHI", 0xFFFE, 0xFFFE, base + 8 * i) for i in range(count))


def test_counted_headers_rejected_from_their_first_bytes_cost_only_small_probe_reads():
    # Before the probe was read first, every structure read the whole 64 KiB its Length claims, once as UTF-16
    # and once as ANSI text, and only then looked at its first bytes: about 2 GiB read for these 128 KiB.
    base = 0x10000000
    count = 0x2000
    for ptrsize in (8, 4):
        data = _self_pointing_headers(base, count, ptrsize)
        memory = _CountingMemory(data, base)
        outcome = scan(data, base=base, memory=memory, config=ScanConfig(delphi=False, ptrsize=ptrsize))
        assert outcome.results == () and not outcome.truncated, ptrsize
        assert max(memory.asked) <= scanner._PROBE_BYTES, ptrsize
        # Every aligned position is a candidate (the Buffer fields too): at most one probe per kind and one 1- or
        # 2-byte terminator read each.
        positions = len(data) // ptrsize
        assert len(memory.asked) <= 3 * positions, ptrsize
        assert memory.returned <= (2 * scanner._PROBE_BYTES + 2) * positions, ptrsize


def test_counted_texts_whose_first_bytes_are_unreadable_are_not_read_whole():
    # A long Length whose Buffer starts fewer than _PROBE_BYTES bytes before the end of what is mapped: the probe
    # comes back short, so the whole text is not readable either and is not asked for.
    base = 0x10000000
    tail = "Hi there".encode("utf-16-le")
    data = struct.pack("<HHIQ", 0x200, 0x200, 0, base + 16) + tail
    memory = _CountingMemory(data, base)
    assert scan(data, base=base, memory=memory, config=ScanConfig(delphi=False)).results == ()
    assert memory.asked and max(memory.asked) <= scanner._PROBE_BYTES
    broken = _CountingMemory(data, base, broken=True)  # returns no bytes at all
    assert scan(data, base=base, memory=broken, config=ScanConfig(delphi=False)).results == ()
    assert broken.asked and max(broken.asked) <= scanner._PROBE_BYTES
    short = struct.pack("<HHIQ", len(tail), len(tail), 0, base + 16) + tail  # no probe: read whole at once
    broken = _CountingMemory(short, base, broken=True)
    assert scan(short, base=base, memory=broken, config=ScanConfig(delphi=False)).results == ()
    assert len(tail) in broken.asked
    # Clean first bytes, but the last byte of the text is past the end: only the two probes are read.
    tail = ("Hi there, " * 8).encode("utf-16-le")
    data = struct.pack("<HHIQ", 0x200, 0x200, 0, base + 16) + tail
    memory = _CountingMemory(data, base)
    assert scan(data, base=base, memory=memory, config=ScanConfig(delphi=False)).results == ()
    assert memory.asked and max(memory.asked) <= scanner._PROBE_BYTES and 1 in memory.asked


class _HoleMemory(_CountingMemory):
    """Unreadable from ``hole`` to ``hole + 16``, readable on both sides."""

    def __init__(self, data, base, hole):
        super().__init__(data, base)
        self.hole = hole

    def read(self, address, length):
        if address <= self.hole < address + length:
            length = self.hole - address
        elif self.hole < address < self.hole + 16:
            length = 0
        return super().read(address, length)


def test_counted_texts_read_short_inside_count_against_the_rejected_text_budget(monkeypatch):
    # Clean first bytes and a readable last byte, but a hole inside: the whole read stops short there.  Nothing is
    # judged, so it costs the rejected-text budget (here a tiny one), not the budget for followed bytes.
    base = 0x10000000
    text = ("Hi there, " * 40).encode("utf-16-le")
    headers = b"".join(struct.pack("<HHIQ", len(text), len(text), 0, base + 0x100) for _ in range(4))
    data = headers + bytes(0x100 - len(headers)) + text
    memory = _HoleMemory(data, base, base + 0x100 + 0x200)
    clean = scan(data, base=base, memory=memory, config=ScanConfig(delphi=False))
    assert clean.results == () and not clean.truncated
    assert 0x200 in memory.asked or len(text) in memory.asked
    monkeypatch.setattr(scanner, "MAX_SCAN_REJECTED_BYTES", 0x100)
    monkeypatch.setattr(scanner, "_REJECTED_FACTOR", 0)
    limited = scan(data, base=base, memory=_HoleMemory(data, base, base + 0x100 + 0x200),
                   config=ScanConfig(delphi=False))
    assert limited.results == () and limited.work_limited and not limited.follow_limited


def test_long_valid_counted_texts_are_still_read_whole_after_their_probe():
    base = 0x10000000
    text = "The quick brown fox jumps over the lazy dog. " * 4
    raw = text.encode("utf-16-le")
    data = struct.pack("<HHIQ", len(raw), len(raw) + 2, 0, base + 16) + raw + b"\x00\x00"
    memory = _CountingMemory(data, base)
    outcome = scan(data, base=base, memory=memory, config=ScanConfig(delphi=False))
    assert [r.value for r in outcome.results] == [text] and not outcome.truncated
    assert len(raw) in memory.asked and scanner._PROBE_BYTES in memory.asked
    assert scan(data, base=base, config=ScanConfig(delphi=False)) == outcome


# --------------------------------------------------------------------------- rejected-text budgets (A1, A2)


def _tiny_rejected_budget(monkeypatch):
    monkeypatch.setattr(scanner, "MAX_SCAN_REJECTED_BYTES", 1 << 20)
    monkeypatch.setattr(scanner, "_REJECTED_FACTOR", 1)


def test_chain_pass_charges_text_its_parser_rejects(monkeypatch):
    # Every 84 bytes a 16-bit count of 0x7FFF units precedes 40 printable UTF-16 units and a NUL: each run starts
    # a 64 KiB entry whose first bytes are clean but which holds that NUL, so the parser decodes it whole and
    # raises.  That work counts against the pass's rejected-text budget.
    block = b"\xff\x7f" + "A".encode("utf-16-le") * 40 + b"\x00\x00"
    data = block * 1024
    _tiny_rejected_budget(monkeypatch)
    outcome = scan(data, config=ScanConfig(prefixed_chains=True, **ONLY))
    assert outcome.results == () and outcome.work_limited and outcome.truncated
    assert not outcome.capped and not outcome.follow_limited


def test_chain_texts_with_a_nul_in_their_first_bytes_are_not_decoded_whole(monkeypatch):
    block = b"\xff\x7f" + "A".encode("utf-16-le") * 8 + b"\x00\x00" + bytes(64)
    data = block * 1024
    calls = []
    real = scanner.prefixed._read

    def counted(reader, pos, *args):
        calls.append(pos)
        return real(reader, pos, *args)

    monkeypatch.setattr(scanner.prefixed, "_read", counted)
    _tiny_rejected_budget(monkeypatch)
    outcome = scan(data, config=ScanConfig(prefixed_chains=True, **ONLY))
    assert outcome.results == () and not outcome.truncated
    # No 64 KiB entry that fits the data was read (the last ones end past it and are rejected by their length).
    assert not [pos for pos in calls if pos % len(block) == 0 and pos + 2 + 0xFFFE <= len(data)]


def _msvc_heap_objects(base, text, count):
    """``count`` MSVC std::string objects (64-bit) after the NUL-terminated heap ``text`` they all point at."""
    heap = text + b"\x00"
    heap += bytes(-len(heap) % 8)
    obj = struct.pack("<QQQQ", base, 0, len(text), len(text))
    return heap + obj * count


class _AskedMemory(FlatMemory):
    def __init__(self, data, base):
        super().__init__(data, base)
        self.asked = []

    def read(self, address, length):
        self.asked.append(length)
        return super().read(address, length)


def test_std_pass_stops_at_its_budget_for_rejected_heap_text(monkeypatch):
    # Many objects point at one 64 KiB buffer that is NUL-terminated at their size and has clean first bytes but
    # an embedded NUL: each is read and decoded whole and rejected, which used to cost no budget at all.
    base = 0x10000
    text = b"A" * 100 + b"\x00" + b"B" * (0xFF00 - 101)
    data = _msvc_heap_objects(base, text, 64)
    _tiny_rejected_budget(monkeypatch)
    outcome = scan(data, base=base, config=ScanConfig(std_strings=True, **ONLY))
    assert outcome.results == () and outcome.work_limited and outcome.truncated
    assert not outcome.follow_limited


def test_std_heap_texts_rejected_by_their_first_bytes_or_terminator_are_not_read_whole(monkeypatch):
    base = 0x10000
    _tiny_rejected_budget(monkeypatch)
    for text in (b"A" * 10 + b"\x00" + b"B" * 0xFEF5, b"\xff" + b"A" * 0xFEFF):  # a NUL, invalid UTF-8
        data = _msvc_heap_objects(base, text, 64)
        memory = _AskedMemory(data, base)
        outcome = scan(data, base=base, memory=memory, config=ScanConfig(std_strings=True, **ONLY))
        assert outcome.results == () and not outcome.truncated
        assert len(text) + 1 not in memory.asked
    unterminated = b"A" * 0xFF00
    data = _msvc_heap_objects(base, unterminated, 64)
    data = data[:len(unterminated)] + b"Z" + data[len(unterminated) + 1:]  # the terminator is overwritten
    memory = _AskedMemory(data, base)
    outcome = scan(data, base=base, memory=memory, config=ScanConfig(std_strings=True, **ONLY))
    assert outcome.results == () and not outcome.truncated and len(unterminated) + 1 not in memory.asked


def test_long_heap_std_strings_are_still_found_with_the_probe():
    base = 0x10000
    text = b"The quick brown fox jumps over the lazy dog. " * 4
    data = _msvc_heap_objects(base, text, 1)
    memory = _AskedMemory(data, base)
    outcome = scan(data, base=base, memory=memory, config=ScanConfig(std_strings=True, **ONLY))
    assert [r.value for r in outcome.results] == [text.decode()] and not outcome.truncated
    assert len(text) + 1 in memory.asked and scanner._PROBE_BYTES in memory.asked


def test_delphi_heap_pass_stops_at_its_budget_for_rejected_text(monkeypatch):
    # Every 112 bytes a heap AnsiString header (cp1252, elemSize 1) whose length ends on the zero high byte of
    # the elemSize of a header 585 blocks on: each text is terminated, its first bytes are clean, but it holds
    # the NUL bytes of the next header, so it is copied whole and rejected.
    length = 112 * 585 - 9
    block = struct.pack("<HHiI", 1252, 1, 1, length) + b"A" * 100
    data = block * 700
    assert data[12 + length] == 0
    _tiny_rejected_budget(monkeypatch)
    outcome = scan(data, config=ScanConfig(delphi_heap=True, **ONLY))
    assert outcome.results == () and outcome.work_limited and outcome.truncated


def test_delphi_heap_texts_with_a_nul_in_their_first_bytes_are_not_read(monkeypatch):
    calls = []
    real = scanner._delphi_at

    def counted(reader, chars, *args):
        calls.append(chars)
        return real(reader, chars, *args)

    monkeypatch.setattr(scanner, "_delphi_at", counted)
    length = 112 * 585 - 9
    block = struct.pack("<HHiI", 1252, 1, 1, length) + b"A" * 10 + b"\x00" + b"A" * 89
    _tiny_rejected_budget(monkeypatch)
    data = block * 700
    outcome = scan(data, config=ScanConfig(delphi_heap=True, **ONLY))
    assert outcome.results == () and not outcome.truncated
    # No header whose text fits the data was read (the last ones end past it and are rejected by their length).
    assert not [chars for chars in calls if chars % len(block) == 12 and chars + length + 1 <= len(data)]


# --------------------------------------------------------------------------- chains (A5, A6)


def _chain(texts, width):
    encoding, units = ("utf-8", "bytes") if width == 1 else ("utf-16-le", "code_units")
    return b"".join(prefixed.build_prefixed(text, width, encoding=encoding, length_units=units) for text in texts)


def test_chain_whose_first_length_is_printable_keeps_its_first_entry():
    first = "A string of exactly forty characters...."
    assert len(first) == 0x28  # "(" as a length byte, and "(" as a UTF-16 code unit
    for width in (1, 2):
        data = b"\x00" * width + _chain([first, "Beta", "Gamma"], width) + b"\x00" * 8
        found = scan(data, config=ScanConfig(prefixed_chains=True, **ONLY)).results
        assert [r.value for r in found] == [first, "Beta", "Gamma"], width
        assert found[0].start == width and all(r.detail("source") == "chain" for r in found)


def test_chain_entries_after_the_cap_inside_a_merged_run_are_kept(monkeypatch):
    # Entries 5 to 7 have printable lengths (0x20), so one printable run spans entry 4's text and all of them;
    # that run starts inside the first, capped chain and starts no chain of its own.
    texts = ["Alpha", "Bravo", "Charl", "Delta"] + [f"entry number {n} of the long chain" for n in (5, 6, 7)]
    assert all(len(text) == 0x20 for text in texts[4:])
    monkeypatch.setattr(scanner, "_MAX_CHAIN", 4)
    data = b"\x00" + _chain(texts, 1) + b"\x00" * 8
    found = scan(data, config=ScanConfig(prefixed_chains=True, **ONLY)).results
    assert [r.value for r in found] == texts
    exact = b"\x00" + _chain(texts[:4], 1) + b"\x01\x02" + b"\x00" * 8  # exactly the cap, then no entry
    assert [r.value for r in scan(exact, config=ScanConfig(prefixed_chains=True, **ONLY)).results] == texts[:4]


# --------------------------------------------------------------------------- caps that leave data out (A3, A4)


def test_string_tables_report_blocks_the_caps_left_unread(monkeypatch):
    image = pe_image([(6, n, 0x0409, string_table_block([f"string {n}"]), 0) for n in range(1, 6)])
    mem = FlatMemory(bytes(image), BASE)
    complete = pe.string_tables(mem, BASE)
    assert [s.value for s in complete.results] == [f"string {n}" for n in range(1, 6)]
    assert complete.skipped == 0 and not complete.walk_limited and not complete.truncated
    size = pe.read_resources(mem, BASE)[0].size
    monkeypatch.setattr(pe, "_MAX_STRING_TABLE_BYTES", 2 * size)
    capped = pe.string_tables(mem, BASE)
    assert [s.value for s in capped.results] == ["string 1", "string 2"]
    assert capped.skipped == 3 and capped.truncated
    assert pe.string_table_strings(mem, BASE) == list(capped.results)  # the list API is unchanged
    monkeypatch.setattr(pe, "_MAX_STRING_TABLE_BYTES", 16 << 20)
    monkeypatch.setattr(pe, "MAX_RESOURCE_BYTES", size - 1)  # every block is now above the per-resource cap
    oversized = pe.string_tables(mem, BASE)
    assert oversized.results == () and oversized.skipped == 5 and oversized.truncated
    monkeypatch.setattr(pe, "MAX_RESOURCE_BYTES", 1 << 20)
    monkeypatch.setattr(pe, "MAX_RESOURCES", 3)
    walked = pe.string_tables(mem, BASE)
    assert len(walked.results) == 3 and walked.walk_limited and walked.skipped == 0 and walked.truncated
    given = pe.string_tables(mem, BASE, resources=pe.read_resources(mem, BASE))
    assert not given.walk_limited  # the caller's list: the walk is not this call's


def _overwrites(count):
    """``count`` successive four-letter strings written over one stack buffer."""
    words = [bytes((0x41 + n % 26, 0x42 + n % 25, 0x43 + n % 24, 0x44 + n % 23)) for n in range(count)]
    return [StackWrite(0x10, word, 0x1000 + n) for n, word in enumerate(words)]


def test_overwrites_past_the_version_caps_are_counted(monkeypatch):
    writes = _overwrites(6)
    _final, overwritten = stackstring.assemble_stack_history(writes)
    assert len(overwritten) == 5 and overwritten.unrecorded == 0
    monkeypatch.setattr(stackstring, "MAX_SNAPSHOTS", 2)
    _final, overwritten = stackstring.assemble_stack_history(writes)
    assert len(overwritten) == 2 and overwritten.unrecorded == 3
    strings = stackstring.recover_stack_strings(writes)
    assert strings.unrecorded == 3 and isinstance(strings, tuple)
    auto, _decodings = stackstring.recover_stack_strings_auto(writes)
    assert auto.unrecorded == 3
    monkeypatch.setattr(stackstring, "MAX_SNAPSHOTS", 1024)
    monkeypatch.setattr(stackstring, "_MAX_SNAPSHOT_BUILD_BYTES", 8)  # two 4-byte versions
    assert stackstring.assemble_stack_history(writes)[1].unrecorded == 3
    assert stackstring.recover_stack_strings(_overwrites(1)).unrecorded == 0
