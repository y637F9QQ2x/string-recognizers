"""PE resource parsing (string tables, version translations) and code page selection."""

import dataclasses
import os
import random
import struct
import time

import pytest

from _pe import RESOURCE_RVA, pe_image, resource_section, string_table_block, version_resource
from string_recognizers.core import pe
from string_recognizers.core.codepage import (ANSI_CODEPAGES, ansi_codepage_for_langid, choose_ansi_codepage,
                                              oem_codepage_for_ansi)
from string_recognizers.core.reader import FlatMemory

BASE = 0x400000


def memory(image, base=BASE):
    return FlatMemory(bytes(image), base)


# --------------------------------------------------------------------------- code pages


@pytest.mark.parametrize("langid, codepage", [
    (0x0409, 1252), (0x0809, 1252), (0x0419, 1251), (0x0422, 1251), (0x0402, 1251), (0x0411, 932), (0x0412, 949),
    (0x0804, 936), (0x1004, 936), (0x0404, 950), (0x0C04, 950), (0x0405, 1250), (0x0415, 1250), (0x040E, 1250),
    (0x041A, 1250), (0x081A, 1250), (0x0C1A, 1251), (0x0408, 1253), (0x041F, 1254), (0x040D, 1255),
    (0x0401, 1256), (0x0429, 1256), (0x0425, 1257), (0x0427, 1257), (0x042A, 1258), (0x041E, 874),
    (0x042C, 1254), (0x082C, 1251), (0x0443, 1254), (0x0843, 1251),
])
def test_langid_to_ansi_codepage(langid, codepage):
    assert ansi_codepage_for_langid(langid) == codepage
    assert codepage in ANSI_CODEPAGES


@pytest.mark.parametrize("langid", [0x0000, 0x0400, 0x0800, 0x7F00 & 0xFC00, 0x042B, 0x0437, 0x0439])
def test_neutral_and_unicode_only_languages_have_no_codepage(langid):
    assert ansi_codepage_for_langid(langid) is None  # neutral, Armenian, Georgian, Hindi


def test_langid_argument_checks():
    with pytest.raises(ValueError):
        ansi_codepage_for_langid(0x10000)
    with pytest.raises(TypeError):
        ansi_codepage_for_langid("0409")  # type: ignore[arg-type]


@pytest.mark.parametrize("ansi, oem", [(1252, 437), (1251, 866), (1250, 852), (1253, 737), (1254, 857),
                                       (1255, 862), (1256, 720), (1257, 775), (932, 932), (65001, 65001),
                                       (12345, 437)])
def test_oem_for_ansi(ansi, oem):
    assert oem_codepage_for_ansi(ansi) == oem


def test_choose_codepage_evidence_order():
    assert choose_ansi_codepage() is None
    assert choose_ansi_codepage([(0x0419, 1251)], [1252], [0x0409]) == 1251  # translation code page first
    assert choose_ansi_codepage([(0x0411, 1200)], [1252], [0x0409]) == 932  # Unicode pair: its language
    assert choose_ansi_codepage([(0x0000, 1200)], [1250, 1250, 0], [0x0409]) == 1250  # data entry code pages
    assert choose_ansi_codepage([], [0, 0], [0x0409, 0x0419, 0x0419]) == 1251  # majority of the languages
    assert choose_ansi_codepage([], [], [0x0409, 0x0419]) == 1251  # tie: not the English default
    assert choose_ansi_codepage([], [], [0x0409, 0x0409]) == 1252
    assert choose_ansi_codepage([], [], [0x0000, 0x042B]) is None
    assert choose_ansi_codepage([(0x0409, 65001)], [], []) == 65001
    assert choose_ansi_codepage([(0x0409, 20290)], [], []) == 1252  # not an ANSI code page: the language counts


# --------------------------------------------------------------------------- resources


def test_string_tables_and_languages():
    block_1 = string_table_block(["", "Open file", "", "Сохранить"])
    block_2 = string_table_block(["Cancel"])
    image = pe_image([(6, 1, 0x0419, block_1, 0), (6, 2, 0x0409, block_2, 0)])
    mem = memory(image)
    assert pe.is_pe_image(mem, BASE)
    resources = pe.read_resources(mem, BASE)
    assert [(r.type, r.name, r.language) for r in resources] == [(6, 1, 0x0419), (6, 2, 0x0409)]
    strings = pe.string_table_strings(mem, BASE)
    assert [(s.value, s.detail("string_id"), s.detail("langid")) for s in strings] == [
        ("Open file", 1, 0x0419), ("Сохранить", 3, 0x0419), ("Cancel", 16, 0x0409)]
    first = strings[0]
    assert first.kind == "u16-prefixed" and first.encoding == "utf-16-le" and first.detail("source") == "rt_string"
    assert first.data_start == first.start + 2 and first.data_length == 18 and first.end == first.start + 20
    raw = bytes(image[first.start - BASE:first.end - BASE])
    assert struct.unpack_from("<H", raw)[0] == 9 and raw[2:].decode("utf-16-le") == "Open file"
    assert pe.string_table_strings(mem, BASE, min_length=7) == [s for s in strings if len(s.value) >= 7]
    assert pe.detect_ansi_codepage(mem, BASE) == 1251  # tie between Russian and English: not the default


def test_version_translation_selects_the_codepage():
    image = pe_image([(16, 1, 0x0411, version_resource([(0x0411, 932)]), 0), (6, 1, 0x0409,
                                                                                 string_table_block(["x"]), 0)])
    mem = memory(image)
    assert pe.version_translations(mem, BASE) == [(0x0411, 932)]
    assert pe.detect_ansi_codepage(mem, BASE) == 932
    unicode_only = pe_image([(16, 1, 0x0000, version_resource([(0x0405, 1200)]), 0)])
    assert pe.detect_ansi_codepage(memory(unicode_only), BASE) == 1250


def test_named_resources_and_pe32_plus():
    image = pe_image([("MYTYPE", "NAME", 0x0408, b"data", 1253), (6, "BADNAME", 0x0408, string_table_block(["no"]),
                                                                  0)], pe32plus=True)
    resources = pe.read_resources(memory(image), BASE)
    assert [(r.type, r.name, r.codepage) for r in resources] == [("MYTYPE", "NAME", 1253), (6, "BADNAME", 0)]
    assert pe.string_table_strings(memory(image), BASE) == []  # string table blocks have numeric IDs
    assert pe.detect_ansi_codepage(memory(image), BASE) == 1253  # the data entry's code page


@pytest.mark.parametrize("mutate", [
    lambda b: b.__setitem__(slice(0, 2), b"ZM"),  # no MZ
    lambda b: struct.pack_into("<I", b, 0x3C, 0x20000),  # e_lfanew too far
    lambda b: b.__setitem__(slice(0x80, 0x84), b"NE\x00\x00"),  # no PE signature
    lambda b: struct.pack_into("<H", b, 0x98, 0x107),  # unknown optional header magic
    lambda b: struct.pack_into("<I", b, 0x98 + 92, 2),  # no resource directory entry
])
def test_malformed_headers(mutate):
    image = pe_image([(6, 1, 0x0409, string_table_block(["text"]), 0)])
    mutate(image)
    mem = memory(image)
    assert not pe.is_pe_image(mem, BASE)
    assert pe.read_resources(mem, BASE) == [] and pe.string_table_strings(mem, BASE) == []
    assert pe.detect_ansi_codepage(mem, BASE) is None


def test_malformed_resource_trees():
    good = pe_image([(6, 1, 0x0409, string_table_block(["text"]), 0)])
    root = pe.RESOURCE_RVA if hasattr(pe, "RESOURCE_RVA") else 0x1000
    loop = bytearray(good)
    struct.pack_into("<I", loop, root + 16 + 4, 0x80000000)  # the type entry points back at the root
    assert pe.read_resources(memory(loop), BASE) == []
    deep = bytearray(good)
    # The language directory's entry becomes a subdirectory again: deeper than type / name / language.
    lang_dir = root + 16 + 8 + 16 + 8
    deep[root + 0x300:root + 0x310] = bytes(16)  # an empty directory nothing else points at
    struct.pack_into("<I", deep, lang_dir + 16 + 4, 0x80000000 | 0x300)
    assert pe.read_resources(memory(deep), BASE) == []
    stray = bytearray(good)
    struct.pack_into("<I", stray, root + 16 + 4, 0x40)  # a data entry at the type level is not a resource
    assert pe.read_resources(memory(stray), BASE) == []
    huge = bytearray(good)
    struct.pack_into("<HH", huge, root + 12, 0, 5000)
    assert pe.read_resources(memory(huge), BASE) == []
    truncated = good[:root + 20]
    assert pe.read_resources(FlatMemory(bytes(truncated), BASE), BASE) == []
    empty = pe_image([])
    assert pe.is_pe_image(memory(empty), BASE) and pe.read_resources(memory(empty), BASE) == []
    assert pe.detect_ansi_codepage(memory(empty), BASE) is None


def test_data_outside_the_image_and_broken_tables():
    image = pe_image([(6, 1, 0x0409, string_table_block(["first", "second"]), 0), (16, 1, 0x0409, b"\x00" * 8, 0)])
    leaf = next(r for r in pe.read_resources(memory(image), BASE) if r.type == 6)
    # Find the string table's data entry and point it past the image.
    entry_at = next(i for i in range(0x1000, 0x1200, 4)
                    if struct.unpack_from("<II", image, i) == (leaf.rva, leaf.size))
    broken = bytearray(image)
    struct.pack_into("<I", broken, entry_at, 0x3F000)
    assert pe.string_table_strings(memory(broken), BASE) == []
    oversized = bytearray(image)
    struct.pack_into("<I", oversized, entry_at + 4, pe.MAX_RESOURCE_BYTES + 1)
    assert pe.string_table_strings(memory(oversized), BASE) == []
    cut = bytearray(image)
    struct.pack_into("<I", cut, entry_at + 4, 7)  # the second entry no longer fits
    assert [s.value for s in pe.string_table_strings(memory(cut), BASE)] == []
    bad_text = bytearray(image)
    bad_text[leaf.rva + 2:leaf.rva + 4] = b"\x00\xd8"  # lone surrogate in the first string
    assert [s.value for s in pe.string_table_strings(memory(bad_text), BASE)] == ["second"]


def test_resource_limits(monkeypatch):
    image = pe_image([(6, n, 0x0409, string_table_block([f"s{n}"]), 0) for n in range(1, 6)])
    monkeypatch.setattr(pe, "MAX_RESOURCES", 3)
    assert len(pe.read_resources(memory(image), BASE)) == 3
    with pytest.raises(ValueError):
        pe.read_resources(memory(image), -1)


def test_random_images_never_raise():
    rng = random.Random(42)
    template = pe_image([(6, 1, 0x0409, string_table_block(["alpha", "beta"]), 0),
                         (16, 1, 0x0419, version_resource([(0x0419, 1251)]), 0)])
    for _ in range(300):
        image = bytearray(template)
        for _ in range(rng.randint(1, 12)):
            image[rng.randrange(0x1000, 0x1200)] = rng.randrange(256)
        mem = memory(image)
        assert isinstance(pe.read_resources(mem, BASE), list)
        assert isinstance(pe.string_table_strings(mem, BASE), list)
        assert pe.detect_ansi_codepage(mem, BASE) in ANSI_CODEPAGES | {None}


def test_resource_section_builder_round_trip():
    section = resource_section([(6, 1, 0x0409, b"abcd", 0)])
    assert section[12:16] == b"\x00\x00\x01\x00"  # no named entries, one ID entry


# --------------------------------------------------------------------------- crafted trees: bounded work

ALGORITHMIC_GUARD = 30.0  # seconds; only catches runaway work, not a benchmark
TRANSLATION_KEY = "Translation\x00".encode("utf-16-le")


def raw_resource_image(section):
    """A PE image whose resource directory is exactly ``section`` (hand-built, possibly hostile)."""
    image = pe_image([(6, 1, 0x0409, b"x", 0)], size=RESOURCE_RVA + len(section) + 0x100,
                     directory_size=len(section))
    image[RESOURCE_RVA:] = bytes(section) + bytes(len(image) - RESOURCE_RVA - len(section))
    return image


def directory(entries, named=0):
    """IMAGE_RESOURCE_DIRECTORY with ``named`` named entries first, then ID entries: (name field, target)."""
    out = struct.pack("<IIHHHH", 0, 0, 0, 0, named, len(entries) - named)
    return out + b"".join(struct.pack("<II", name_field, target) for name_field, target in entries)


def counting_reads(monkeypatch):
    calls = []
    real = pe._read

    def counted(memory_, address, length, what):
        calls.append(what)
        return real(memory_, address, length, what)

    monkeypatch.setattr(pe, "_read", counted)
    return calls


def test_overlapping_directories_and_a_huge_name_are_bounded(monkeypatch):
    entries = 4096
    units = 6200
    first = 16 + 8 * entries  # where the block of overlapping directories starts
    name_at = first + 8 * units
    unit = struct.pack("<II", 0x80000000 | name_at, 0x800)  # read as a header: 2048 entries; as an entry: named
    section = (directory([(0x80000000 | name_at, 0x80000000 | (first + 8 * i)) for i in range(entries)],
                         named=entries)
               + unit * units + struct.pack("<H", 0xFFFF) + "A".encode("utf-16-le") * 0xFFFF)
    image = raw_resource_image(section)
    calls = counting_reads(monkeypatch)
    started = time.monotonic()
    assert pe.read_resources(memory(image), BASE) == []
    if os.environ.get("STRING_RECOGNIZERS_PERF"):  # wall-clock budgets are opt-in
        assert time.monotonic() - started < ALGORITHMIC_GUARD
    assert len(calls) <= pe._MAX_WALK_ENTRIES + 16
    assert calls.count("resource name") == 1  # the shared name is read once, entries that are no path never


def test_a_shared_directory_keeps_the_first_path():
    block = string_table_block(["text"])
    section = (directory([(6, 0x80000000 | 0x20), (16, 0x80000000 | 0x20)])  # both types share one directory
               + directory([(1, 0x80000000 | 0x38)]) + directory([(0x0409, 0x50)])
               + struct.pack("<IIII", RESOURCE_RVA + 0x60, len(block), 0, 0) + block)
    mem = memory(raw_resource_image(section))
    assert pe.read_resources(mem, BASE) == [pe.ResourceEntry(6, 1, 0x0409, RESOURCE_RVA + 0x60, len(block), 0)]
    assert [s.value for s in pe.string_table_strings(mem, BASE)] == ["text"]


def test_an_unreadable_data_entry_drops_only_its_leaf():
    image = pe_image([(6, n, 0x0409, string_table_block([f"s{n}"]), 0) for n in (1, 2, 3)])
    victim = pe.read_resources(memory(image), BASE)[1]
    entry_at = next(i for i in range(RESOURCE_RVA, RESOURCE_RVA + 0x200, 4)
                    if struct.unpack_from("<II", image, i) == (victim.rva, victim.size))
    reference = next(i for i in range(RESOURCE_RVA, entry_at, 4)
                     if struct.unpack_from("<II", image, i) == (0x0409, entry_at - RESOURCE_RVA))
    struct.pack_into("<I", image, reference + 4, 0x7FFFFFF0)  # the data entry now lies far outside the image
    assert [r.name for r in pe.read_resources(memory(image), BASE)] == [1, 3]
    assert [s.value for s in pe.string_table_strings(memory(image), BASE)] == ["s1", "s3"]


def test_a_name_shared_by_many_entries_is_read_once(monkeypatch):
    count = 64
    root_size = 16 + 8 * count
    name_dir, lang_dir, entry, data = root_size, root_size + 24, root_size + 48, root_size + 64
    name_at = data + 4
    section = (directory([(0x80000000 | name_at, 0x80000000 | name_dir)] * count, named=count)
               + directory([(1, 0x80000000 | lang_dir)]) + directory([(0x0409, entry)])
               + struct.pack("<IIII", RESOURCE_RVA + data, 4, 1252, 0) + b"data"
               + struct.pack("<H", 6) + "MYTYPE".encode("utf-16-le"))
    calls = counting_reads(monkeypatch)
    assert pe.read_resources(memory(raw_resource_image(section)), BASE) == [
        pe.ResourceEntry("MYTYPE", 1, 0x0409, RESOURCE_RVA + data, 4, 1252)]
    assert calls.count("resource name") == 1 and calls.count("resource name length") == 1


def test_name_bytes_are_budgeted(monkeypatch):
    image = pe_image([("MYTYPE", "NAME", 0x0408, b"data", 1253), (6, 1, 0x0409, string_table_block(["no"]), 0)])
    assert len(pe.read_resources(memory(image), BASE)) == 2
    monkeypatch.setattr(pe, "_MAX_NAME_BYTES", 4)  # the first name already needs 12 bytes
    assert pe.read_resources(memory(image), BASE) == []  # the walk stops, keeping what it had (nothing yet)


def test_only_the_first_version_resources_are_examined():
    image = pe_image([(16, 1, 0x0419, version_resource([(0x0419, 1251)]), 0),
                      (6, 1, 0x0409, string_table_block(["no key here"]), 0)])
    good = next(r for r in pe.read_resources(memory(image), BASE) if r.type == 16)
    other = next(r for r in pe.read_resources(memory(image), BASE) if r.type == 6)
    bad = dataclasses.replace(other, type=16)  # a version resource without a Translation value
    mem = memory(image)
    assert pe.version_translations(mem, BASE, [bad] * (pe._MAX_VERSION_RESOURCES - 1) + [good]) == [(0x0419, 1251)]
    assert pe.version_translations(mem, BASE, [bad] * pe._MAX_VERSION_RESOURCES + [good]) == []


def _translation_attack(size=64 * 1024):
    unit = b"\x00\x00\xff\xff\x00\x00" + TRANSLATION_KEY + b"\x00\x00"  # wValueLength 0xFFFF, key, padding
    return (unit * (size // len(unit) + 1))[:size]


def test_version_translations_are_capped():
    block = _translation_attack()
    image = pe_image([(6, 1, 0x0409, b"x", 0)], size=RESOURCE_RVA + 0x400 + len(block))
    image[RESOURCE_RVA + 0x400:] = block
    leaf = pe.ResourceEntry(16, 1, 0x0409, RESOURCE_RVA + 0x400, len(block), 0)
    started = time.monotonic()
    pairs = pe.version_translations(memory(image), BASE, [leaf] * 64)
    assert 0 < len(pairs) <= pe._MAX_TRANSLATIONS
    if os.environ.get("STRING_RECOGNIZERS_PERF"):  # wall-clock budgets are opt-in
        assert time.monotonic() - started < ALGORITHMIC_GUARD


def test_code_page_detection_over_a_hostile_version_resource_is_bounded():
    block = _translation_attack()
    leaves = 64
    lang_dir = 48
    entry = lang_dir + 16 + 8 * leaves
    data = entry + 16
    section = (directory([(16, 0x80000000 | 24)]) + directory([(1, 0x80000000 | lang_dir)])
               + directory([(0x0409, entry)] * leaves)  # 64 language leaves share one data entry
               + struct.pack("<IIII", RESOURCE_RVA + data, len(block), 0, 0) + block)
    mem = memory(raw_resource_image(section))
    assert len(pe.read_resources(mem, BASE)) == leaves
    started = time.monotonic()
    assert len(pe.version_translations(mem, BASE)) <= pe._MAX_TRANSLATIONS
    assert pe.detect_ansi_codepage(mem, BASE) in ANSI_CODEPAGES | {None}
    if os.environ.get("STRING_RECOGNIZERS_PERF"):  # wall-clock budgets are opt-in
        assert time.monotonic() - started < ALGORITHMIC_GUARD


@pytest.mark.parametrize("decoy", [
    b"\x00" + TRANSLATION_KEY + b"\x00\x00\x00",  # a misaligned (odd-offset) match first
    TRANSLATION_KEY + b"\x00\x00\x00\x00",  # a match too early to have a Var header in front of it
])
def test_a_decoy_translation_key_does_not_hide_the_real_one(decoy):
    assert len(decoy) % 4 == 0  # keeps the real VS_VERSIONINFO 4-byte aligned
    image = pe_image([(16, 1, 0x0419, decoy + version_resource([(0x0419, 1251)]), 0)])
    assert pe.version_translations(memory(image), BASE) == [(0x0419, 1251)]
    assert pe.detect_ansi_codepage(memory(image), BASE) == 1251


def test_string_table_leaves_sharing_one_block_are_read_once():
    texts = [f"Resource string number {i}: " + "lorem ipsum dolor sit amet " * 100 for i in range(8)]
    block = string_table_block(texts)
    image = pe_image([(6, 1, 0x0409, block, 0)], size=RESOURCE_RVA + 0x400 + len(block))
    [leaf] = pe.read_resources(memory(image), BASE)
    shared = [dataclasses.replace(leaf, name=n) for n in range(1, 65)]
    strings = pe.string_table_strings(memory(image), BASE, resources=shared)
    assert [s.value for s in strings] == texts and {s.detail("string_id") for s in strings} == set(range(8))


def test_string_table_reading_stops_at_the_byte_cap(monkeypatch):
    image = pe_image([(6, n, 0x0409, string_table_block([f"string {n}"]), 0) for n in range(1, 6)])
    assert [s.value for s in pe.string_table_strings(memory(image), BASE)] == [f"string {n}" for n in range(1, 6)]
    size = pe.read_resources(memory(image), BASE)[0].size
    monkeypatch.setattr(pe, "_MAX_STRING_TABLE_BYTES", 2 * size)
    assert [s.value for s in pe.string_table_strings(memory(image), BASE)] == ["string 1", "string 2"]
