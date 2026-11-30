"""Seeded fuzzing of the parsers added for Free Pascal, wide / big-endian std::strings, ULEB128 and 64-bit
prefixes, PE resources, RTTI / heap / chain scans, the extended operation syntax and the decode detection.

Every strict reader returns a well-formed result or raises ParseError; nothing else escapes."""

import random

import pytest

from _pe import pe_image, string_table_block, version_resource
from string_recognizers.core import delphi, pe, prefixed, scanner, stackstring, stdstring
from string_recognizers.core.errors import ParseError
from string_recognizers.core.models import KIND_LABELS, RecognizedString
from string_recognizers.core.reader import FlatMemory

ITERATIONS = 2000
SEED = 4242


def mutate(rng, blob):
    data = bytearray(blob)
    for _ in range(rng.randint(1, 4)):
        roll = rng.random()
        if roll < 0.5 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif roll < 0.75:
            del data[rng.randrange(len(data) + 1):]
        else:
            index = rng.randrange(len(data) + 1)
            data[index:index] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
    return bytes(data)


def sample(rng, seeds):
    roll = rng.random()
    if roll < 0.25:
        return bytes(rng.randrange(256) for _ in range(rng.randint(0, 96)))
    if roll < 0.5:
        return rng.choice(seeds)
    return mutate(rng, rng.choice(seeds))


def check(result):
    assert isinstance(result, RecognizedString) and result.kind in KIND_LABELS
    assert isinstance(result.value, str) and result.start <= result.end and result.data_length >= 0


def strict(reader, *args, **kwargs):
    try:
        result = reader(*args, **kwargs)
    except ParseError:
        return 0
    check(result)
    return 1


def test_fuzz_free_pascal_reader():
    rng = random.Random(SEED)
    seeds = [build[0] for build in (delphi.build_fpc_string("Hello FPC"), delphi.build_fpc_string("wide", unicode=True),
                                    delphi.build_fpc_string("legacy", legacy=True),
                                    delphi.build_fpc_string("be", unicode=True, byteorder="big"))]
    accepted = 0
    for _ in range(ITERATIONS):
        data = sample(rng, seeds)
        accepted += strict(delphi.read_fpc_string, data, rng.choice((16, 24, rng.randrange(-4, 40))),
                           legacy=rng.random() < 0.3, constant_only=rng.random() < 0.5,
                           byteorder=rng.choice(("little", "big")), max_bytes=rng.choice((4, 1 << 20)))
    assert accepted > 20  # random parameters rarely match the seed; the point is that nothing else escapes


def test_fuzz_wide_and_big_endian_std_strings():
    rng = random.Random(SEED)
    seeds = []
    for compiler in ("msvc", "libstdc++", "libc++", "libc++-alt"):
        for char_size in (1, 2, 4):
            for order in ("little", "big"):
                obj, _ = stdstring.build_std_string("abc", 8, compiler, address=0x1000, char_size=char_size,
                                                    byteorder=order)
                seeds.append((obj, compiler, char_size, order))
    accepted = 0
    for _ in range(ITERATIONS):
        obj, compiler, char_size, order = rng.choice(seeds)
        data = mutate(rng, obj) if rng.random() < 0.7 else obj
        accepted += strict(stdstring.read_std_string, data, 0, 8, compiler, base=0x1000, char_size=char_size,
                           byteorder=order)
    assert accepted > 200


def test_fuzz_prefixes():
    rng = random.Random(SEED)
    seeds = [prefixed.build_uleb128_prefixed("x" * 200), prefixed.build_uleb128_prefixed("abc"),
             prefixed.build_prefixed("sixty-four", 8), prefixed.build_prefixed("be", 8, byteorder="big")]
    accepted = 0
    for _ in range(ITERATIONS):
        data = sample(rng, seeds)
        accepted += strict(prefixed.read_uleb128_prefixed, data, rng.choice((0, 1)),
                           encoding=rng.choice(("utf-8", "utf-16-le")),
                           length_units=rng.choice(("bytes", "code_units")))
        accepted += strict(prefixed.read_prefixed, data, 0, 8, byteorder=rng.choice(("little", "big")))
    assert accepted > 200


def test_fuzz_pe_resources():
    rng = random.Random(SEED)
    template = pe_image([(6, 1, 0x0409, string_table_block(["alpha", "beta"]), 0),
                         (16, 1, 0x0419, version_resource([(0x0419, 1251)]), 0), ("NAMED", "X", 0, b"abc", 1252)])
    for _ in range(ITERATIONS // 4):
        image = bytearray(template)
        for _ in range(rng.randint(1, 16)):
            index = rng.randrange(0, 0x1300) if rng.random() < 0.8 else rng.randrange(0x80, 0x180)
            image[index] = rng.randrange(256)
        memory = FlatMemory(bytes(image), 0x400000)
        for result in pe.string_table_strings(memory, 0x400000):
            check(result)
        assert isinstance(pe.read_resources(memory, 0x400000), list)
        assert isinstance(pe.version_translations(memory, 0x400000), list)
        pe.detect_ansi_codepage(memory, 0x400000)


@pytest.mark.parametrize("config", [
    scanner.ScanConfig(fpc=True, delphi_heap=True, min_length=1),
    scanner.ScanConfig(ptrsize=4, delphi_rtti=True, delphi=False, windows_structs=False, min_length=1),
    scanner.ScanConfig(delphi_rtti=True, fpc=True, delphi=False, windows_structs=False),
    scanner.ScanConfig(prefixed_chains=True, bstr=True, delphi=False, windows_structs=False, min_length=1),
    scanner.ScanConfig(std_strings=True, std_char_sizes=(1, 2, 4), std_compiler="libc++-alt", byteorder="big"),
])
def test_fuzz_new_scans(config):
    rng = random.Random(SEED)
    seeds = [delphi.build_fpc_string("fpc text")[0], delphi.build_unicode_string("heap", refcount=2)[0],
             b"\x00\x05Hello\x05World\x03abc", (0x1058).to_bytes(4, "little") * 30]
    for _ in range(ITERATIONS // 10):
        data = b"".join(sample(rng, seeds) for _ in range(rng.randint(1, 6)))
        outcome = scanner.scan(data, base=0x1000, config=config)
        for result in outcome.results:
            check(result)
        for offset in (0, len(data) // 2):
            for result in scanner.recognize_at(data, offset, base=0x1000, config=config):
                check(result)
        found = scanner.recognize_pointer(FlatMemory(data, 0x1000), 0x1000 + len(data) // 2, config=config,
                                          short_strings=True)
        assert found is None or isinstance(found, RecognizedString)


def test_fuzz_operation_text_with_keys():
    rng = random.Random(SEED)
    alphabet = "xor_keyaddsub16chainrunningskipper_string0123456789xXabcdef =()[];,\"'\n -"
    samples = ["xor_key 0x12 0x34", 'add_key "secret"', "xor16 0x1234; per_string", "skip 4, chain_xor 1",
               "xor_key(1, 2, 3); running_xor"]
    for _ in range(ITERATIONS):
        if rng.random() < 0.5:
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        else:
            chars = list(rng.choice(samples))
            for _ in range(rng.randint(1, 3)):
                chars[rng.randrange(len(chars))] = rng.choice(alphabet)
            text = "".join(chars)
        try:
            ops = stackstring.parse_opcodes(text)
        except ParseError:
            continue
        assert stackstring.compile_opcodes(ops) == ops
        assert stackstring.parse_opcodes(stackstring.format_opcodes(ops)) == ops
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
        assert len(stackstring.decode_bytes(ops, data)) == len(data)


def test_fuzz_decode_detection_and_history():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS // 20):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 80)))
        for guess in stackstring.rank_decodings(data, min_length=rng.randint(1, 6)):
            decoded = stackstring.decode_bytes(guess.ops, data)
            assert len(decoded) == len(data) and guess.coverage > 0
        writes = [stackstring.StackWrite(rng.randrange(-64, 0), bytes(rng.randrange(256) for _ in range(
            rng.randint(1, 8))), rng.randrange(1 << 20)) for _ in range(rng.randint(0, 20))]
        final, overwritten = stackstring.assemble_stack_history(writes)
        assert final == stackstring.assemble_stack_writes(writes)
        assert len(overwritten) <= stackstring.MAX_SNAPSHOTS
        for item in stackstring.recover_stack_strings(writes, min_length=1):
            assert item.value and item.length > 0
