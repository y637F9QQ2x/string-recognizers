"""Seeded fuzzing: every parser either returns a well-formed result or raises ParseError (strict readers) /
returns None (``parse_*``).  No other exception may escape, and results are deterministic."""

import json
import random

import pytest

from _fixtures import (BSTR_CAFE_CHINESE, BSTR_HELLO, DELPHI_ANSI_SET_X64, DELPHI_UNICODE_TRUE_X64, SHORT_TOBJECT,
                       Image, unicode_string_x64, utf16z)
from string_recognizers.core import bstr, delphi, prefixed, scanner, scoring, stackstring, stdstring, storage, winstructs
from string_recognizers.core.errors import ParseError
from string_recognizers.core.models import KIND_LABELS, RecognizedString
from string_recognizers.core.reader import FlatMemory

ITERATIONS = 2000
SEED = 42


def mutate(rng, blob):
    data = bytearray(blob)
    for _ in range(rng.randint(1, 4)):
        choice = rng.random()
        if choice < 0.4 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif choice < 0.6 and data:
            index = rng.randrange(len(data))
            data[index] ^= 1 << rng.randrange(8)
        elif choice < 0.75:
            del data[rng.randrange(len(data) + 1):]
        elif choice < 0.9:
            index = rng.randrange(len(data) + 1)
            data[index:index] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        else:
            data[rng.randrange(len(data) + 1):] = b"\xff" * rng.randint(1, 8)
    return bytes(data)


def random_bytes(rng, size=None):
    size = rng.randint(0, 96) if size is None else size
    return bytes(rng.randrange(256) for _ in range(size))


def inputs(rng, seeds):
    """A quarter pure noise, a quarter intact valid structures, half mutated valid structures."""
    roll = rng.random()
    if roll < 0.25:
        return random_bytes(rng)
    if roll < 0.5:
        return rng.choice(seeds)
    return mutate(rng, rng.choice(seeds))


def check(result):
    assert isinstance(result, RecognizedString)
    assert result.kind in KIND_LABELS
    assert isinstance(result.value, str)
    assert result.start <= result.end and result.data_length >= 0
    assert all(isinstance(key, str) for key, _ in result.details)


HITS = {}


def strict(reader, *args, **kwargs):
    try:
        result = reader(*args, **kwargs)
    except ParseError:
        return None
    check(result)
    HITS[reader.__module__ + "." + reader.__name__] = HITS.get(reader.__module__ + "." + reader.__name__, 0) + 1
    return result


@pytest.fixture(autouse=True)
def _hits():
    HITS.clear()
    yield


def accepted(name):
    return sum(count for key, count in HITS.items() if key.endswith(name))


def offsets(rng, data, natural=(0,)):
    """Mostly the offset where the seeds keep their structure, otherwise anything (including out of range)."""
    if rng.random() < 0.6:
        return rng.choice(natural)
    return rng.choice([0, 1, 4, 8, 12, 16, -1, len(data), rng.randint(-4, len(data) + 4)])


def test_fuzz_delphi():
    rng = random.Random(SEED)
    seeds = [DELPHI_UNICODE_TRUE_X64, DELPHI_ANSI_SET_X64, delphi.build_ansi_string("Legacy", legacy=True)[0],
             delphi.build_ansi_string("Grüße", codepage=65001)[0], delphi.build_unicode_string("x\U0001F600y")[0]]
    for _ in range(ITERATIONS):
        data = inputs(rng, seeds)
        offset = offsets(rng, data, (12, 8))
        ptrsize = rng.choice((4, 8))
        options = {"constant_only": rng.random() < 0.3, "allow_nul": rng.random() < 0.2,
                   "max_bytes": rng.choice((16, 1 << 20))}
        first = strict(delphi.read_unicode_string, data, offset, ptrsize, **options)
        assert first == strict(delphi.read_unicode_string, data, offset, ptrsize, **options)
        strict(delphi.read_ansi_string, data, offset, ptrsize, require_header=rng.random() < 0.2, **options)
        assert delphi.parse_unicode_string(data, offset, ptrsize) in (None,) or isinstance(
            delphi.parse_unicode_string(data, offset, ptrsize), str)
        value = delphi.parse_ansi_string(data, offset, ptrsize, encoding=rng.choice(("cp1252", "utf-8", "latin-1")))
        assert value is None or isinstance(value, str)
    assert accepted("read_unicode_string") > 30 and accepted("read_ansi_string") > 30


def test_fuzz_short_strings():
    rng = random.Random(SEED)
    seeds = [SHORT_TOBJECT, b"\x05Hello", b"\x00", delphi.build_short_string("Grüße")]
    for _ in range(ITERATIONS):
        data = inputs(rng, seeds)
        offset = offsets(rng, data)
        strict(delphi.read_short_string, data, offset, encoding=rng.choice(("utf-8", "cp1252")),
               min_length=rng.choice((0, 1, 4)))
        value = delphi.parse_short_string(data, offset)
        assert value is None or isinstance(value, str)
    assert accepted("read_short_string") > 200


def test_fuzz_bstr():
    rng = random.Random(SEED)
    seeds = [BSTR_HELLO, BSTR_CAFE_CHINESE, bstr.build_bstr(""), bstr.build_bstr("x" * 40)]
    for _ in range(ITERATIONS):
        data = inputs(rng, seeds)
        at_chars = rng.random() < 0.5
        offset = offsets(rng, data, (4,) if at_chars else (0,))
        strict(bstr.read_bstr, data, offset, at_chars=at_chars, require_terminator=rng.random() < 0.8,
               min_length=rng.choice((0, 1)), max_bytes=rng.choice((8, 1 << 20)))
        value = bstr.parse_bstr(data, offset, at_chars=at_chars)
        assert value is None or isinstance(value, str)
    assert accepted("read_bstr") > 50


def test_fuzz_prefixed():
    rng = random.Random(SEED)
    seeds = [prefixed.build_prefixed("hello", w, encoding=e, terminator=t)
             for w in (1, 2, 4) for e in ("utf-8", "utf-16-le") for t in (False, True)]
    readers = (prefixed.parse_u8_prefixed, prefixed.parse_u16_prefixed, prefixed.parse_u32_prefixed)
    for _ in range(ITERATIONS):
        data = inputs(rng, seeds)
        offset = offsets(rng, data)
        width = rng.choice((1, 2, 4))
        encoding = rng.choice(("utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "cp932", "cp1252"))
        options = {"encoding": encoding, "byteorder": rng.choice(("little", "big")),
                   "length_units": rng.choice(("bytes", "code_units")), "require_terminator": rng.random() < 0.3}
        strict(prefixed.read_prefixed, data, offset, width, **options)
        value = rng.choice(readers)(data, offset, encoding)
        assert value is None or isinstance(value, str)
    assert accepted("read_prefixed") > 30


def test_fuzz_winstructs():
    rng = random.Random(SEED)
    base = 0x10000
    image = Image(base, 0x80).put(base, unicode_string_x64(base + 0x20)).put(base + 0x20, utf16z("\\Device\\X"))
    x86 = winstructs.build_unicode_string("abc", buffer_address=base + 0x10, ptrsize=4)
    ansi = winstructs.build_ansi_string("NtClose", buffer_address=base + 0x10)
    ansi_x86 = winstructs.build_ansi_string("abc", buffer_address=base + 0x10, ptrsize=4)
    seeds = [image.bytes(), x86[0] + bytes(8) + x86[1], ansi[0] + ansi[1], ansi_x86[0] + bytes(8) + ansi_x86[1]]
    for _ in range(ITERATIONS):
        data = inputs(rng, seeds)
        offset = offsets(rng, data)
        ptrsize = rng.choice((4, 8))
        options = {"ptrsize": ptrsize, "base": base if rng.random() < 0.8 else 0, "check_padding": rng.random() < 0.8}
        strict(winstructs.read_unicode_string, data, offset, require_aligned_buffer=rng.random() < 0.8, **options)
        strict(winstructs.read_ansi_string, data, offset, encoding=rng.choice(("cp1252", "cp932")), **options)
        for parser in (winstructs.parse_unicode_string, winstructs.parse_ansi_string):
            value = parser(data, offset, ptrsize=ptrsize, base=base)
            assert value is None or isinstance(value, str)
    assert accepted("read_unicode_string") > 30 and accepted("read_ansi_string") > 30


def test_fuzz_stdstring():
    rng = random.Random(SEED)
    base = 0x20000
    seeds = []
    for compiler in ("msvc", "msvc-debug", "libstdc++", "libstdc++-cow", "libc++"):
        for arch in ("x86", "x64"):
            for text in ("short", "a much longer heap string of text"):
                obj, heap = stdstring.build_std_string(text, arch, compiler, address=base, heap_address=base + 0x40)
                seeds.append(Image(base, 0x100).put(base, obj).put(base + 0x40, heap).bytes() if heap else obj)
    compilers = ("msvc", "msvc-debug", "libstdc++", "libstdc++-cxx11", "libstdc++-cow", "libc++")
    for _ in range(ITERATIONS):
        data = inputs(rng, seeds)
        offset = offsets(rng, data)
        arch = rng.choice(("x86", "x86_64", 4, 8, "aarch64"))
        compiler = rng.choice(compilers)
        memory = FlatMemory(data, base) if rng.random() < 0.8 else FlatMemory(random_bytes(rng), base + 0x40)
        strict(stdstring.read_std_string, data, offset, arch, compiler, base=base, memory=memory,
               min_length=rng.choice((0, 1)), max_bytes=rng.choice((8, 1 << 20)))
        layout = stdstring.detect_sso_layout(data, offset, arch, compiler, base=base)
        assert layout is None or layout.split("-")[0] in ("msvc", "libstdc++", "libc++")
        value = stdstring.parse_std_string(data, offset, arch, compiler, base=base)
        assert value is None or isinstance(value, str)
    assert accepted("read_std_string") > 50


def random_ops(rng):
    names = sorted(stackstring.OPCODES) + ["xor", "rotl", "bogus", ""]
    ops = []
    for _ in range(rng.randint(0, 6)):
        name = rng.choice(names)
        operand = rng.choice((0, 1, 7, 8, 255, 256, -1, rng.randrange(512)))
        item = (name, operand)
        roll = rng.random()
        if roll < 0.03:
            item = (name,)
        elif roll < 0.06:
            item = (operand, name)
        elif roll < 0.08:
            item = (name, float(operand))
        ops.append(item)
    return ops


def test_fuzz_decode_loop():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        ops = random_ops(rng)
        data = random_bytes(rng, rng.randint(0, 300))
        decoded = stackstring.evaluate_decode_loop(ops, data)
        try:
            compiled = stackstring.compile_opcodes(ops)
        except ParseError:
            assert decoded is None
            continue
        assert decoded is not None and len(decoded) == len(data)
        assert stackstring.encode_bytes(compiled, decoded) == data
        assert stackstring.parse_opcodes(stackstring.format_opcodes(compiled)) == compiled


def test_fuzz_opcode_text():
    rng = random.Random(SEED)
    alphabet = "xor_constaddsubrolrnotindex0123456789xXabcdef =();,\n\t-.+"
    samples = ["xor_const 0x5a; add 3", "rol(1), ror=2", "not; xor_index", "add_index 0x10"]
    for _ in range(ITERATIONS):
        if rng.random() < 0.5:
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        else:
            sample = list(rng.choice(samples))
            for _ in range(rng.randint(1, 3)):
                sample[rng.randrange(len(sample))] = rng.choice(alphabet)
            text = "".join(sample)
        try:
            ops = stackstring.parse_opcodes(text)
        except ParseError:
            continue
        assert stackstring.compile_opcodes(ops) == ops


def test_fuzz_splitting_and_extraction():
    rng = random.Random(SEED)
    seeds = [b"Hello\x00World\x00", "wide text".encode("utf-16-le") + b"\x00\x00", "日本語".encode("utf-8"),
             b"\x01\x02ok then\xff\xfe" + "x\U0001F600".encode("utf-16-le")]
    for _ in range(ITERATIONS):
        data = inputs(rng, seeds)
        unit = rng.choice((1, 2, 4))
        for offset, chunk in stackstring.split_at_nul(data, unit=unit):
            assert data[offset:offset + len(chunk)] == chunk and len(chunk) % unit == 0
        for item in stackstring.extract_strings(data, min_length=rng.choice((1, 2, 4)),
                                                encodings=rng.choice((("utf-8", "utf-16-le"), ("cp1252",),
                                                                      ("utf-16-be", "ascii")))):
            raw = data[item.offset:item.offset + item.length]
            assert raw.decode(item.encoding) == item.value


def test_fuzz_stack_writes():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        writes = []
        for _ in range(rng.randint(0, 12)):
            size = rng.choice((1, 2, 4, 8, 16))
            payload = bytes(rng.choice(b"Hello, World! \x00\x00\x01") for _ in range(size))
            writes.append(stackstring.StackWrite(rng.randint(-64, 16), payload, rng.randrange(0x401000, 0x402000)))
        ops = random_ops(rng) if rng.random() < 0.3 else None
        try:
            found = stackstring.recover_stack_strings(writes, opcodes=ops, min_length=rng.choice((1, 4)))
        except ParseError:
            assert ops is not None
            continue
        addresses = {w.address for w in writes}
        for item in found:
            assert item.address in addresses and isinstance(item.value, str)
        blobs = stackstring.assemble_stack_writes(writes)
        assert sum(len(b.data) for b in blobs) == len({w.offset + k for w in writes for k in range(len(w.data))})


def test_fuzz_plausibility():
    rng = random.Random(SEED)
    encodings = ("ascii", "utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "cp1252", "cp932", "gb18030")
    for _ in range(ITERATIONS):
        data = random_bytes(rng, rng.randint(0, 64))
        if rng.random() < 0.3:
            data = "Readable text 中".encode("utf-8") + data
        result = scoring.is_plausible_string(data, rng.choice(encodings), min_length=rng.choice((1, 4)))
        assert isinstance(result, bool)


def test_fuzz_scanner():
    rng = random.Random(SEED)
    base = 0x400000
    full = scanner.ScanConfig(bstr=True, short_strings=True, std_strings=True, min_length=rng.choice((1, 4)))
    seeds = [Image(base, 0x80).put(base + 4, DELPHI_UNICODE_TRUE_X64).put(base + 0x30, BSTR_HELLO).put(
        base + 0x50, unicode_string_x64(base + 0x60)).put(base + 0x60, utf16z("abcdefgh")).bytes()]
    for index in range(ITERATIONS):
        data = inputs(rng, seeds) if rng.random() < 0.7 else random_bytes(rng, 512)
        config = full if index % 2 else scanner.ScanConfig(ptrsize=rng.choice((4, 8)),
                                                           std_compiler=rng.choice(("msvc", "libc++", "libstdc++")))
        outcome = scanner.scan(data, base=base, config=config)
        for result in outcome.results:
            check(result)
        if index % 4 == 0:
            for result in scanner.recognize_at(data, offsets(rng, data), base=base, config=config):
                check(result)
            hit = scanner.recognize_pointer(FlatMemory(data, base), base + offsets(rng, data), config=config,
                                            short_strings=rng.random() < 0.5)
            assert hit is None or isinstance(hit, RecognizedString)


def test_fuzz_storage():
    rng = random.Random(SEED)
    result = RecognizedString("bstr", "Hello", 1, 17, 5, 5, 10, "utf-16-le", (("terminated", True),))
    good = storage.dump_state(storage.State((result,), storage.AnnotationIndex((5,), ((1, 5),)), (("a", "b"),)))
    alphabet = '{}[]",:0123456789-.aeflnrstu \\'
    for _ in range(ITERATIONS):
        roll = rng.random()
        if roll < 0.5:
            chars = list(good)
            for _ in range(rng.randint(1, 6)):
                chars[rng.randrange(len(chars))] = rng.choice(alphabet)
            text = "".join(chars)
        elif roll < 0.8:
            document = json.loads(good)
            target = rng.choice(["results", "annotations", "info", "truncated", "version"])
            document[target] = rng.choice([None, 1, -1, "x", [], {}, [[1]], [None], True, 2 ** 70])
            text = json.dumps(document)
        else:
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 60)))
        try:
            loaded = storage.load_state(text)
        except ParseError:
            continue
        assert isinstance(loaded, storage.State)
        for item in loaded.results:
            check(item)


@pytest.mark.parametrize("module", [delphi, bstr, prefixed, winstructs, stdstring, stackstring, scanner, storage])
def test_fuzzed_modules_expose_all(module):
    assert module.__all__ and all(hasattr(module, name) for name in module.__all__)
