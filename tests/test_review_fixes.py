"""Regression tests for review findings: the 16-bit chain text guard behind a non-text unit, 16-bit chains of
9-, 10- and 13-character strings and the found count of a capped scan merged with PE string tables."""

import struct

import binaryninja as bn
import pytest

from _pe import pe_image, string_table_block
from string_recognizers import bn_adapter as adapter
from string_recognizers import plugin
from string_recognizers.core import prefixed
from string_recognizers.core.scanner import ScanConfig, scan

BASE = 0x400000
ONLY = dict(delphi=False, windows_structs=False)
CHAINS = ScanConfig(prefixed_chains=True, **ONLY)


def values(outcome):
    return [r.value for r in outcome.results]


def u16_chain(*texts):
    return b"".join(prefixed.build_prefixed(t, 2, encoding="utf-16-le", length_units="code_units") for t in texts)


def message_resource_entry(text, flags=1):
    """A MESSAGE_RESOURCE_ENTRY: Length (bytes, header included), Flags (1 = Unicode), NUL-terminated text."""
    encoded = text.encode("utf-16-le") + b"\x00\x00"
    encoded += b"\x00" * (-len(encoded) % 4)
    return struct.pack("<HH", 4 + len(encoded), flags) + encoded


# Read from the Flags unit (a count of 1), this text splits into "A" and three 32-character strings.
MESSAGE_TEXT = "A corruption was discovered in the file system structure on volume. Run CHKDSK utility on the volume\r\n"


def test_message_resource_text_is_not_a_16_bit_chain():
    data = b"\x00" * 4 + message_resource_entry(MESSAGE_TEXT) + b"\x00" * 4
    assert scan(data, config=CHAINS).results == ()
    # The guard still lets a real chain whose first count is not text through.
    chain = u16_chain("Open", "Save", "corruption was discovered in the")
    assert values(scan(b"\x00\x00" + chain + b"\x00\x00", config=CHAINS)) == [
        "Open", "Save", "corruption was discovered in the"]


@pytest.mark.parametrize("texts", [("abcdefghi", "abcdefghij", "abcdefghijklm"),
                                   ("Open file", "Save as...", "Close file..."),
                                   ("tab count", "line feed!", "carriage ret.")])
def test_16_bit_chains_of_9_10_and_13_characters_are_found(texts):
    found = scan(b"\x00\x00" + u16_chain(*texts) + b"\x00\x00", config=CHAINS).results
    assert [(r.kind, r.value) for r in found] == [("u16-prefixed", t) for t in texts]
    assert all(r.detail("source") == "chain" for r in found)


@pytest.fixture
def settings():
    plugin._register_settings()
    return bn.Settings()


def test_capped_scan_with_string_tables_does_not_count_a_string_twice(monkeypatch, settings):
    texts = ["first string", "second string", "third string", "fourth string"]
    image = pe_image([(6, 1, 0x0409, string_table_block(texts), 0)], size=0x4000)
    view = bn.BinaryView(bytes(image), start=BASE, segments=[bn.Segment(BASE, BASE + 0x4000,
                                                                        bn.SegmentFlag.SegmentReadable)])
    original = plugin.Options.scan_config

    def two(self, bv):
        return (plugin.ScanConfig(ptrsize=8, max_results=2, prefixed_chains=True, **ONLY) if bv is view
                else original(self, bv))

    monkeypatch.setattr(plugin.Options, "scan_config", two)
    # The chain scan alone finds the four strings of the RT_STRING block, which the table reader finds too.
    scanned = adapter.scan_view(view, two(None, view), adapter.scan_ranges(view, True), max_bytes=1 << 20)
    assert scanned.found_count == 4 and len(scanned.results) == 2
    task = plugin.scan_view_command(view)
    assert task.outcome.capped and [r.value for r in task.results] == texts[:2]
    results = dict(adapter.load_state(view).info)["Results"]
    assert results.endswith("at least 4 strings were found")
