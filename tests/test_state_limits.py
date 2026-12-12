"""The stored state stays loadable and the annotation index stays truthful at their limits.

Covers: documents that always fit the load cap (non-ASCII text, results left
out and counted), an annotation index that records what fits and says so,
annotating a partially stored scan after a reopen, and the cleanup of the
structure types the plugin defined.
"""

import json
import random

import binaryninja as bn
import pytest

from string_recognizers import bn_adapter as adapter
from string_recognizers import plugin
from string_recognizers.core import storage
from string_recognizers.core.errors import ParseError
from string_recognizers.core.models import RecognizedString
from string_recognizers.core.report import MARKER
from string_recognizers.core.scanner import ScanConfig
from string_recognizers.core.storage import (MAX_ANNOTATION_CHARS, MAX_ANNOTATIONS, MAX_DOCUMENT_CHARS,
                                             OMITTED_UNKNOWN, AnnotationIndex, State, annotation_chars, dump_state,
                                             load_state, merge_annotations, merge_annotations_fit,
                                             replace_scan_addresses)

from test_adapter_ext import RDATA, counted_view, make_view as make_adapter_view
from test_plugin_ext import DATA, TEXT, make_view

CJK = "中文字"


def cjk_result(index, length=600):
    start = 0x140000000 + index * 0x1000
    value = (CJK * (length // len(CJK) + 1))[:length]
    return RecognizedString("delphi-unicode", value, start, start + 12 + 2 * length + 2, start + 12, start + 12,
                            2 * length, "utf-16-le", (("refcount", -1), ("header", "2009")))


# --------------------------------------------------------------------------- documents always load


def test_the_reported_cjk_scan_is_stored_and_loads_back():
    # 9000 results of 600 CJK characters took 34,000,062 characters with \uXXXX escapes and could not be read.
    state = State(tuple(cjk_result(i) for i in range(9000)), AnnotationIndex((1, 2)), (("View", "big.exe"),))
    text = dump_state(state)
    assert len(text) <= MAX_DOCUMENT_CHARS and len(text) < 34_000_062 // 4
    assert "\\u4e2d" not in text and CJK in text  # stored as characters, not escapes
    loaded = load_state(text)
    assert loaded == state and loaded.complete and not loaded.truncated


def test_results_that_do_not_fit_are_left_out_and_counted(monkeypatch):
    results = tuple(cjk_result(i, 200) for i in range(50))
    full = dump_state(State(results))
    monkeypatch.setattr(storage, "MAX_DOCUMENT_CHARS", len(full) // 2)
    text = storage.dump_state(State(results, AnnotationIndex((7,)), (("View", "x"),)))
    assert len(text) <= storage.MAX_DOCUMENT_CHARS
    loaded = storage.load_state(text)
    kept = len(loaded.results)
    assert 0 < kept < 50 and loaded.results == results[:kept]  # the first results are kept, in order
    assert loaded.omitted == 50 - kept and loaded.truncated and not loaded.complete
    assert loaded.annotations == AnnotationIndex((7,)) and loaded.info == (("View", "x"),)
    # Saving the loaded state again (as every later command does) keeps the count.
    again = storage.load_state(storage.dump_state(loaded))
    assert again == loaded


def test_a_document_that_exactly_fits_keeps_every_result(monkeypatch):
    results = tuple(cjk_result(i, 50) for i in range(10))
    full = dump_state(State(results))
    monkeypatch.setattr(storage, "MAX_DOCUMENT_CHARS", len(full) + storage._FLAG_SLACK)
    loaded = storage.load_state(storage.dump_state(State(results)))
    assert loaded.results == results and loaded.omitted == 0 and not loaded.truncated
    monkeypatch.setattr(storage, "MAX_DOCUMENT_CHARS", len(full) + storage._FLAG_SLACK - 1)
    loaded = storage.load_state(storage.dump_state(State(results)))
    assert len(loaded.results) == 9 and loaded.omitted == 1


def test_escaped_characters_are_budgeted(monkeypatch):
    noisy = tuple(RecognizedString("bstr", "\x00\x01\"\\" * 200, i * 0x10, i * 0x10 + 4, i * 0x10, i * 0x10, 8,
                                   "utf-16-le") for i in range(40))
    monkeypatch.setattr(storage, "MAX_DOCUMENT_CHARS", 20_000)
    text = storage.dump_state(State(noisy))
    assert len(text) <= 20_000
    loaded = storage.load_state(text)
    assert loaded.results == noisy[:len(loaded.results)] and loaded.omitted == 40 - len(loaded.results)


def test_count_cap_and_size_cut_add_up(monkeypatch):
    monkeypatch.setattr(storage, "MAX_STORED_RESULTS", 3)
    loaded = storage.load_state(storage.dump_state(State(tuple(cjk_result(i, 10) for i in range(5)))))
    assert len(loaded.results) == 3 and loaded.omitted == 2 and loaded.truncated
    unknown = storage.load_state(storage.dump_state(State(loaded.results, omitted=OMITTED_UNKNOWN)))
    assert unknown.omitted == OMITTED_UNKNOWN and unknown.truncated and not unknown.complete


def test_an_index_that_alone_exceeds_the_cap_is_refused(monkeypatch):
    monkeypatch.setattr(storage, "MAX_DOCUMENT_CHARS", 200)
    with pytest.raises(ValueError, match="document cap"):
        storage.dump_state(State(annotations=AnnotationIndex(tuple(range(10 ** 12, 10 ** 12 + 40)))))


def test_the_caps_leave_room_for_results():
    worst_info = tuple((f"{i:03d}" + "\x00" * 253, "\x00" * 256) for i in range(32))
    head = len(dump_state(State(info=worst_info)))
    # An index at its character cap plus the largest report context still leaves megabytes for results.
    assert MAX_DOCUMENT_CHARS - MAX_ANNOTATION_CHARS - head > 8 * 1024 * 1024
    # A 100000-result scan (max_results) with a comment, two data variables and a tag each fits easily.
    assert 2 * ScanConfig().max_results * 4 <= MAX_ANNOTATIONS  # with room for a second scan and stack strings


def test_omitted_from_older_documents():
    old = json.loads(dump_state(State(tuple(cjk_result(i, 4) for i in range(2)))))
    del old["omitted"]
    assert load_state(json.dumps(old)).omitted == 0
    old["truncated"] = True  # the scan stopped early, but every result is in the document
    assert load_state(json.dumps(old)).omitted == 0


def test_omitted_unknown_for_older_documents_at_the_count_cap(monkeypatch):
    monkeypatch.setattr(storage, "MAX_STORED_RESULTS", 2)
    old = json.loads(storage.dump_state(State(tuple(cjk_result(i, 4) for i in range(2)), truncated=True)))
    del old["omitted"]
    assert storage.load_state(json.dumps(old)).omitted == OMITTED_UNKNOWN


@pytest.mark.parametrize("change", [
    {"omitted": -2}, {"omitted": "1"}, {"omitted": True}, {"omitted": 2 ** 40},
])
def test_malformed_omitted(change):
    document = json.loads(dump_state(State()))
    document.update(change)
    with pytest.raises(ParseError):
        load_state(json.dumps(document))


@pytest.mark.parametrize("annotations", [
    {"types": [["T"]]}, {"types": [["T", 1]]}, {"types": [[1, "f"]]}, {"types": "x"}, {"types": [["x" * 300, "f"]]},
    {"incomplete": 1}, {"incomplete": "yes"},
])
def test_malformed_type_and_incomplete_fields(annotations):
    document = json.loads(dump_state(State()))
    document["annotations"].update(annotations)
    with pytest.raises(ParseError):
        load_state(json.dumps(document))


def test_loaded_scan_lists_are_limited_to_commented_addresses():
    document = json.loads(dump_state(State(annotations=AnnotationIndex((1, 2)))))
    document["annotations"]["scan"] = [1, 3]  # written by an older version that did not enforce the subset
    assert load_state(json.dumps(document)).annotations.scan == (1,)


# --------------------------------------------------------------------------- the annotation index records what fits


def test_fit_merge_equals_merge_when_everything_fits():
    index = AnnotationIndex((1,), types=(("A", "f"),))
    merged, dropped = merge_annotations_fit(index, [2], [(3, 4)], [(5, "char[0x4]")], [6], [("B", "g")])
    assert dropped == 0 and merged == merge_annotations(index, [2], [(3, 4)], [(5, "char[0x4]")], [6], [("B", "g")])
    assert merged.types == (("A", "f"), ("B", "g")) and not merged.incomplete and len(merged) == 7


def test_fit_merge_records_what_fits_in_order(monkeypatch):
    monkeypatch.setattr(storage, "MAX_ANNOTATIONS", 5)
    index = AnnotationIndex((1, 2), data_vars=((1, "char[0x2]"),))
    merged, dropped = storage.merge_annotations_fit(index, data=[2, 3], function=[(9, 9)],
                                                    data_vars=[(1, "wchar16[0x1]"), (4, "t")], tags=[1],
                                                    types=[("T", "f")])
    # 3 entries were recorded; 2 (data) and the type change at 1 cost no entry; the tag and the type did not fit
    assert merged.data == (1, 2, 3) and merged.function == ((9, 9),)
    assert merged.data_vars == ((1, "wchar16[0x1]"),) and merged.tags == () and merged.types == ()
    assert dropped == 3 and merged.incomplete and len(merged) <= 5
    # The flag survives later merges and a round trip.
    again, more = storage.merge_annotations_fit(merged)
    assert more == 0 and again.incomplete
    assert storage.load_state(storage.dump_state(State(annotations=again))).annotations == again


def test_fit_merge_skips_known_entries_and_fills_up_with_tags_and_types(monkeypatch):
    monkeypatch.setattr(storage, "MAX_ANNOTATIONS", 5)
    index = AnnotationIndex(data_vars=((1, "t"),), types=(("T", "f"),))
    merged, dropped = storage.merge_annotations_fit(index, data=[1], data_vars=[(1, "t")], tags=[9],
                                                    types=[("T", "f"), ("U", "g"), ("V", "h")])
    assert merged == AnnotationIndex((1,), (), ((1, "t"),), (9,), (), (("T", "f"), ("U", "g")), True)
    assert dropped == 1  # only V: the unchanged data variable and type T are already recorded


def test_fit_merge_respects_the_character_cap(monkeypatch):
    base = AnnotationIndex()
    monkeypatch.setattr(storage, "MAX_ANNOTATION_CHARS", annotation_chars(base) + 60)
    with pytest.raises(ValueError, match="characters"):
        storage.merge_annotations(base, data=range(10 ** 9, 10 ** 9 + 20))
    merged, dropped = storage.merge_annotations_fit(base, data=range(10 ** 9, 10 ** 9 + 20),
                                                    types=[("Name", "f" * 32)])
    assert 0 < len(merged.data) < 20 and dropped == 20 - len(merged.data) + 1 and merged.incomplete
    assert annotation_chars(merged) <= storage.MAX_ANNOTATION_CHARS


def test_fit_merge_never_exceeds_either_cap(monkeypatch):
    rng = random.Random(7)
    monkeypatch.setattr(storage, "MAX_ANNOTATIONS", 40)
    monkeypatch.setattr(storage, "MAX_ANNOTATION_CHARS", 900)
    index = AnnotationIndex()
    for _ in range(30):
        index, _dropped = storage.merge_annotations_fit(
            index, data=[rng.randrange(1 << 48) for _ in range(rng.randrange(6))],
            function=[(rng.randrange(1 << 32), rng.randrange(1 << 32)) for _ in range(rng.randrange(3))],
            data_vars=[(rng.randrange(1 << 40), rng.choice(["char[0x4]", "DelphiStrRec", "\x00" * 40]))
                       for _ in range(rng.randrange(4))],
            tags=[rng.randrange(1 << 48) for _ in range(rng.randrange(3))],
            types=[(rng.choice("ABCDEFG"), rng.choice("xyz")) for _ in range(rng.randrange(2))])
        index = replace_scan_addresses(index, index.data)
        assert len(index) <= 40 and annotation_chars(index) <= 900
        assert storage.load_state(storage.dump_state(State(annotations=index))).annotations == index
    assert index.incomplete


def test_a_full_size_scan_index_fits():
    base = 0x7FF6_1234_0000
    data = [base + 0x40 * i for i in range(100_000)]
    data_vars = [(a - 12, "DelphiStrRec") for a in data] + [(a, "wchar16[0x100]") for a in data]
    index = merge_annotations(AnnotationIndex(), data=data, data_vars=data_vars, tags=data)
    index = replace_scan_addresses(index, data)
    assert len(index) == 400_000 and annotation_chars(index) < MAX_ANNOTATION_CHARS
    text = dump_state(State(tuple(cjk_result(i, 200) for i in range(2000)), index))
    loaded = load_state(text)
    assert loaded.annotations == index and loaded.complete


# --------------------------------------------------------------------------- adapter: telling the user


def test_full_index_warns_the_user_for_stack_strings_and_decoded_comments(monkeypatch):
    from string_recognizers.core.stackstring import DecodedString, StackString
    view = make_adapter_view()
    bn.STATE["ui"] = True
    monkeypatch.setattr(storage, "MAX_ANNOTATIONS", 1)
    func = view.add_fake_function(0x401100, 0x401200)
    strings = [StackString(-0x28, "Hello", "utf-8", 5, 0x401100, False),
               StackString(-0x40, "World", "utf-8", 5, 0x401110, False)]
    assert adapter.apply_stack_strings(view, func, strings) == 2
    assert "1 annotations were made but not recorded" in bn.MESSAGES[-1][1]
    assert adapter.load_state(view).annotations.function == ((0x401100, 0x401100),)
    bn.MESSAGES.clear()
    adapter.annotate_decoded(view, RDATA, [DecodedString(0, 7, "decoded", "utf-8")], "not")
    assert "not recorded" in bn.MESSAGES[-1][1] and adapter.load_state(view).annotations.incomplete
    summary = adapter.clear_annotations(view)
    assert summary.incomplete and summary.comments == 1
    assert not adapter.load_state(view).annotations.incomplete  # reported once, then forgotten


def test_unrecorded_text_names_the_consequence():
    text = adapter.unrecorded_text(7)
    assert "7 annotations" in text and "Clear Annotations" in text and str(MAX_ANNOTATIONS) in text


# --------------------------------------------------------------------------- adapter: structure types


def _apply_counted(view):
    config = ScanConfig()
    results = list(adapter.scan_view(view, config, adapter.scan_ranges(view), max_bytes=1 << 30).results)
    return results, adapter.apply_results(view, results, structures=True)


def test_defined_types_are_recorded_and_removed():
    view = counted_view()
    results, summary = _apply_counted(view)
    assert [name for name, _fp in summary.types] == ["UNICODE_STRING", "DelphiStrRec"]
    recorded = dict(adapter.load_state(view).annotations.types)
    assert recorded == {name: adapter.type_fingerprint(view.types[name]) for name in view.types}
    again = adapter.apply_results(view, results, structures=True)
    assert again.types == []  # existing types are reused, not defined again
    cleared = adapter.clear_annotations(view)
    assert cleared.types == 2 and view.types == {} and cleared.types_in_use == cleared.types_changed == []
    assert adapter.load_state(view).annotations == AnnotationIndex()


def test_library_types_are_not_recorded_or_removed():
    view = counted_view()
    view.library_types["UNICODE_STRING"] = bn.StructureType(16, "UNICODE_STRING")
    _results, summary = _apply_counted(view)
    assert [name for name, _fp in summary.types] == ["DelphiStrRec"]
    adapter.clear_annotations(view)
    assert set(view.types) == {"UNICODE_STRING"}


def test_types_still_in_use_are_kept_and_retried_later():
    view = counted_view()
    _apply_counted(view)
    named = bn.Type.named_type_from_registered_type(view, "UNICODE_STRING")
    view.define_user_data_var(RDATA + 0x800, named)  # the user typed another structure with it
    view.code_type_refs["DelphiStrRec"] = [bn.ReferenceSource(None, None, 0x401000)]  # a function uses it
    cleared = adapter.clear_annotations(view)
    assert cleared.types == 0 and sorted(cleared.types_in_use) == ["DelphiStrRec", "UNICODE_STRING"]
    assert set(view.types) == {"UNICODE_STRING", "DelphiStrRec"}
    assert [name for name, _fp in adapter.load_state(view).annotations.types] == ["DelphiStrRec", "UNICODE_STRING"]
    view.undefine_user_data_var(RDATA + 0x800)
    view.code_type_refs.clear()
    assert adapter.clear_annotations(view).types == 2 and view.types == {}


def test_changed_types_are_kept_and_forgotten():
    view = counted_view()
    _apply_counted(view)
    view.types["DelphiStrRec"] = bn.UserStructureType("DelphiStrRec", "struct DelphiStrRec { int64_t x; }", 8)
    cleared = adapter.clear_annotations(view)
    assert cleared.types == 1 and cleared.types_changed == ["DelphiStrRec"] and set(view.types) == {"DelphiStrRec"}
    assert adapter.load_state(view).annotations.types == ()


def test_types_referred_to_by_other_types():
    view = counted_view()
    view.define_user_type("Inner", "struct Inner { int32_t x; }")
    view.define_user_type("Outer", "struct Outer { Inner a; }")
    fingerprints = [(name, adapter.type_fingerprint(view.types[name])) for name in ("Inner", "Outer")]
    adapter.save_state(view, State(annotations=AnnotationIndex(types=tuple(fingerprints))))
    # Inner is still used by Outer in the first round; once Outer is gone it is removed too.
    assert adapter.clear_annotations(view).types == 2 and view.types == {}
    view.define_user_type("Inner", "struct Inner { int32_t x; }")
    view.define_user_type("Users", "struct Users { Inner a; }")  # the user's own type
    adapter.save_state(view, State(annotations=AnnotationIndex(types=(fingerprints[0],))))
    cleared = adapter.clear_annotations(view)
    assert cleared.types == 0 and cleared.types_in_use == ["Inner"]


def test_lagging_reference_lists_do_not_keep_types():
    view = counted_view()
    _apply_counted(view)
    view.stale_type_refs["UNICODE_STRING"] = [RDATA + 0x20]  # the removed variable is still listed
    view.stale_type_refs["DelphiStrRec"] = [RDATA + 0x900]  # not one of the plugin's: counts as a use
    cleared = adapter.clear_annotations(view)
    assert cleared.types == 1 and cleared.types_in_use == ["DelphiStrRec"]


def test_type_cleanup_errors_keep_the_types(monkeypatch):
    view = counted_view()
    _apply_counted(view)

    def no_refs(name, max_items=None):
        raise RuntimeError("references unavailable")

    def refuse(name):
        raise RuntimeError("locked")

    monkeypatch.setattr(view, "get_data_refs_for_type", no_refs)
    assert sorted(adapter.clear_annotations(view).types_in_use) == ["DelphiStrRec", "UNICODE_STRING"]
    monkeypatch.undo()
    monkeypatch.setattr(view, "undefine_user_type", refuse)
    cleared = adapter.clear_annotations(view)
    assert cleared.types == 0 and cleared.types_in_use == []
    assert sorted(cleared.types_failed) == ["DelphiStrRec", "UNICODE_STRING"]
    assert len(adapter.load_state(view).annotations.types) == 2  # tried again by the next cleanup
    assert any("could not be removed: locked" in entry[1] for entry in bn.LOG)


def test_types_are_kept_with_the_data_variables():
    view = counted_view()
    _apply_counted(view)
    cleared = adapter.clear_annotations(view, data_vars=False)
    assert cleared.types == 0 and set(view.types) == {"UNICODE_STRING", "DelphiStrRec"}
    assert len(adapter.load_state(view).annotations.types) == 2


def test_vanished_types_are_dropped_from_the_index():
    view = counted_view()
    _apply_counted(view)
    view.undefine_user_type("DelphiStrRec")
    cleared = adapter.clear_annotations(view)
    assert cleared.types == 1 and adapter.load_state(view).annotations.types == ()


def test_type_fingerprints():
    class Member:
        def __init__(self, offset, name, type_text):
            self.offset, self.name, self.type = offset, name, type_text

    class Struct:
        type_class = "StructureTypeClass"
        width = 8

        def __init__(self, members):
            self.members = members

    first = adapter.type_fingerprint(Struct([Member(0, "a", "int32_t"), Member(4, "b", "int32_t")]))
    assert first == adapter.type_fingerprint(Struct([Member(0, "a", "int32_t"), Member(4, "b", "int32_t")]))
    assert first != adapter.type_fingerprint(Struct([Member(0, "a", "int32_t"), Member(4, "c", "int32_t")]))
    assert len(first) == 32

    class Broken(Struct):
        @property
        def members(self):
            raise RuntimeError("no members")

        def __str__(self):
            return "struct Broken"

    assert adapter.type_fingerprint(Broken.__new__(Broken)) == adapter.type_fingerprint(Broken.__new__(Broken))


# --------------------------------------------------------------------------- plugin: partial stored scans


@pytest.fixture
def settings():
    plugin._register_settings()
    return bn.Settings()


def _stored_partially(monkeypatch):
    """A view annotated by a full scan whose database copy holds only its first result (as after a reopen)."""
    monkeypatch.setattr(storage, "MAX_STORED_RESULTS", 1)
    view = make_view()
    plugin.scan_view_command(view)
    plugin._reset_caches()
    state = adapter.load_state(view)
    assert len(state.results) == 1 and state.omitted == 2
    return view, state


def test_annotating_a_partial_stored_scan_keeps_the_other_comments(settings, monkeypatch):
    bn.STATE["ui"] = True
    view, state = _stored_partially(monkeypatch)
    scanned = state.annotations.scan
    assert len(scanned) == 3 and all(MARKER in view.comments[a] for a in scanned)
    summary = plugin.annotate_last_command(view).summary
    assert summary is not None and summary.comments == 0
    assert all(MARKER in view.comments[a] for a in scanned)  # results 2 and 3 were not stripped as stale
    assert adapter.load_state(view).annotations.scan == scanned  # still recorded for the next full scan
    assert "not cleaned up" in bn.MESSAGES[-1][1]
    plugin.scan_view_command(view)  # a full scan in this session still cleans up as before
    assert all(MARKER in view.comments[a] for a in scanned)


def test_annotating_a_complete_stored_scan_still_drops_stale_lines(settings):
    view = make_view()
    plugin.scan_view_command(view)
    plugin._reset_caches()
    state = adapter.load_state(view)
    stale = TEXT + 0x300
    view.set_comment_at(stale, f"{MARKER}BSTR: \"old\"")
    adapter.save_state(view, State(state.results, replace_scan_addresses(
        merge_annotations(state.annotations, data=[stale]), state.annotations.scan + (stale,)), state.info))
    plugin.annotate_last_command(view)
    assert stale not in view.comments


def test_export_and_report_say_results_are_missing(settings, monkeypatch, tmp_path):
    bn.STATE["ui"] = True
    view, _state = _stored_partially(monkeypatch)
    target = tmp_path / "out.csv"
    bn.queue_response("get_save_filename_input", str(target))
    assert plugin.export_last_command(view).path == str(target)
    message = bn.MESSAGES[-1][1]
    assert "Exported 1 strings" in message and "only 1 of the scan's 3 results are stored" in message
    assert "1024 characters" in message
    report = plugin.show_last_report_command(view)
    assert "only 1 of the scan" in report


def test_report_for_older_partial_documents(settings):
    view = make_view()
    plugin.scan_view_command(view)
    plugin._reset_caches()
    state = adapter.load_state(view)
    adapter.save_state(view, State(state.results, state.annotations, state.info, True, OMITTED_UNKNOWN))
    assert "may have had more results than the 3 stored" in plugin.show_last_report_command(view)
    complete = make_view(filename="complete.exe")
    plugin.scan_view_command(complete)
    plugin._reset_caches()
    assert "every result is stored" in plugin.show_last_report_command(complete)


# --------------------------------------------------------------------------- plugin: full index and type cleanup


def test_scan_with_a_full_index_tells_the_user(settings, monkeypatch):
    bn.STATE["ui"] = True
    monkeypatch.setattr(storage, "MAX_ANNOTATIONS", 2)
    view = make_view()
    task = plugin.scan_view_command(view)
    assert task.summary.unrecorded > 0
    assert any("not recorded" in text for _title, text, _buttons, _icon in bn.MESSAGES)
    report = bn.REPORTS[-1][2]
    assert "annotations not recorded because the annotation index is full" in report
    bn.queue_response("get_choice_input", 0)
    plugin.clear_command(view)
    assert "never recorded because the annotation index was full" in bn.MESSAGES[-1][1]


def test_recognize_at_with_a_full_index_tells_the_user(settings, monkeypatch):
    bn.STATE["ui"] = True
    monkeypatch.setattr(storage, "MAX_ANNOTATIONS", 0)
    view = make_view()
    plugin.recognize_at_command(view, DATA + 0x20)
    assert any("not recorded" in text for _title, text, _buttons, _icon in bn.MESSAGES)


def test_clear_dialog_and_message_cover_structure_types(settings):
    bn.STATE["ui"] = True
    view = make_view()
    plugin.scan_view_command(view)
    assert {"UNICODE_STRING", "DelphiStrRec"} <= set(view.types)
    named = bn.Type.named_type_from_registered_type(view, "UNICODE_STRING")
    view.define_user_data_var(DATA + 0x800, named)
    bn.queue_response("get_choice_input", 0)
    summary = plugin.clear_command(view).summary
    (_name, (_prompt, _title, choices)) = bn.PROMPTS[-1]
    assert "structure types" in choices[0] and "keep the data variables and structure types" in choices[1]
    assert summary.types >= 1 and "UNICODE_STRING" in view.types and "DelphiStrRec" not in view.types
    text = bn.MESSAGES[-1][1]
    assert f"{summary.types} structure types." in text
    assert "The structure types UNICODE_STRING were kept because something else still uses them." in text
    plugin.scan_view_command(view)
    view.types["DelphiStrRec"] = bn.UserStructureType("DelphiStrRec", "struct DelphiStrRec { int64_t x; }", 8)
    bn.queue_response("get_choice_input", 0)
    plugin.clear_command(view)
    assert "The structure types DelphiStrRec you changed since were kept." in bn.MESSAGES[-1][1]


def test_clear_message_names_types_that_could_not_be_removed(settings, monkeypatch):
    bn.STATE["ui"] = True
    view = make_view()
    plugin.scan_view_command(view)

    def refuse(name):
        raise RuntimeError("locked")

    monkeypatch.setattr(view, "undefine_user_type", refuse)
    bn.queue_response("get_choice_input", 0)
    plugin.clear_command(view)
    assert "could not be removed (see the log)" in bn.MESSAGES[-1][1]
