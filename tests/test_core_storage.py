import json
import random

import pytest

from string_recognizers.core import storage
from string_recognizers.core.errors import ParseError
from string_recognizers.core.models import KIND_LABELS, RecognizedString
from string_recognizers.core.storage import (FORMAT, MAX_STORED_VALUE_CHARS, AnnotationIndex, State, dump_state,
                                             load_state, merge_annotations, result_from_dict, result_to_dict)


def make(value="Hello", start=0x1000, details=(("refcount", -1), ("codepage", None), ("terminated", True))):
    return RecognizedString("delphi-unicode", value, start, start + 24, start + 12, start + 12, 10, "utf-16-le",
                            details)


def test_round_trip():
    state = State((make(), make("Wide 中", 0x2000, (("header", "2009"),))),
                  AnnotationIndex((0x100C, 0x200C), ((0x401000, 0x401010),)),
                  (("View", "a.exe"), ("Kinds", "Delphi strings")), False)
    text = dump_state(state)
    assert json.loads(text)["format"] == FORMAT
    assert load_state(text) == state
    assert dump_state(load_state(text)) == text  # deterministic


def test_long_values_are_truncated_and_marked():
    long = make("x" * (MAX_STORED_VALUE_CHARS + 10), details=(("refcount", -1), ("truncated", False)))
    [stored] = load_state(dump_state(State((long,)))).results
    assert stored.value == "x" * MAX_STORED_VALUE_CHARS and stored.detail("truncated") is True
    assert len([d for d in stored.details if d[0] == "truncated"]) == 1


def test_result_count_cap(monkeypatch):
    monkeypatch.setattr(storage, "MAX_STORED_RESULTS", 2)
    text = storage.dump_state(State(tuple(make(start=i * 0x100) for i in range(3))))
    loaded = storage.load_state(text)
    assert len(loaded.results) == 2 and loaded.truncated


def test_merge_annotations():
    index = merge_annotations(AnnotationIndex((5, 1)), [3, 1], [(10, 12), (10, 11)])
    assert index == AnnotationIndex((1, 3, 5), ((10, 11), (10, 12)))
    assert len(index) == 5
    with pytest.raises(ValueError):
        merge_annotations(AnnotationIndex(), range(storage.MAX_ANNOTATIONS + 1))


def test_result_dict_round_trip_for_every_kind():
    for kind in KIND_LABELS:
        result = RecognizedString(kind, "text", 1, 2, 1, 1, 1, "utf-8", (("flag", False), ("n", -5), ("s", "x")))
        assert result_from_dict(result_to_dict(result)) == result


@pytest.mark.parametrize("text", [
    "", "null", "[]", "{", '{"format": "other", "version": 1}', '{"format": "%s", "version": 2}' % FORMAT,
    '{"format": "%s", "version": true}' % FORMAT, '{"format": "%s", "version": 1, "truncated": 1}' % FORMAT,
    '{"format": "%s", "version": 1, "info": [["a"]]}' % FORMAT,
    '{"format": "%s", "version": 1, "info": [["a", 1]]}' % FORMAT,
    '{"format": "%s", "version": 1, "info": "x"}' % FORMAT,
    '{"format": "%s", "version": 1, "results": [1]}' % FORMAT,
    '{"format": "%s", "version": 1, "annotations": []}' % FORMAT,
    '{"format": "%s", "version": 1, "annotations": {"data": [-1]}}' % FORMAT,
    '{"format": "%s", "version": 1, "annotations": {"data": [1.5]}}' % FORMAT,
    '{"format": "%s", "version": 1, "annotations": {"function": [[1]]}}' % FORMAT,
    '{"format": "%s", "version": 1, "annotations": {"function": [[1, "2"]]}}' % FORMAT,
    "[" * 100000 + "]" * 100000,
    '{"format": "%s", "version": 1, "annotations": {"data": [%s]}}' % (FORMAT, "9" * 5000),
])
def test_malformed_documents(text):
    with pytest.raises(ParseError):
        load_state(text)


def test_newer_documents_are_told_apart_from_corrupt_ones():
    with pytest.raises(storage.NewerStateError, match="newer"):
        load_state('{"format": "%s", "version": 2, "results": "a newer layout"}' % FORMAT)
    for text in ('{"format": "%s", "version": 0}' % FORMAT, '{"format": "%s", "version": true}' % FORMAT,
                 '{"format": "%s", "version": "2"}' % FORMAT, '{"format": "other", "version": 2}',
                 '{"format": "%s", "version": 1, "results": [1]}' % FORMAT):
        with pytest.raises(ParseError) as caught:
            load_state(text)
        assert not isinstance(caught.value, storage.NewerStateError), text


def test_non_string_and_oversized_documents(monkeypatch):
    with pytest.raises(ParseError):
        load_state(b"{}")  # type: ignore[arg-type]
    monkeypatch.setattr(storage, "MAX_DOCUMENT_CHARS", 10)
    with pytest.raises(ParseError, match="cap"):
        storage.load_state(" " * 11)


def _good():
    return result_to_dict(make())


@pytest.mark.parametrize("change", [
    lambda d: d.pop("value"), lambda d: d.update(extra=1), lambda d: d.update(kind="nope"),
    lambda d: d.update(kind=5), lambda d: d.update(encoding="zlib"), lambda d: d.update(start=-1),
    lambda d: d.update(start=True), lambda d: d.update(end=0), lambda d: d.update(start=2 ** 64),
    lambda d: d.update(data_length=2 ** 40), lambda d: d.update(value="x" * (MAX_STORED_VALUE_CHARS + 1)),
    lambda d: d.update(details="x"), lambda d: d.update(details=[["a"]]), lambda d: d.update(details=[[1, 2]]),
    lambda d: d.update(details=[["a", [1]]]), lambda d: d.update(details=[["a", 1.5]]),
    lambda d: d.update(details=[["a", 2 ** 64]]), lambda d: d.update(details=[["a", "x" * 300]]),
    lambda d: d.update(details=[["a", 1]] * 17),
])
def test_malformed_results(change):
    obj = _good()
    change(obj)
    with pytest.raises(ParseError):
        result_from_dict(obj)


def test_non_dict_result():
    with pytest.raises(ParseError):
        result_from_dict([1, 2])


def test_load_rejects_mutated_documents_cleanly():
    rng = random.Random(42)
    good = dump_state(State((make(),), AnnotationIndex((1,), ((2, 3),)), (("a", "b"),)))
    for _ in range(300):
        chars = list(good)
        for _ in range(rng.randint(1, 4)):
            chars[rng.randrange(len(chars))] = rng.choice('{}[]",:0123456789-aez \\')
        try:
            loaded = load_state("".join(chars))
        except ParseError:
            continue
        assert isinstance(loaded, State)


def test_annotation_cap_applies_to_both_lists_together(monkeypatch):
    monkeypatch.setattr(storage, "MAX_ANNOTATIONS", 2)
    text = json.dumps({"format": FORMAT, "version": 1, "annotations": {"data": [1, 2], "function": [[1, 2]]}})
    with pytest.raises(ParseError, match="more than 2"):
        storage.load_state(text)


def test_an_annotation_index_over_its_character_cap_is_rejected_on_load(monkeypatch):
    index = AnnotationIndex((0x100C,), data_vars=tuple((0x10000000 + i, "T" * 256) for i in range(64)))
    text = dump_state(State((), index, (("View", "a.exe"),)))
    assert load_state(text).annotations == index
    # A crafted or corrupt document can hold more than dump_state could ever store again; loading it must fail
    # (callers then start from an empty state) instead of making every later dump_state raise ValueError.
    monkeypatch.setattr(storage, "MAX_ANNOTATION_CHARS", storage.annotation_chars(index) - 1)
    with pytest.raises(ParseError, match="annotation index"):
        load_state(text)


@pytest.mark.parametrize("where", ["value", "info", "detail", "data_var"])
def test_lone_surrogates_are_rejected_on_load(where):
    state = State((make(),), AnnotationIndex((0x100C,), data_vars=((0x2000, "int32_t"),)), (("View", "a.exe"),))
    document = json.loads(dump_state(state))
    if where == "value":
        document["results"][0]["value"] = "abc\ud800"
    elif where == "info":
        document["info"][0][1] = "x\udfff"
    elif where == "detail":
        document["results"][0]["details"][0] = ["note", "y\ud800"]
    else:
        document["annotations"]["data_vars"][0][1] = "int\ud800"
    text = json.dumps(document)  # ensure_ascii spells the surrogate as a \ud800 escape
    assert r"\ud" in text
    with pytest.raises(ParseError, match="not valid Unicode text"):
        load_state(text)
