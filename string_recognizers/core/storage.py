"""JSON document stored in a database: the last scan and what the plugin annotated.

The annotation index records the addresses that carry plugin comment lines
(view and function comments), the data variables the plugin defined (with
the type it gave them, so that a later cleanup removes only unchanged ones),
the addresses it tagged, the structure types it defined (with a fingerprint,
so that a cleanup removes only unchanged ones), and which commented addresses
came from the last annotating ``Scan View`` (so that a rescan can drop its
stale lines).

:func:`dump_state` always writes a document :func:`load_state` accepts: the
annotation index is bounded by :data:`MAX_ANNOTATIONS` entries and
:data:`MAX_ANNOTATION_CHARS` characters (:func:`merge_annotations_fit`
records what fits and marks the index ``incomplete``), and the scan results
fill the rest of :data:`MAX_DOCUMENT_CHARS`; results that do not fit are
left out and counted in ``omitted``.

The document is untrusted on load (a database can be edited or corrupted):
every field is type- and range-checked, sizes are capped, and any problem
raises :class:`ParseError`; a document of a newer format version raises
:class:`NewerStateError` (a ``ParseError``), so that callers can leave it
untouched instead of overwriting it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Tuple

from .encodings import ALLOWED_ENCODINGS
from .errors import ParseError
from .models import KIND_LABELS, DetailValue, RecognizedString
from .reader import MAX_ADDRESS

__all__ = [
    "FORMAT",
    "MAX_ANNOTATIONS",
    "MAX_ANNOTATION_CHARS",
    "MAX_DOCUMENT_CHARS",
    "MAX_STORED_RESULTS",
    "MAX_STORED_VALUE_CHARS",
    "OMITTED_UNKNOWN",
    "VERSION",
    "AnnotationIndex",
    "NewerStateError",
    "State",
    "annotation_chars",
    "dump_state",
    "load_state",
    "merge_annotations",
    "merge_annotations_fit",
    "replace_scan_addresses",
    "result_from_dict",
    "result_to_dict",
]

FORMAT = "string-recognizers/state"
VERSION = 1
#: The largest document :func:`load_state` reads (characters); :func:`dump_state` never writes a larger one.
MAX_DOCUMENT_CHARS = 64 * 1024 * 1024
MAX_STORED_RESULTS = 50_000
MAX_STORED_VALUE_CHARS = 1024
#: Entries of the annotation index; a 100000-result scan with structures and tags needs at most 400000.
MAX_ANNOTATIONS = 1_000_000
#: Characters the annotation index may take in a document (counting the scan list at its largest).
MAX_ANNOTATION_CHARS = 48 * 1024 * 1024
#: ``State.omitted`` of a document written before the count was stored, when results may have been left out.
OMITTED_UNKNOWN = -1
_MAX_DETAILS = 16
_MAX_INFO = 32
_MAX_SHORT_TEXT = 256
_MAX_LENGTH = 1 << 32
#: Room :func:`dump_state` keeps for the ``truncated`` flag and the ``omitted`` count, which depend on the cut.
_FLAG_SLACK = 32


class NewerStateError(ParseError):
    """The document was written by a newer version of the plugin (a format version above :data:`VERSION`)."""


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True)
class AnnotationIndex:
    """What the plugin annotated.

    ``data``: addresses with view comment lines; ``function``: (function
    start, address) comment lines; ``data_vars``: (address, type text) of
    defined data variables; ``tags``: tagged addresses; ``scan``: the
    commented addresses of the last annotating scan (a subset of ``data``);
    ``types``: (name, fingerprint) of the structure types the plugin defined;
    ``incomplete``: some annotations were made but did not fit in the index.
    """

    data: Tuple[int, ...] = ()
    function: Tuple[Tuple[int, int], ...] = ()
    data_vars: Tuple[Tuple[int, str], ...] = ()
    tags: Tuple[int, ...] = ()
    scan: Tuple[int, ...] = ()
    types: Tuple[Tuple[str, str], ...] = ()
    incomplete: bool = False

    def __len__(self) -> int:
        return len(self.data) + len(self.function) + len(self.data_vars) + len(self.tags) + len(self.types)


@dataclass(frozen=True)
class State:
    """The stored plugin state.

    ``truncated``: the scan stopped early or not all of its results are
    stored; ``omitted``: how many results of the scan are not stored
    (:data:`OMITTED_UNKNOWN` when an older document does not say).
    """

    results: Tuple[RecognizedString, ...] = ()
    annotations: AnnotationIndex = field(default_factory=AnnotationIndex)
    info: Tuple[Tuple[str, str], ...] = ()
    truncated: bool = False
    omitted: int = 0

    @property
    def complete(self) -> bool:
        """True when every result of the stored scan is stored (their texts may still be cut)."""
        return self.omitted == 0


def _annotations_object(index: AnnotationIndex, scan: Iterable[int]) -> Dict[str, Any]:
    return {"data": list(index.data),
            "function": [list(pair) for pair in index.function],
            "data_vars": [list(pair) for pair in index.data_vars],
            "tags": list(index.tags),
            "scan": list(scan),
            "types": [list(pair) for pair in index.types],
            "incomplete": index.incomplete}


def annotation_chars(index: AnnotationIndex) -> int:
    """Characters ``index`` takes in a document when its scan list is as large as it can get (all of ``data``)."""
    return len(_dumps(_annotations_object(index, index.data)))


def _short(text: Any) -> str:
    return str(text)[:_MAX_SHORT_TEXT]


def merge_annotations(index: AnnotationIndex, data: Iterable[int] = (), function: Iterable[Tuple[int, int]] = (),
                      data_vars: Iterable[Tuple[int, str]] = (), tags: Iterable[int] = (),
                      types: Iterable[Tuple[str, str]] = ()) -> AnnotationIndex:
    """Union of ``index`` and the new entries, sorted.

    Raises ``ValueError`` above :data:`MAX_ANNOTATIONS` entries or
    :data:`MAX_ANNOTATION_CHARS` characters.  A data variable (or type)
    recorded again replaces the earlier type text (or fingerprint).
    """
    merged_data = sorted(set(index.data) | {int(a) for a in data})
    merged_function = sorted(set(index.function) | {(int(f), int(a)) for f, a in function})
    variables = dict(index.data_vars)
    for address, type_text in data_vars:
        variables[int(address)] = _short(type_text)
    merged_tags = sorted(set(index.tags) | {int(a) for a in tags})
    merged_types = dict(index.types)
    for name, fingerprint in types:
        merged_types[_short(name)] = _short(fingerprint)
    merged = AnnotationIndex(tuple(merged_data), tuple(merged_function), tuple(sorted(variables.items())),
                             tuple(merged_tags), index.scan, tuple(sorted(merged_types.items())), index.incomplete)
    if len(merged) > MAX_ANNOTATIONS:
        raise ValueError(f"more than {MAX_ANNOTATIONS} annotated addresses")
    if annotation_chars(merged) > MAX_ANNOTATION_CHARS:
        raise ValueError(f"the annotation index would take more than {MAX_ANNOTATION_CHARS} characters")
    return merged


def merge_annotations_fit(index: AnnotationIndex, data: Iterable[int] = (),
                          function: Iterable[Tuple[int, int]] = (), data_vars: Iterable[Tuple[int, str]] = (),
                          tags: Iterable[int] = (),
                          types: Iterable[Tuple[str, str]] = ()) -> Tuple[AnnotationIndex, int]:
    """:func:`merge_annotations` that never fails: ``(index, number of new entries left out)``.

    When not everything fits, the new entries are added in order (view
    comments, function comments, data variables, tags, types) while the
    index stays within both caps; the others are left out and the index is
    marked ``incomplete``.
    """
    data, function, data_vars, tags, types = list(data), list(function), list(data_vars), list(tags), list(types)
    try:
        return merge_annotations(index, data, function, data_vars, tags, types), 0
    except ValueError:
        pass
    count = len(index)
    chars = annotation_chars(index)
    dropped = 0
    merged_data = set(index.data)
    merged_function = set(index.function)
    variables = dict(index.data_vars)
    merged_tags = set(index.tags)
    merged_types = dict(index.types)

    def fits(entries: int, cost: int) -> bool:
        # ``cost`` bounds the characters the entry adds (with its comma, and for ``data`` its copy in ``scan``).
        nonlocal count, chars, dropped
        if count + entries > MAX_ANNOTATIONS or chars + cost > MAX_ANNOTATION_CHARS:
            dropped += 1
            return False
        count += entries
        chars += cost
        return True

    for address in (int(a) for a in data):
        if address not in merged_data and fits(1, 2 * (len(str(address)) + 1)):
            merged_data.add(address)
    for pair in ((int(f), int(a)) for f, a in function):
        if pair not in merged_function and fits(1, len(str(pair[0])) + len(str(pair[1])) + 4):
            merged_function.add(pair)
    for address, type_text in ((int(a), _short(t)) for a, t in data_vars):
        if variables.get(address) == type_text:
            continue
        if fits(int(address not in variables), len(str(address)) + len(_dumps(type_text)) + 4):
            variables[address] = type_text
    for address in (int(a) for a in tags):
        if address not in merged_tags and fits(1, len(str(address)) + 1):
            merged_tags.add(address)
    for name, fingerprint in ((_short(n), _short(p)) for n, p in types):
        if merged_types.get(name) == fingerprint:
            continue
        if fits(int(name not in merged_types), len(_dumps(name)) + len(_dumps(fingerprint)) + 4):
            merged_types[name] = fingerprint
    merged = AnnotationIndex(tuple(sorted(merged_data)), tuple(sorted(merged_function)),
                             tuple(sorted(variables.items())), tuple(sorted(merged_tags)), index.scan,
                             tuple(sorted(merged_types.items())), index.incomplete or dropped > 0)
    return merged, dropped


def replace_scan_addresses(index: AnnotationIndex, scan: Iterable[int]) -> AnnotationIndex:
    """``index`` with the commented addresses of the last annotating scan replaced by ``scan``.

    Only addresses the index records as commented are kept: the scan list is
    a subset of ``data``.
    """
    recorded = set(index.data)
    return AnnotationIndex(index.data, index.function, index.data_vars, index.tags,
                           tuple(sorted({int(a) for a in scan} & recorded)), index.types, index.incomplete)


def result_to_dict(result: RecognizedString) -> Dict[str, Any]:
    value = result.value
    details = list(result.details)
    if len(value) > MAX_STORED_VALUE_CHARS:
        value = value[:MAX_STORED_VALUE_CHARS]
        details = [d for d in details if d[0] != "truncated"] + [("truncated", True)]
    return {
        "kind": result.kind,
        "value": value,
        "start": result.start,
        "end": result.end,
        "anchor": result.anchor,
        "data_start": result.data_start,
        "data_length": result.data_length,
        "encoding": result.encoding,
        "details": [[key, val] for key, val in details[:_MAX_DETAILS]],
    }


def dump_state(state: State) -> str:
    """Serialize ``state`` into a document of at most :data:`MAX_DOCUMENT_CHARS` characters.

    The annotation index and the report context are always kept.  Of the
    results, the first ones (at most :data:`MAX_STORED_RESULTS`) that fit in
    the remaining room are stored; ``omitted`` counts the others and
    ``truncated`` records the cut.  Raises ``ValueError`` when the index and
    the context alone exceed the cap (an index kept within
    :data:`MAX_ANNOTATION_CHARS` never does).
    """
    document: Dict[str, Any] = {
        "format": FORMAT,
        "version": VERSION,
        "truncated": False,
        "omitted": 0,
        "info": [[_short(k), _short(v)] for k, v in state.info[:_MAX_INFO]],
        "results": [],
        "annotations": _annotations_object(state.annotations, state.annotations.scan),
    }
    room = MAX_DOCUMENT_CHARS - len(_dumps(document)) - _FLAG_SLACK
    if room < 0:
        raise ValueError(f"the annotation index and the report context exceed the {MAX_DOCUMENT_CHARS}-character "
                         "document cap")
    kept: List[Dict[str, Any]] = []
    for result in state.results[:MAX_STORED_RESULTS]:
        item = result_to_dict(result)
        cost = len(_dumps(item)) + (1 if kept else 0)
        if cost > room:
            break
        room -= cost
        kept.append(item)
    left_out = len(state.results) - len(kept)
    omitted = OMITTED_UNKNOWN if state.omitted < 0 else state.omitted + left_out
    document["results"] = kept
    document["omitted"] = omitted
    document["truncated"] = bool(state.truncated or omitted != 0)
    return _dumps(document)


# --------------------------------------------------------------------------- loading


def _fail(message: str) -> ParseError:
    return ParseError(f"stored state: {message}")


def _int(value: Any, what: str, lo: int = 0, hi: int = MAX_ADDRESS) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise _fail(f"{what} must be an integer in [{lo:#x}, {hi:#x}]")
    return value


def _str(value: Any, what: str, limit: int) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise _fail(f"{what} must be a string of at most {limit} characters")
    try:  # JSON escapes can spell lone surrogates, which no export or report could encode
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise _fail(f"{what} is not valid Unicode text") from None
    return value


def _list(value: Any, what: str, limit: int) -> List[Any]:
    if not isinstance(value, list) or len(value) > limit:
        raise _fail(f"{what} must be a list of at most {limit} items")
    return value


def _bool(value: Any, what: str) -> bool:
    if not isinstance(value, bool):
        raise _fail(f"{what} must be a boolean")
    return value


def _pair(item: Any, what: str) -> List[Any]:
    pair = _list(item, what, 2)
    if len(pair) != 2:
        raise _fail(f"a {what} must be a pair")
    return pair


def _detail_value(value: Any, what: str) -> DetailValue:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return _int(value, what, -(1 << 63), MAX_ADDRESS)
    return _str(value, what, _MAX_SHORT_TEXT)


def result_from_dict(obj: Any) -> RecognizedString:
    """Inverse of :func:`result_to_dict`; raises :class:`ParseError` for anything malformed."""
    if not isinstance(obj, dict):
        raise _fail("a result must be an object")
    expected = {"kind", "value", "start", "end", "anchor", "data_start", "data_length", "encoding", "details"}
    if set(obj) != expected:
        raise _fail(f"a result needs exactly the keys {sorted(expected)}")
    kind = _str(obj["kind"], "kind", 64)
    if kind not in KIND_LABELS:
        raise _fail(f"unknown kind {kind!r}")
    encoding = _str(obj["encoding"], "encoding", 64)
    if encoding not in ALLOWED_ENCODINGS:
        raise _fail(f"unknown encoding {encoding!r}")
    start = _int(obj["start"], "start")
    end = _int(obj["end"], "end")
    if end < start:
        raise _fail("end lies before start")
    details = []
    for item in _list(obj["details"], "details", _MAX_DETAILS):
        pair = _pair(item, "detail ([name, value])")
        details.append((_str(pair[0], "detail name", 64), _detail_value(pair[1], "detail value")))
    return RecognizedString(kind, _str(obj["value"], "value", MAX_STORED_VALUE_CHARS), start, end,
                            _int(obj["anchor"], "anchor"), _int(obj["data_start"], "data_start"),
                            _int(obj["data_length"], "data_length", 0, _MAX_LENGTH), encoding, tuple(details))


def _load_annotations(raw: Any) -> AnnotationIndex:
    if not isinstance(raw, dict):
        raise _fail("annotations must be an object")
    data = tuple(sorted({_int(a, "annotated address")
                         for a in _list(raw.get("data", []), "annotations.data", MAX_ANNOTATIONS)}))
    pairs = set()
    for item in _list(raw.get("function", []), "annotations.function", MAX_ANNOTATIONS):
        pair = _pair(item, "function annotation ([function start, address])")
        pairs.add((_int(pair[0], "function start"), _int(pair[1], "annotated address")))
    variables: Dict[int, str] = {}
    for item in _list(raw.get("data_vars", []), "annotations.data_vars", MAX_ANNOTATIONS):
        pair = _pair(item, "data variable annotation ([address, type])")
        variables[_int(pair[0], "data variable address")] = _str(pair[1], "data variable type", _MAX_SHORT_TEXT)
    tags = tuple(sorted({_int(a, "tagged address")
                         for a in _list(raw.get("tags", []), "annotations.tags", MAX_ANNOTATIONS)}))
    scan = {_int(a, "scanned address") for a in _list(raw.get("scan", []), "annotations.scan", MAX_ANNOTATIONS)}
    types: Dict[str, str] = {}
    for item in _list(raw.get("types", []), "annotations.types", MAX_ANNOTATIONS):
        pair = _pair(item, "type annotation ([name, fingerprint])")
        types[_str(pair[0], "type name", _MAX_SHORT_TEXT)] = _str(pair[1], "type fingerprint", _MAX_SHORT_TEXT)
    incomplete = _bool(raw.get("incomplete", False), "annotations.incomplete")
    if len(data) + len(pairs) + len(variables) + len(tags) + len(types) > MAX_ANNOTATIONS:
        raise _fail(f"more than {MAX_ANNOTATIONS} annotated addresses")
    # The scan list is a subset of the commented addresses (documents of older versions did not enforce it).
    index = AnnotationIndex(data, tuple(sorted(pairs)), tuple(sorted(variables.items())), tags,
                            tuple(sorted(scan.intersection(data))), tuple(sorted(types.items())), incomplete)
    if annotation_chars(index) > MAX_ANNOTATION_CHARS:  # dump_state could never store it again
        raise _fail(f"the annotation index takes more than {MAX_ANNOTATION_CHARS} characters")
    return index


def load_state(text: Any) -> State:
    """Parse a document written by :func:`dump_state`."""
    if not isinstance(text, str):
        raise _fail(f"expected a JSON string, not {type(text).__name__}")
    if len(text) > MAX_DOCUMENT_CHARS:
        raise _fail(f"document of {len(text)} characters exceeds the {MAX_DOCUMENT_CHARS}-character cap")
    try:
        document = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise _fail(f"not valid JSON ({type(exc).__name__})") from None
    if not isinstance(document, dict):
        raise _fail("the document must be an object")
    if document.get("format") != FORMAT:
        raise _fail("unknown document format")
    version = document.get("version")
    if isinstance(version, int) and not isinstance(version, bool) and version > VERSION:
        raise NewerStateError(f"stored state: format version {version} is newer than this plugin's {VERSION}")
    if version != VERSION or isinstance(version, bool):
        raise _fail(f"unsupported version {version!r}")
    truncated = _bool(document.get("truncated", False), "truncated")
    info = []
    for item in _list(document.get("info", []), "info", _MAX_INFO):
        pair = _pair(item, "info item ([key, value])")
        info.append((_str(pair[0], "info key", _MAX_SHORT_TEXT), _str(pair[1], "info value", _MAX_SHORT_TEXT)))
    results = tuple(result_from_dict(r) for r in _list(document.get("results", []), "results", MAX_STORED_RESULTS))
    if "omitted" in document:
        omitted = _int(document["omitted"], "omitted", OMITTED_UNKNOWN, _MAX_LENGTH)
    else:
        # Older versions cut only at MAX_STORED_RESULTS: a truncated document that reached it may miss results.
        omitted = OMITTED_UNKNOWN if truncated and len(results) >= MAX_STORED_RESULTS else 0
    return State(results, _load_annotations(document.get("annotations", {})), tuple(info), truncated, omitted)
