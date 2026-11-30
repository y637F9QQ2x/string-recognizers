"""Plugin registration (settings, commands, decompiler string recognizer) and the command implementations."""

from __future__ import annotations

import functools
import json
import threading
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.codepage import oem_codepage_for_ansi
from .core.encodings import codepage_encoding
from .core.errors import ParseError
from .core.models import RecognizedString
from .core.report import (auto_decoded_markdown, decoded_markdown, escape_text, format_size, md_escape,
                          recognition_markdown, results_csv, results_json, results_markdown, results_plaintext,
                          stack_markdown)
from .core.scanner import ScanConfig, resolve_overlaps
from .core.stackstring import (DecodedString, Op, StackString, decode_bytes, extract_strings, format_opcodes,
                               operation_names, parse_opcodes, rank_decodings, recover_stack_strings,
                               recover_stack_strings_auto)
from .core.storage import MAX_STORED_VALUE_CHARS

__all__ = [
    "COMMANDS",
    "MENU",
    "SETTINGS",
    "SETTINGS_GROUP",
    "AllStackStringsTask",
    "Options",
    "ScanTask",
    "StackStringsTask",
    "annotate_last_command",
    "clear_command",
    "decode_range_auto_command",
    "decode_range_command",
    "decode_stack_strings_auto_command",
    "decode_stack_strings_command",
    "export_last_command",
    "recognize_at_command",
    "register",
    "scan_report_only_command",
    "scan_view_command",
    "show_last_report_command",
    "stack_strings_all_command",
    "stack_strings_command",
]

MENU = "String Recognizers"
SETTINGS_GROUP = "string_recognizers"
STD_CHOICES = ("auto", "msvc", "msvc-debug", "libstdc++", "libc++", "libc++-alt")
STD_CHAR_CHOICES = ("char+wchar_t", "char", "wchar_t", "all")
ANSI_CHOICES = ("auto", "1252", "1250", "1251", "1253", "1254", "1255", "1256", "1257", "1258", "874", "932", "936",
                "949", "950", "65001")
OEM_CHOICES = ("auto", "437", "850", "852", "855", "857", "862", "866", "720", "737", "775", "874", "932", "936",
               "949", "950", "65001")
FPC_CHOICES = ("auto", "on", "off")
#: Selections larger than this are decoded only up to this many bytes.
MAX_SELECTION = 1 << 20
#: Decode Selection comments at most this many strings.
MAX_DECODED_COMMENTS = 1000
_OPS_HELP = (f"Operations are applied in order, separated by ';'. Names: {', '.join(operation_names())}. "
             "Examples: xor_const 0x5a; add 3   or   xor_key 0x12 0x34   or   xor_key \"secret\"")
_OPS_PROMPT = "Operations"
#: The decompiler recognizer re-reads the settings of a view at most this often (seconds).
HLIL_CONFIG_TTL = 2.0

_REGISTERED = False
_RECOGNIZER: Any = None  # keeps the registered decompiler recognizer (and its callbacks) alive
_LOCK = threading.RLock()
_RUNNING_SCANS: Dict[Tuple[Any, ...], "ScanTask"] = {}
#: Full (untruncated) results of the last scan per view in this session, with its report context.
_LAST_SCANS: Dict[Tuple[Any, ...], Tuple[Tuple[RecognizedString, ...], Tuple[Tuple[str, str], ...]]] = {}
#: Per-view detections (ANSI code page, Free Pascal) that do not change while a view is open.
_DETECTED: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
_HLIL_CACHE: Dict[Tuple[Any, ...], Tuple[float, ScanConfig]] = {}

_NOT_PROJECT_OR_RESOURCE = ["SettingsProjectScope", "SettingsResourceScope"]
SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("scanDelphi", {
        "title": "Scan for Delphi strings", "type": "boolean", "default": True,
        "description": "Find Delphi AnsiString and UnicodeString literals (reference count -1) when scanning a view.",
    }),
    ("scanDelphiRtti", {
        "title": "Scan Delphi RTTI names", "type": "boolean", "default": True,
        "description": ("Find Delphi class VMTs by their self pointer and report their class, type, published "
                        "field and published method names (ShortStrings of any length) when scanning a view."),
    }),
    ("scanDelphiHeap", {
        "title": "Scan for Delphi heap strings", "type": "boolean", "default": False,
        "description": ("Also find Delphi strings with a reference count of 0 or more (heap strings in memory "
                        "dumps), anchored on the code page and element size fields."),
    }),
    ("freePascal", {
        "title": "Free Pascal string layouts", "type": "string", "default": "auto", "enum": list(FPC_CHOICES),
        "enumDescriptions": ["When the view has Free Pascal RTL symbols or the 'FPC x.y.z' version string",
                             "Always", "Never"],
        "description": ("Also recognize 64-bit Free Pascal AnsiString / UnicodeString headers (64-bit reference "
                        "count and length) and Free Pascal VMTs."),
    }),
    ("scanWindowsStructs", {
        "title": "Scan for UNICODE_STRING / ANSI_STRING", "type": "boolean", "default": True,
        "description": ("Find pointer-aligned UNICODE_STRING and ANSI_STRING structures whose Buffer points at "
                        "readable text when scanning a view."),
    }),
    ("relaxedCountedStrings", {
        "title": "Memory-dump mode for UNICODE_STRING scans", "type": "boolean", "default": False,
        "description": ("When scanning, accept UNICODE_STRING / ANSI_STRING structures with nonzero 64-bit "
                        "padding and buffers without a NUL after the text (stack and heap copies in memory "
                        "dumps). Off: zero padding and a NUL-terminated (or exactly full) buffer, as "
                        "RtlInitUnicodeString and RTL_CONSTANT_STRING leave them; this keeps code and tables "
                        "from being reported."),
    }),
    ("scanBstr", {
        "title": "Scan for BSTRs", "type": "boolean", "default": False,
        "description": ("Find BSTRs (and Delphi WideString literals) when scanning a view: a 4-byte-aligned byte "
                        "length followed by UTF-16LE text of any script and a two-byte NUL."),
    }),
    ("scanShortStrings", {
        "title": "Scan for Delphi ShortStrings", "type": "boolean", "default": False,
        "description": ("Find RTTI-style names (identifiers, unit names, generics) preceded by a length byte that "
                        "is not printable when scanning a view. Noisy outside Delphi binaries; RTTI names are "
                        "found more reliably by 'Scan Delphi RTTI names'."),
    }),
    ("scanPrefixedChains", {
        "title": "Scan for chains of length-prefixed strings", "type": "boolean", "default": False,
        "description": ("Find runs of three or more consecutive strings that each start with a length: 8-bit byte "
                        "counts with UTF-8 text, or 16-bit character counts with UTF-16LE text."),
    }),
    ("scanStringTables", {
        "title": "Read PE string tables", "type": "boolean", "default": True,
        "description": "Report the strings of the RT_STRING resources of PE files when scanning a view.",
    }),
    ("scanStdStrings", {
        "title": "Scan for std::string objects", "type": "boolean", "default": False,
        "description": ("Find std::string / std::wstring objects at pointer-aligned addresses when scanning a "
                        "view. Useful for memory dumps; objects in a file image are usually not constructed yet."),
    }),
    ("stdStringCompiler", {
        "title": "std::string layout", "type": "string", "default": "auto", "enum": list(STD_CHOICES),
        "enumDescriptions": ["From the platform or view type (Windows/PE: MSVC, Linux/ELF: libstdc++, "
                             "macOS/Mach-O: libc++)", "Microsoft STL", "Microsoft STL with iterator debugging",
                             "GNU libstdc++ (C++11 ABI, then copy-on-write ABI)", "LLVM libc++ (default ABI)",
                             "LLVM libc++ with _LIBCPP_ABI_ALTERNATE_STRING_LAYOUT"],
        "description": "Which standard library's std::string layout scans look for.",
    }),
    ("stdStringCharType", {
        "title": "std::string character types", "type": "string", "default": "char+wchar_t",
        "enum": list(STD_CHAR_CHOICES),
        "enumDescriptions": ["std::string and std::wstring (wchar_t: 2 bytes on Windows/PE, 4 bytes elsewhere)",
                             "std::string only", "std::wstring only", "1-, 2- and 4-byte characters"],
        "description": "Which std::basic_string character types scans look for.",
    }),
    ("ansiCodePage", {
        "title": "ANSI code page", "type": "string", "default": "auto", "enum": list(ANSI_CHOICES),
        "enumDescriptions": ["PE: from the resources (version info, language), else 1252; other views: UTF-8",
                             "1252 Western European", "1250 Central European", "1251 Cyrillic", "1253 Greek",
                             "1254 Turkish", "1255 Hebrew", "1256 Arabic", "1257 Baltic", "1258 Vietnamese",
                             "874 Thai", "932 Japanese (Shift-JIS)", "936 Simplified Chinese (GBK)",
                             "949 Korean", "950 Traditional Chinese (Big5)", "65001 UTF-8"],
        "description": ("Code page of ANSI_STRING text and of Delphi AnsiStrings without a code page of their own "
                        "(pre-2009 literals, code page 0 = CP_ACP). Used by scans, Recognize String at Address "
                        "and the decompiler."),
    }),
    ("oemCodePage", {
        "title": "OEM code page", "type": "string", "default": "auto", "enum": list(OEM_CHOICES),
        "enumDescriptions": ["The OEM code page that goes with the ANSI code page (1252: 437, 1251: 866, ...)",
                             "437 US", "850 Western European", "852 Central European", "855 Cyrillic",
                             "857 Turkish", "862 Hebrew", "866 Russian", "720 Arabic", "737 Greek", "775 Baltic",
                             "874 Thai", "932 Japanese", "936 Simplified Chinese", "949 Korean",
                             "950 Traditional Chinese", "65001 UTF-8"],
        "description": "Code page of OEM_STRING text (used by the decompiler for pointers typed OEM_STRING*).",
    }),
    ("includeCode", {
        "title": "Scan executable segments", "type": "boolean", "default": True,
        "description": "Delphi keeps string literals in its code section; turn off to scan only data segments.",
    }),
    ("minLength", {
        "title": "Minimum length", "type": "number", "default": 4, "minValue": 1, "maxValue": 1024,
        "description": ("Strings with fewer characters are ignored by Scan View, stack-string recovery, Decode "
                        "Selection and the decompiler's ShortStrings. Recognize String at Address and the "
                        "decompiler's other layouts accept single characters, because their structure is checked."),
    }),
    ("minPrintableRatio", {
        "title": "Minimum printable ratio", "type": "number", "default": 0.9, "minValue": 0, "maxValue": 1,
        "description": "Share of printable characters a string needs to be reported (0-1); used by every command "
                       "and the decompiler.",
    }),
    ("maxStringKiB", {
        "title": "Longest string (KiB)", "type": "number", "default": 64, "minValue": 1, "maxValue": 16384,
        "description": ("Strings with more character data are not recognized. Larger values make scans slower "
                        "(each scan window overlaps the next by this much)."),
    }),
    ("maxScanMiB", {
        "title": "Scan limit (MiB)", "type": "number", "default": 256, "minValue": 1, "maxValue": 4096,
        "description": "A view scan stops after this many MiB; the report says when it stopped early.",
    }),
    ("addComments", {
        "title": "Add comments", "type": "boolean", "default": True,
        "description": ("Write a [SR] comment line for each string; earlier String Recognizers lines at that "
                        "address (and lines of the previous scan at addresses the new scan no longer reports) "
                        "are replaced."),
    }),
    ("defineDataVariables", {
        "title": "Define character arrays", "type": "boolean", "default": True,
        "description": ("Define char / wchar16 arrays (and length-prefix integers) over recognized strings, "
                        "except inside functions and over user-defined data variables."),
    }),
    ("defineStructures", {
        "title": "Type string structures", "type": "boolean", "default": True,
        "description": ("With 'Define character arrays', also type the structures: UNICODE_STRING / ANSI_STRING "
                        "(from the type library when available), the Delphi / Free Pascal string header, and "
                        "std::string objects."),
    }),
    ("addTags", {
        "title": "Tag strings", "type": "boolean", "default": False,
        "description": "Add a 'String Recognizers' tag at each recognized string, so the Tags sidebar lists them.",
    }),
    ("showReport", {
        "title": "Show report", "type": "boolean", "default": True,
        "description": "Show a Markdown report after each command.",
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
    ("hlilRecognizer", {
        "title": "Recognize strings in decompiled code", "type": "boolean", "default": True,
        "description": ("Render constant pointers to Delphi string literals, BSTRs, UNICODE_STRING and "
                        "ANSI_STRING structures as strings in HLIL (Binary Ninja versions with string "
                        "recognizers), with this view's code pages and printable ratio. Takes effect when "
                        "functions are analyzed again."),
    }),
    ("hlilIntegerConstants", {
        "title": "Recognize integer constants in decompiled code", "type": "boolean", "default": True,
        "description": ("Also render pointer-sized integer constants that point into the view at a recognized "
                        "string (Delphi code without type information passes literals to RTL helpers as "
                        "integers)."),
    }),
    ("hlilShortStrings", {
        "title": "Recognize ShortStrings in decompiled code", "type": "boolean", "default": False,
        "description": "Also render constant pointers to plausible Delphi ShortStrings as strings in HLIL.",
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


def _clamp(value: Any, lo: float, hi: float, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:  # NaN
        return default
    return min(hi, max(lo, number))


def _choice(value: Any, choices: Sequence[str], default: str) -> str:
    text = str(value or default).strip().lower()
    return text if text in choices else default


def _detected(bv: Any, what: str, compute: Callable[[], Any]) -> Any:
    key = adapter.view_key(bv)
    with _LOCK:
        cached = _DETECTED.setdefault(key, {})
        if what not in cached:
            cached[what] = compute()
        return cached[what]


def _is_windows(bv: Any) -> bool:
    """Windows targets: a Windows platform, a PE / COFF view, or PE headers at the view start."""
    platform = str(getattr(getattr(bv, "platform", None), "name", "") or "").lower()
    if platform:
        return platform.startswith("windows")
    return str(getattr(bv, "view_type", "") or "") in ("PE", "COFF") or adapter.is_pe(bv)


@dataclass(frozen=True)
class Options:
    scan_delphi: bool = True
    scan_delphi_rtti: bool = True
    scan_delphi_heap: bool = False
    free_pascal: str = "auto"
    scan_windows_structs: bool = True
    relaxed_counted: bool = False
    scan_bstr: bool = False
    scan_short_strings: bool = False
    scan_prefixed_chains: bool = False
    scan_string_tables: bool = True
    scan_std_strings: bool = False
    std_compiler: str = "auto"
    std_char_type: str = "char+wchar_t"
    ansi_codepage: str = "auto"
    oem_codepage: str = "auto"
    include_code: bool = True
    min_length: int = 4
    min_printable_ratio: float = 0.9
    max_string_bytes: int = 64 * 1024
    max_scan_bytes: int = 256 * 1024 * 1024
    add_comments: bool = True
    define_data_vars: bool = True
    define_structures: bool = True
    add_tags: bool = False
    show_report: bool = True
    hlil_integer_constants: bool = True

    @classmethod
    def from_settings(cls, bv: Any = None) -> "Options":
        settings = bn.Settings()

        def read(name: str, getter: str) -> Any:
            # An unregistered key would make Binary Ninja return a type default (False, 0, ""), not ours.
            try:
                if not settings.contains(_key(name)):
                    return _DEFAULTS[name]
                return getattr(settings, getter)(_key(name), bv)
            except Exception:
                return _DEFAULTS[name]

        def flag(name: str) -> bool:
            return bool(read(name, "get_bool"))

        def choice(name: str, choices: Sequence[str]) -> str:
            return _choice(read(name, "get_string"), choices, str(_DEFAULTS[name]))

        return cls(
            scan_delphi=flag("scanDelphi"),
            scan_delphi_rtti=flag("scanDelphiRtti"),
            scan_delphi_heap=flag("scanDelphiHeap"),
            free_pascal=choice("freePascal", FPC_CHOICES),
            scan_windows_structs=flag("scanWindowsStructs"),
            relaxed_counted=flag("relaxedCountedStrings"),
            scan_bstr=flag("scanBstr"),
            scan_short_strings=flag("scanShortStrings"),
            scan_prefixed_chains=flag("scanPrefixedChains"),
            scan_string_tables=flag("scanStringTables"),
            scan_std_strings=flag("scanStdStrings"),
            std_compiler=choice("stdStringCompiler", STD_CHOICES),
            std_char_type=choice("stdStringCharType", STD_CHAR_CHOICES),
            ansi_codepage=choice("ansiCodePage", ANSI_CHOICES),
            oem_codepage=choice("oemCodePage", OEM_CHOICES),
            include_code=flag("includeCode"),
            min_length=int(_clamp(read("minLength", "get_integer"), 1, 1024, 4)),
            min_printable_ratio=_clamp(read("minPrintableRatio", "get_double"), 0.0, 1.0, 0.9),
            max_string_bytes=int(_clamp(read("maxStringKiB", "get_integer"), 1, 16384, 64)) * 1024,
            max_scan_bytes=int(_clamp(read("maxScanMiB", "get_integer"), 1, 4096, 256)) * 1024 * 1024,
            add_comments=flag("addComments"),
            define_data_vars=flag("defineDataVariables"),
            define_structures=flag("defineStructures"),
            add_tags=flag("addTags"),
            show_report=flag("showReport"),
            hlil_integer_constants=flag("hlilIntegerConstants"),
        )

    def compiler_for(self, bv: Any) -> str:
        return adapter.default_std_compiler(bv) if self.std_compiler == "auto" else self.std_compiler

    def ansi_codepage_for(self, bv: Any) -> int:
        """The ANSI code page number: the setting, or (``auto``) the PE resources' / the platform's."""
        return self.ansi_codepage_source(bv)[0]

    def ansi_codepage_source(self, bv: Any) -> Tuple[int, str]:
        """``(code page, where it came from)``."""
        if self.ansi_codepage != "auto":
            return int(self.ansi_codepage), "setting"
        if not _is_windows(bv):
            return 65001, "automatic: not a Windows view"
        detected = _detected(bv, "ansi", lambda: adapter.detect_ansi_codepage(bv))
        if detected:
            return detected, "automatic: from the PE resources"
        return 1252, "automatic: the resources name none"

    def oem_codepage_for(self, bv: Any) -> int:
        if self.oem_codepage != "auto":
            return int(self.oem_codepage)
        return oem_codepage_for_ansi(self.ansi_codepage_for(bv))

    def fpc_for(self, bv: Any) -> bool:
        if self.free_pascal != "auto":
            return self.free_pascal == "on"
        return bool(_detected(bv, "fpc", lambda: adapter.detect_free_pascal(bv)))

    def char_sizes_for(self, bv: Any) -> Tuple[int, ...]:
        wchar = 2 if _is_windows(bv) else 4
        return {"char": (1,), "wchar_t": (wchar,), "char+wchar_t": (1, wchar), "all": (1, 2, 4)}[self.std_char_type]

    def scan_config(self, bv: Any) -> ScanConfig:
        return ScanConfig(delphi=self.scan_delphi, windows_structs=self.scan_windows_structs, bstr=self.scan_bstr,
                          short_strings=self.scan_short_strings, std_strings=self.scan_std_strings,
                          ptrsize=adapter.pointer_size(bv), std_compiler=self.compiler_for(bv),
                          min_length=self.min_length, min_printable_ratio=self.min_printable_ratio,
                          max_string_bytes=self.max_string_bytes,
                          ansi_encoding=codepage_encoding(self.ansi_codepage_for(bv)) or "cp1252",
                          oem_encoding=codepage_encoding(self.oem_codepage_for(bv)) or "cp437",
                          byteorder="big" if adapter.is_big_endian(bv) else "little", fpc=self.fpc_for(bv),
                          delphi_heap=self.scan_delphi_heap, delphi_rtti=self.scan_delphi_rtti,
                          prefixed_chains=self.scan_prefixed_chains, relaxed_counted=self.relaxed_counted,
                          std_char_sizes=self.char_sizes_for(bv))

    def kinds(self) -> List[str]:
        names = [("Delphi strings", self.scan_delphi), ("Delphi RTTI names", self.scan_delphi_rtti),
                 ("Delphi heap strings", self.scan_delphi_heap),
                 ("UNICODE_STRING/ANSI_STRING", self.scan_windows_structs), ("BSTR", self.scan_bstr),
                 ("ShortString", self.scan_short_strings), ("length-prefixed chains", self.scan_prefixed_chains),
                 ("PE string tables", self.scan_string_tables), ("std::string", self.scan_std_strings)]
        return [name for name, enabled in names if enabled]

    @property
    def annotates(self) -> bool:
        return self.add_comments or self.define_data_vars or self.add_tags


def _view_name(bv: Any) -> str:
    return Path(str(getattr(getattr(bv, "file", None), "filename", "") or "view")).name


def _notify(text: str, error: bool = False) -> None:
    if adapter.ui_enabled():
        adapter.show_message(MENU, text, error=error)


def _failed(what: str, exc: BaseException) -> None:
    adapter.log("error", f"{what} failed:\n{traceback.format_exc()}")
    _notify(f"{what} failed: {exc}\nSee the log for details.", error=True)


_ALL_OFF = "addComments, defineDataVariables and addTags are off"


def _summary_text(summary: adapter.ApplySummary, stale: int = 0, partial: bool = False) -> str:
    text = (f"{summary.comments} comments, {summary.data_vars} data variables ({summary.structures} structures), "
            f"{summary.skipped_data_vars} skipped (inside functions, over user data or no type), "
            f"{summary.tags} tags, {summary.errors} errors")
    if stale:
        text += f"; {stale} comments of the previous scan removed"
    if partial:
        text += ("; comments of the previous scan were not cleaned up (the database holds only part of the last "
                 "scan's results; run 'Scan View' again for that)")
    if summary.unrecorded:
        text += (f"; {summary.unrecorded} annotations not recorded because the annotation index is full "
                 "('Clear Annotations...' will not remove them)")
    return text


def _apply_scan(bv: Any, results: Sequence[RecognizedString], options: Options,
                partial: bool = False) -> Tuple[str, adapter.ApplySummary]:
    """Annotate scan results (dropping the previous scan's stale comment lines first); returns the summary text.

    ``partial``: ``results`` are only part of the scan (loaded from a
    database that could not hold them all), so the previous scan's lines at
    the other addresses cannot be told apart from valid ones: none are
    removed, and their addresses stay recorded for the next full scan.
    """
    stale = 0
    if options.add_comments and not partial:
        stale = adapter.strip_stale_scan_comments(bv, {r.anchor for r in results})
    summary = adapter.apply_results(bv, results, comments=options.add_comments,
                                    define_types=options.define_data_vars, structures=options.define_structures,
                                    tags=options.add_tags)
    if options.add_comments:
        adapter.set_scan_addresses(bv, summary.addresses, keep_previous=partial)
    return _summary_text(summary, stale, partial and options.add_comments), summary


class LastScan(NamedTuple):
    results: Tuple[RecognizedString, ...]
    info: Tuple[Tuple[str, str], ...]
    in_session: bool  # this session's full results, not the stored copy
    omitted: int = 0  # results of the scan the stored copy does not hold (-1: unknown)

    @property
    def partial(self) -> bool:
        """The stored copy lacks results of the scan (or may lack them)."""
        return not self.in_session and self.omitted != 0


def _last_scan(bv: Any) -> LastScan:
    """This session's full results of the last scan, else the stored (possibly cut) ones."""
    with _LOCK:
        cached = _LAST_SCANS.get(adapter.view_key(bv))
    if cached is not None:
        return LastScan(cached[0], cached[1], True)
    state = adapter.load_state(bv)
    return LastScan(state.results, state.info, False, state.omitted)


def _stored_note(last: LastScan) -> str:
    """What results loaded from the database lack."""
    if last.omitted > 0:
        count = (f"only {len(last.results)} of the scan's {len(last.results) + last.omitted} results are stored "
                 "(the others did not fit)")
    elif last.omitted < 0:
        count = f"the scan may have had more results than the {len(last.results)} stored"
    else:
        count = "every result is stored"
    return f"from the database: {count}; texts longer than {MAX_STORED_VALUE_CHARS} characters are cut"


# --------------------------------------------------------------------------- background tasks


class ScanTask(bn.BackgroundTaskThread):
    """Scan a view, optionally annotate the strings, store the result and show a report."""

    def __init__(self, bv: Any, options: Optional[Options] = None, annotate: bool = True) -> None:
        super().__init__(f"{MENU}: scanning", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.annotate = annotate
        self.outcome: Optional[adapter.ViewScan] = None
        self.summary: Optional[adapter.ApplySummary] = None
        self.results: Tuple[RecognizedString, ...] = ()

    def run(self) -> None:
        try:
            self._run()
        except Exception as exc:
            _failed("Scan View", exc)
        finally:
            with _LOCK:
                key = adapter.view_key(self.bv)
                if _RUNNING_SCANS.get(key) is self:
                    del _RUNNING_SCANS[key]

    def _progress(self, done: int, total: int) -> None:
        self.progress = f"{MENU}: scanning ({min(100, done * 100 // max(total, 1))}%)"

    def _run(self) -> None:
        options = self.options
        if not options.kinds():
            text = ("No string kinds are enabled, so there is nothing to scan for. Turn on at least one of the "
                    "'Scan for ...' settings under Settings > String Recognizers.")
            adapter.log("warn", text)
            _notify(text)
            return
        config = options.scan_config(self.bv)
        ranges = adapter.scan_ranges(self.bv, options.include_code)
        outcome = adapter.scan_view(self.bv, config, ranges, max_bytes=options.max_scan_bytes,
                                    progress=self._progress, cancelled=lambda: bool(self.cancelled))
        self.outcome = outcome
        if outcome.cancelled:
            adapter.log("warn", "scan cancelled; nothing was annotated")
            _notify("The scan was cancelled; nothing was annotated or stored.")
            return
        results = list(outcome.results)
        is_pe = adapter.is_pe(self.bv)
        kinds = [kind for kind in options.kinds() if is_pe or kind != "PE string tables"]
        if options.scan_string_tables and is_pe:
            results = resolve_overlaps(results + adapter.string_table_results(self.bv, config))
            if len(results) > config.max_results:
                results = results[:config.max_results]
                outcome.capped = True
        self.results = tuple(results)
        if not self.annotate:
            annotated = "nothing (report only; run 'Annotate Last Scan Results' to apply these results)"
        elif not options.annotates:
            annotated = f"nothing ({_ALL_OFF})"
        else:
            self.progress = f"{MENU}: annotating {len(results)} strings"
            annotated, self.summary = _apply_scan(self.bv, results, options)
            if self.summary.unrecorded:
                _notify(adapter.unrecorded_text(self.summary.unrecorded))
        endian = "big-endian" if config.byteorder == "big" else "little-endian"
        codepage, source = options.ansi_codepage_source(self.bv)
        info: Tuple[Tuple[str, str], ...] = (
            ("View", _view_name(self.bv)),
            ("Kinds", ", ".join(kinds) or "none for this view"),
            ("Target", f"{8 * config.ptrsize}-bit, {endian}" + (", Free Pascal layouts" if config.fpc else "")),
            ("ANSI code page", f"{codepage} ({config.ansi_encoding}; {source})"),
            ("std::string layout", f"{config.std_compiler}, {'/'.join(str(n) for n in config.std_char_sizes)}-byte "
                                   "characters" if options.scan_std_strings else "not scanned"),
            ("Scanned", f"{format_size(outcome.scanned)} of {format_size(outcome.total)}"
                        f"{' (stopped at the scan limit)' if outcome.limited else ''}"),
            ("Annotated", annotated),
        )
        if outcome.capped:
            info += (("Results", f"capped at {config.max_results}; later strings were dropped"),)
        adapter.store_scan(self.bv, results, info, outcome.truncated)
        with _LOCK:
            _LAST_SCANS[adapter.view_key(self.bv)] = (tuple(results), info)
        adapter.log("info", f"{len(results)} strings; annotated: {annotated}")
        if options.show_report:
            title = f"{MENU}: {_view_name(self.bv)}"
            context = [f"{key}: {value}" for key, value in info]
            hint = " Use 'Export Last Scan...' to save all of them."
            adapter.show_report(self.bv, title, results_markdown(results, title=title, context=context, more_hint=hint),
                                results_plaintext(results, title=title, context=context, more_hint=hint))


def _recover(writes: Sequence[Any], options: Options, opcodes: Optional[Tuple[Op, ...]], auto: bool) -> Tuple[
        Tuple[StackString, ...], Tuple[Any, ...]]:
    if auto:
        return recover_stack_strings_auto(writes, min_length=options.min_length,
                                          min_printable_ratio=options.min_printable_ratio)
    return recover_stack_strings(writes, opcodes=opcodes, min_length=options.min_length,
                                 min_printable_ratio=options.min_printable_ratio), ()


def _offer_analysis(bv: Any, func: Any, reason: str) -> None:
    text = f"{func.name}: {reason}."
    adapter.log("warn", text)
    if not adapter.ui_enabled():
        return
    if getattr(func, "analysis_skipped", False):
        if adapter.ask_yes_no(MENU, f"{text}\n\nAnalyze {func.name} now? Run the command again when the analysis "
                                    "has finished."):
            func.analysis_skipped = False
            try:
                func.reanalyze()
            except Exception as exc:
                adapter.log("debug", f"reanalysis request failed: {exc}")
        return
    adapter.show_message(MENU, text)


class StackStringsTask(bn.BackgroundTaskThread):
    """Recover (and optionally decode, or auto-decode) the stack strings of one function."""

    def __init__(self, bv: Any, func: Any, options: Optional[Options] = None,
                 opcodes: Optional[Tuple[Op, ...]] = None, auto: bool = False) -> None:
        super().__init__(f"{MENU}: stack strings of {func.name}", True)
        self.bv = bv
        self.func = func
        self.options = options or Options.from_settings(bv)
        self.opcodes = opcodes
        self.auto = auto
        self.strings: Tuple[StackString, ...] = ()
        self.decodings: Tuple[Any, ...] = ()
        self.completed = False

    def run(self) -> None:
        try:
            self._run()
        except Exception as exc:
            _failed(f"Stack-string recovery for {self.func.name}", exc)

    def _run(self) -> None:
        options = self.options
        func = self.func
        il, reason = adapter.function_il(func)
        if il is None:
            _offer_analysis(self.bv, func, reason)
            return
        collected = adapter.collect_stack_writes_detailed(self.bv, func, il=il, cancelled=lambda: bool(self.cancelled))
        if collected.cancelled:
            adapter.log("warn", f"{func.name}: stack-string recovery cancelled; nothing was annotated")
            return
        try:
            self.strings, self.decodings = _recover(collected.writes, options, self.opcodes, self.auto)
        except ParseError as exc:
            adapter.log("error", f"{func.name}: {exc}")
            _notify(f"Stack-string recovery for {func.name} failed: {exc}", error=True)
            return
        if options.add_comments:
            changed = adapter.apply_stack_strings(self.bv, func, self.strings)
            annotated = f"{changed} comments changed ({len(self.strings)} strings)"
        else:
            annotated = "nothing (addComments is off)"
        operations = format_opcodes(self.opcodes) if self.opcodes else ""
        adapter.log("info", f"{func.name}: {len(collected.writes)} constant stack writes, {len(self.strings)} strings"
                            f"{' after ' + operations if operations else ''}")
        if options.show_report:
            title = f"{MENU}: stack strings of {func.name}"
            context = [f"Function: {func.name} at {func.start:#x}", f"Constant stack writes: {len(collected.writes)}",
                       f"Annotated: {annotated}"]
            if collected.writable_loads:
                context.append(f"Loads from writable memory ignored (not constants): {collected.writable_loads}")
            if collected.capped:
                context.append("Stopped at the stack-write cap; later writes were not read")
            if operations:
                context.append(f"Decode operations: {operations}")
            if self.auto:
                context.append("Decode operations: detected per stack block (single-key xor / add / index)")
            text = stack_markdown(self.strings, title=title, context=context)
            if self.auto:
                text += auto_decoded_markdown(self.decodings)
            adapter.show_report(self.bv, title, text, text)
        self.completed = True


class AllStackStringsTask(bn.BackgroundTaskThread):
    """Recover the stack strings of every function, annotate them and show one report."""

    def __init__(self, bv: Any, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: stack strings of all functions", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.found: List[Tuple[Any, Tuple[StackString, ...]]] = []
        self.skipped: List[str] = []
        self.errors = 0
        self.completed = False

    def run(self) -> None:
        try:
            self._run()
        except Exception as exc:
            _failed("Stack-string recovery of all functions", exc)

    def _run(self) -> None:
        options = self.options
        functions = sorted(list(self.bv.functions), key=lambda f: f.start)
        examined = 0
        for index, func in enumerate(functions):
            if self.cancelled:
                break
            self.progress = f"{MENU}: stack strings ({index + 1}/{len(functions)})"
            il, reason = adapter.function_il(func)
            if il is None:
                self.skipped.append(f"{func.name}: {reason}")
                continue
            collected = adapter.collect_stack_writes_detailed(self.bv, func, il=il,
                                                              cancelled=lambda: bool(self.cancelled))
            if collected.cancelled:
                break
            examined += 1
            try:
                strings = recover_stack_strings(collected.writes, min_length=options.min_length,
                                                min_printable_ratio=options.min_printable_ratio)
            except ParseError as exc:
                self.errors += 1
                adapter.log("warn", f"{func.name}: {exc}")
                continue
            if strings:
                self.found.append((func, strings))
        cancelled = bool(self.cancelled)
        total = sum(len(strings) for _func, strings in self.found)
        if cancelled:
            annotated = "nothing (cancelled)"
        elif options.add_comments:
            changed = adapter.apply_stack_strings_many(self.bv, self.found)
            annotated = f"{changed} comments changed (one undo step)"
        else:
            annotated = "nothing (addComments is off)"
        adapter.log("info", f"stack strings: {total} in {len(self.found)} of {examined} functions examined; "
                            f"annotated: {annotated}")
        if cancelled:
            _notify(f"Stack-string recovery was cancelled after {examined} of {len(functions)} functions; "
                    "nothing was annotated.")
        if options.show_report:
            title = f"{MENU}: stack strings of {_view_name(self.bv)}"
            context = [f"Functions examined: {examined} of {len(functions)}" + (" (cancelled)" if cancelled else ""),
                       f"Functions with stack strings: {len(self.found)}", f"Stack strings: {total}",
                       f"Annotated: {annotated}"]
            if self.skipped:
                context.append(f"Skipped (no MLIL or analysis skipped): {len(self.skipped)}")
            if self.errors:
                context.append(f"Functions above the stack-write caps: {self.errors}")
            names = {item.address: func.name for func, strings in self.found for item in strings}
            flat = [item for _func, strings in self.found for item in strings]
            text = stack_markdown(flat, title=title, context=context, show_function=names)
            if self.skipped:
                text += "\n## Skipped functions\n\n" + "\n".join(f"- {md_escape(line)}" for line in self.skipped[:200])
                text += "\n" if len(self.skipped) <= 200 else f"\n- ... and {len(self.skipped) - 200} more\n"
            adapter.show_report(self.bv, title, text, text)
        self.completed = not cancelled


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def _ask_opcodes(bv: Any, title: str) -> Optional[Tuple[Op, ...]]:
    default = adapter.load_last_ops(bv)
    text = adapter.ask_text_default(_OPS_PROMPT, title, default, _OPS_HELP)
    if text is None or not text.strip():
        return None
    try:
        ops = parse_opcodes(text)
    except ParseError as exc:
        adapter.log("error", f"cannot use the operations {text!r}: {exc}")
        _notify(f"Cannot use these operations:\n{exc}", error=True)
        return None
    if not ops:
        adapter.log("warn", "no operations entered")
        return None
    adapter.save_last_ops(bv, text.strip())
    return ops


def _start_scan(bv: Any, annotate: bool) -> Optional[ScanTask]:
    key = adapter.view_key(bv)
    with _LOCK:
        running = _RUNNING_SCANS.get(key)
        if running is not None and not getattr(running, "finished", False):
            text = "A scan of this view is already running; wait for it to finish or cancel it first."
            adapter.log("warn", text)
            _notify(text)
            return None
        task = ScanTask(bv, Options.from_settings(bv), annotate)
        _RUNNING_SCANS[key] = task
    task.start()
    return task


def scan_view_command(bv: Any) -> Optional[ScanTask]:
    """Command: scan the whole view for the enabled string layouts and annotate them."""
    return _start_scan(bv, True)


def scan_report_only_command(bv: Any) -> Optional[ScanTask]:
    """Command: scan the whole view and report the strings without changing the database (except the report)."""
    return _start_scan(bv, False)


def annotate_last_command(bv: Any) -> Optional[adapter.ApplySummary]:
    """Command: annotate the results of the last scan with the current settings."""
    last = _last_scan(bv)
    results = last.results
    if not results:
        _notify("There are no stored scan results; run 'Scan View' or 'Scan View (Report Only)' first.")
        return None
    options = Options.from_settings(bv)
    if not options.annotates:
        text = f"Nothing was annotated: {_ALL_OFF}."
        adapter.log("warn", text)
        _notify(text)
        return None
    text, summary = _apply_scan(bv, results, options, partial=last.partial)
    adapter.log("info", f"annotated {len(results)} stored results: {text}")
    _notify(f"Annotated {len(results)} strings of the last scan: {text}.")
    return summary


def _pointer_results(bv: Any, address: int, config: ScanConfig) -> Tuple[List[RecognizedString], List[int]]:
    """Strings behind the constants of the instruction at ``address``."""
    found: List[RecognizedString] = []
    targets = adapter.operand_targets(bv, address)
    for target in targets:
        pointed = adapter.pointer_string(bv, target, config, True)
        candidates = (pointed,) if pointed is not None else adapter.recognize_at(bv, target, config)
        for result in candidates:
            if result not in found:
                found.append(result)
    return found, targets


def recognize_at_command(bv: Any, address: int) -> Tuple[RecognizedString, ...]:
    """Command: try every layout at ``address`` (or behind the operands of the instruction there) and annotate."""
    options = Options.from_settings(bv)
    config = options.scan_config(bv)
    in_code = bool(bv.get_functions_containing(address))
    context: List[str] = []
    if in_code:
        found, targets = _pointer_results(bv, address, config)
        results = tuple(found)
        context.append(f"{address:#x} is an instruction; tried the constants it references: "
                       + (", ".join(f"{t:#x}" for t in targets) or "none"))
        missing = (f"No string was found behind the constants of the instruction at {address:#x}.\n\n"
                   "Place the cursor on the string data (its first character or its header) in Linear or Hex "
                   "view, or on an instruction that references the string.")
    else:
        results = adapter.recognize_at(bv, address, config)
        target = adapter.pointer_at(bv, address)
        pointed = None if target is None else adapter.pointer_string(bv, target, config, True)
        if pointed is not None and pointed not in results:
            results = tuple(results) + (pointed,)
            context.append(f"The value at {address:#x} points at {target:#x}; the string there is listed too")
        missing = (f"No string layout matches the bytes at {address:#x}.\n\nThe command reads the bytes at the "
                   "cursor: place it on the string's first character or its header (Linear or Hex view), not on "
                   "code that references it.")
    if not results:
        adapter.log("info", missing.replace("\n\n", " "))
        _notify(missing)
        return results
    chosen: Optional[RecognizedString] = results[0]
    if len(results) > 1 and adapter.ui_enabled():
        labels = [f'{r.label} at {r.anchor:#x}: "{escape_text(r.value, 60)}"' for r in results]
        index = adapter.ask_choice(f"Several layouts match at {address:#x}. Annotate:", MENU, labels)
        chosen = None if index is None else results[index]
    if chosen is None:
        note = "Nothing annotated (choice cancelled)"
    elif not options.annotates:
        note = f"Nothing annotated: {_ALL_OFF}"
    else:
        summary = adapter.apply_results(bv, [chosen], comments=options.add_comments,
                                        define_types=options.define_data_vars, structures=options.define_structures,
                                        tags=options.add_tags)
        note = f"Annotated {chosen.label} at {chosen.anchor:#x}: {_summary_text(summary)}"
        if summary.unrecorded:
            _notify(adapter.unrecorded_text(summary.unrecorded))
    adapter.log("info", f"{address:#x}: {note}" + (f' "{escape_text(chosen.value)}"' if chosen is not None else ""))
    if options.show_report:
        text = recognition_markdown(address, results, context=context + [note])
        adapter.show_report(bv, f"{MENU}: {address:#x}", text, text)
    return results


def stack_strings_command(bv: Any, func: Any) -> StackStringsTask:
    """Command: rebuild the strings a function writes into its stack frame."""
    task = StackStringsTask(bv, func, Options.from_settings(bv))
    task.start()
    return task


def stack_strings_all_command(bv: Any) -> AllStackStringsTask:
    """Command: rebuild the stack strings of every function."""
    task = AllStackStringsTask(bv, Options.from_settings(bv))
    task.start()
    return task


def decode_stack_strings_command(bv: Any, func: Any) -> Optional[StackStringsTask]:
    """Command: rebuild the stack strings, decode them with user-supplied operations."""
    ops = _ask_opcodes(bv, f"{MENU}: decode stack strings of {func.name}")
    if ops is None:
        return None
    task = StackStringsTask(bv, func, Options.from_settings(bv), ops)
    task.start()
    return task


def decode_stack_strings_auto_command(bv: Any, func: Any) -> StackStringsTask:
    """Command: rebuild the stack strings, decode each block with the single-key operation that fits best."""
    task = StackStringsTask(bv, func, Options.from_settings(bv), auto=True)
    task.start()
    return task


def _annotate_decoded(bv: Any, start: int, strings: Sequence[DecodedString], operations: str,
                      options: Options) -> str:
    if not options.add_comments:
        return "nothing (addComments is off)"
    if not strings:
        return "nothing (no strings)"
    shown = list(strings[:MAX_DECODED_COMMENTS])
    changed = adapter.annotate_decoded(bv, start, shown, operations)
    extra = f"; the {len(strings) - len(shown)} further strings were not commented" if len(strings) > len(shown) else ""
    return f"{changed} comments changed, each at its string's address{extra}"


def _selection(bv: Any, start: int, length: int) -> bytes:
    if length > MAX_SELECTION:
        adapter.log("warn", f"decoding only the first {MAX_SELECTION:#x} of {length:#x} selected bytes")
    return adapter.read_range(bv, start, length, MAX_SELECTION)


def decode_range_command(bv: Any, start: int, length: int) -> Optional[List[DecodedString]]:
    """Command: decode the selected bytes with user-supplied operations."""
    ops = _ask_opcodes(bv, f"{MENU}: decode selection")
    if ops is None:
        return None
    options = Options.from_settings(bv)
    data = _selection(bv, start, length)
    decoded = decode_bytes(ops, data)
    strings = extract_strings(decoded, min_length=options.min_length, min_printable_ratio=options.min_printable_ratio)
    operations = format_opcodes(ops)
    annotated = _annotate_decoded(bv, start, strings, operations, options)
    adapter.log("info", f"{start:#x}: {len(data)} bytes decoded with {operations}: {len(strings)} strings")
    if options.show_report:
        context = [f"Annotated: {annotated}"]
        if length > len(data):
            context.append(f"Only the first {len(data)} of {length} selected bytes were decoded")
        text = decoded_markdown(start, len(data), operations, decoded, strings, context=context)
        adapter.show_report(bv, f"{MENU}: decoded {start:#x}", text, text)
    return strings


def decode_range_auto_command(bv: Any, start: int, length: int) -> Optional[List[DecodedString]]:
    """Command: find the single-key operation that turns the selection into text, then decode with it."""
    options = Options.from_settings(bv)
    data = _selection(bv, start, length)
    guesses = rank_decodings(data, min_length=options.min_length, min_printable_ratio=options.min_printable_ratio)
    if not guesses:
        text = (f"No single-key operation (xor_const, add, xor_index, add_index, sub_index) turns the "
                f"{len(data)} selected bytes at {start:#x} into text. Try 'Decode Selection...' with your own "
                "operations.")
        adapter.log("info", text)
        _notify(text)
        return None
    best = guesses[0]
    operations = format_opcodes(best.ops)
    decoded = decode_bytes(best.ops, data)
    strings = extract_strings(decoded, min_length=options.min_length, min_printable_ratio=options.min_printable_ratio)
    annotated = _annotate_decoded(bv, start, strings, operations, options)
    adapter.log("info", f"{start:#x}: detected {operations}: {len(strings)} strings")
    if options.show_report:
        context = [f"Detected operations: {operations} (text bytes {best.baseline} before, {best.coverage} after)",
                   f"Annotated: {annotated}"]
        for other in guesses[1:]:
            context.append(f"Also possible: {format_opcodes(other.ops)} (text bytes {other.coverage})")
        text = decoded_markdown(start, len(data), operations, decoded, strings, context=context)
        adapter.show_report(bv, f"{MENU}: decoded {start:#x}", text, text)
    return strings


def show_last_report_command(bv: Any) -> str:
    """Command: show the stored report of the last view scan."""
    last = _last_scan(bv)
    results = last.results
    title = f"{MENU}: last scan of {_view_name(bv)}"
    context = [f"{key}: {value}" for key, value in last.info]
    if not last.info:
        context.append("No scan has been stored in this database yet; run 'Scan View' first.")
    elif not last.in_session:
        context.append(f"Loaded {_stored_note(last)}")
    hint = " Use 'Export Last Scan...' to save all of them."
    markdown = results_markdown(results, title=title, context=context, more_hint=hint)
    adapter.show_report(bv, title, markdown, results_plaintext(results, title=title, context=context,
                                                               more_hint=hint))
    return markdown


def export_last_command(bv: Any) -> Optional[str]:
    """Command: save the last scan's results as CSV or JSON."""
    last = _last_scan(bv)
    results, info = last.results, last.info
    if not results:
        _notify("There are no scan results to export; run 'Scan View' or 'Scan View (Report Only)' first.")
        return None
    default = f"{Path(_view_name(bv)).stem}-strings.csv"
    path = adapter.ask_save_filename("Export the last scan (.csv or .json)", "CSV (*.csv);;JSON (*.json)", default)
    if path is None:
        return None
    if not Path(path).suffix:
        path += ".csv"
    as_json = path.lower().endswith(".json")
    text = results_json(results, info) if as_json else results_csv(results)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    note = "" if last.in_session else f" ({_stored_note(last)})"
    message = f"Exported {len(results)} strings to {path}{note}."
    adapter.log("info", message)
    _notify(message)
    return path


def clear_command(bv: Any) -> Optional[adapter.ClearSummary]:
    """Command: remove the comment lines, tags and (optionally) data variables String Recognizers added."""
    remove_vars = True
    if adapter.ui_enabled():
        index = adapter.ask_choice("Remove what String Recognizers added to this database?", MENU,
                                   ["Comments, tags, data variables and structure types (data variables you did "
                                    "not change; types nothing else uses)",
                                    "Comments and tags only (keep the data variables and structure types)"])
        if index is None:
            return None
        remove_vars = index == 0
    summary = adapter.clear_annotations(bv, data_vars=remove_vars, tags=True)
    text = (f"Removed the String Recognizers comment lines at {summary.comments} addresses, the tags at "
            f"{summary.tags} addresses, {summary.data_vars} data variables and {summary.types} structure types.")
    if summary.kept_data_vars:
        text += f" {summary.kept_data_vars} data variables you changed since were kept."
    if summary.types_in_use:
        text += (f" The structure types {', '.join(summary.types_in_use)} were kept because something else still "
                 "uses them.")
    if summary.types_changed:
        text += f" The structure types {', '.join(summary.types_changed)} you changed since were kept."
    if summary.types_failed:
        text += f" The structure types {', '.join(summary.types_failed)} could not be removed (see the log)."
    if not remove_vars:
        text += " Data variables and structure types were kept."
    if summary.incomplete:
        text += (" Some annotations were never recorded because the annotation index was full when they were "
                 "made, so they could not be removed.")
    adapter.log("info", text)
    _notify(text)
    return summary


def _has_view(bv: Any) -> bool:
    return bv is not None


def _has_address(bv: Any, address: Any) -> bool:
    return bv is not None and isinstance(address, int)


def _has_function(bv: Any, func: Any) -> bool:
    return bv is not None and func is not None


def _has_range(bv: Any, start: Any, length: Any) -> bool:
    return bv is not None and isinstance(start, int) and isinstance(length, int) and length > 0


COMMANDS = (
    ("register", "Scan View",
     "Find Delphi strings and RTTI names, UNICODE_STRING/ANSI_STRING, PE string tables and the other enabled "
     "layouts, and annotate them",
     scan_view_command, _has_view),
    ("register", "Scan View (Report Only)",
     "Find the enabled string layouts and show the report without adding comments, types or tags",
     scan_report_only_command, _has_view),
    ("register", "Annotate Last Scan Results",
     "Add comments, data variables and tags for the results of the last scan",
     annotate_last_command, _has_view),
    ("register_for_address", "Recognize String at Address",
     "Try every supported string layout at this address (or behind the constants of this instruction) and "
     "annotate the match",
     recognize_at_command, _has_address),
    ("register_for_function", "Recover Stack Strings",
     "Rebuild the strings this function writes into its stack frame with constant stores",
     stack_strings_command, _has_function),
    ("register_for_function", "Decode Stack Strings...",
     "Rebuild this function's stack strings and decode them with operations you enter",
     decode_stack_strings_command, _has_function),
    ("register_for_function", "Decode Stack Strings (Auto-Detect)",
     "Rebuild this function's stack strings and decode each block with the single-key xor/add/index operation "
     "that turns it into text",
     decode_stack_strings_auto_command, _has_function),
    ("register", "Recover Stack Strings (All Functions)",
     "Rebuild the stack strings of every function in a cancellable background task and list them in one report",
     stack_strings_all_command, _has_view),
    ("register_for_range", "Decode Selection...",
     "Decode the selected bytes with operations you enter and list the strings",
     decode_range_command, _has_range),
    ("register_for_range", "Decode Selection (Auto-Detect)",
     "Find the single-key xor/add/index operation that turns the selected bytes into text and decode them",
     decode_range_auto_command, _has_range),
    ("register", "Show Last Scan Report",
     "Show the stored result of the last Scan View",
     show_last_report_command, _has_view),
    ("register", "Export Last Scan...",
     "Save every result of the last scan as CSV or JSON",
     export_last_command, _has_view),
    ("register", "Clear Annotations...",
     "Remove the comment lines, tags, data variables and structure types String Recognizers added",
     clear_command, _has_view),
)


def _hlil_flag(name: str, view: Any) -> bool:
    try:
        settings = bn.Settings()
        if not settings.contains(_key(name)):
            return bool(_DEFAULTS[name])
        return bool(settings.get_bool(_key(name), view))
    except Exception:
        return bool(_DEFAULTS[name])


def _hlil_config(view: Any) -> ScanConfig:
    """The view's scan configuration (code pages, printable ratio, ...), re-read at most every few seconds."""
    key = adapter.view_key(view)
    now = time.monotonic()
    with _LOCK:
        cached = _HLIL_CACHE.get(key)
    if cached is not None and now - cached[0] < HLIL_CONFIG_TTL:
        return cached[1]
    try:
        config = Options.from_settings(view).scan_config(view)
    except Exception as exc:  # never let a bad view break decompilation
        adapter.log("debug", f"decompiler recognizer falls back to defaults: {exc}")
        config = ScanConfig(ptrsize=adapter.pointer_size(view))
    with _LOCK:
        _HLIL_CACHE[key] = (now, config)
    return config


def _register_recognizer() -> None:
    global _RECOGNIZER
    recognizer = adapter.make_hlil_recognizer(lambda view: _hlil_flag("hlilRecognizer", view), _hlil_config,
                                              lambda view: _hlil_flag("hlilShortStrings", view),
                                              lambda view: _hlil_flag("hlilIntegerConstants", view))
    if recognizer is None:
        adapter.log("info", "this Binary Ninja version has no string recognizer API; decompiler rendering is off")
        return
    recognizer.register()
    _RECOGNIZER = recognizer


def _reset_caches() -> None:
    """Forget the per-view caches (running scans, last results, detections, decompiler settings)."""
    with _LOCK:
        _RUNNING_SCANS.clear()
        _LAST_SCANS.clear()
        _DETECTED.clear()
        _HLIL_CACHE.clear()


def register() -> None:
    """Register settings, commands and the decompiler string recognizer once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    _register_settings()
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
    try:
        _register_recognizer()
    except Exception:
        adapter.log("error", f"the decompiler string recognizer could not be registered:\n{traceback.format_exc()}")

