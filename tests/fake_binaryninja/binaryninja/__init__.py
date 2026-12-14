"""Offline stand-in for the parts of the Binary Ninja Python API this plugin uses (tests only).

Signatures follow the real API (Binary Ninja 6.0 Python sources; checked by
``tests/test_fake_api_conformance.py`` when an installation is present) so
that wrong argument lists fail here as they would in the product.
Module-level lists record what the plugin did; ``_reset_all()`` clears all
shared state between tests.
"""

from __future__ import annotations

import enum
import json
import re
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence

# --------------------------------------------------------------------------- enums (names and values as the public
# Binary Ninja Python API defines them, for the enums this stand-in models; interface values only, no API code)


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class FindFlag(enum.IntFlag):
    FindCaseSensitive = 0
    FindCaseInsensitive = 1
    FindIgnoreWhitespace = 2


class FunctionUpdateType(enum.IntEnum):
    UserFunctionUpdate = 0
    FullAutoFunctionUpdate = 1
    IncrementalAutoFunctionUpdate = 2


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class StringType(enum.IntEnum):
    AsciiString = 0
    Utf16String = 1
    Utf32String = 2
    Utf8String = 3


class DerivedStringLocationType(enum.IntEnum):
    DataBackedStringLocation = 0
    CodeStringLocation = 1


class TypeClass(enum.IntEnum):
    VoidTypeClass = 0
    BoolTypeClass = 1
    IntegerTypeClass = 2
    FloatTypeClass = 3
    StructureTypeClass = 4
    EnumerationTypeClass = 5
    PointerTypeClass = 6
    ArrayTypeClass = 7
    FunctionTypeClass = 8
    VarArgsTypeClass = 9
    ValueTypeClass = 10
    NamedTypeReferenceClass = 11
    WideCharTypeClass = 12
    FragmentTypeClass = 13


class VariableSourceType(enum.IntEnum):
    StackVariableSourceType = 0
    RegisterVariableSourceType = 1
    FlagVariableSourceType = 2
    CompositeReturnValueSourceType = 3
    CompositeParameterSourceType = 4


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3
    ExternalPointerValue = 4
    StackFrameOffset = 5
    ReturnAddressValue = 6
    ImportedAddressValue = 7
    ConstantDataValue = 32768


class MediumLevelILOperation(enum.IntEnum):
    MLIL_NOP = 0
    MLIL_SET_VAR = 1
    MLIL_SET_VAR_FIELD = 2
    MLIL_SET_VAR_SPLIT = 3
    MLIL_LOAD = 6
    MLIL_LOAD_STRUCT = 7
    MLIL_STORE = 8
    MLIL_STORE_STRUCT = 9
    MLIL_VAR = 10
    MLIL_VAR_FIELD = 11
    MLIL_ADDRESS_OF = 13
    MLIL_ADDRESS_OF_FIELD = 14
    MLIL_CONST = 17
    MLIL_CONST_DATA = 18
    MLIL_CONST_PTR = 19
    MLIL_ADD = 23
    MLIL_SUB = 25
    MLIL_XOR = 29
    MLIL_CALL = 56
    MLIL_RET = 64


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}
RECOGNIZERS: List[Any] = []
CUSTOM_STRING_TYPES: List[Any] = []


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def _reset_all() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    RECOGNIZERS.clear()
    CUSTOM_STRING_TYPES.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()
    StringRecognizer._registered_recognizers = []


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable,
                           is_valid: Optional[Callable] = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable,
                              is_valid: Optional[Callable] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings; values are stored per (key, resource id)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}
    fail_reads = False  # tests: make every getter raise

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self.instance_id = instance_id or "default"

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}
        cls.fail_reads = False

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        if "enum" in props and props.get("default") not in props["enum"]:
            raise ValueError(f"setting {key}: default is not one of the enum values")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        if Settings.fail_reads:
            raise RuntimeError("settings unavailable")
        props = self._schema[key]
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return self._values[(key, scope)]
        return props.get("default")

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, resource, "number"))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, "number"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_double(self, key: str, value: float, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, value, resource, "number")

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, value, resource, "number")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, value, resource, "string")


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: List[str] = [initial_progress_text]

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("this task was already started")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    """Like the real API this returns ``bytes`` (a ``c_char_p`` value), or ``None`` when cancelled."""
    value = _answer("get_text_line_input", (prompt, title))
    return value.encode("utf-8") if isinstance(value, str) else value


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    """Like the real API (interaction.py), every choice is encoded with 'charmap' (Latin-1): other characters
    raise UnicodeEncodeError."""
    for choice in choices:
        str(choice).encode("charmap")
    return _answer("get_choice_input", (prompt, title, list(choices)))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    """Records the message; the answer is scripted with ``queue_response("show_message_box", ...)`` (default OK)."""
    MESSAGES.append((title, text, buttons, icon))
    queue = RESPONSES.get("show_message_box")
    return queue.pop(0) if queue else MessageBoxButtonResult.OKButton


class LabelField:
    def __init__(self, text: str) -> None:
        self.text = text


class TextLineField:
    """Like the real field, ``result`` holds the entered text after ``get_form_input`` returned True."""

    def __init__(self, prompt: str, default: Optional[str] = None) -> None:
        self.prompt = prompt
        self.default = default
        self.result: Any = None


def get_form_input(fields: List[Any], title: str) -> bool:
    """The scripted answer (``queue_response("get_form_input", text)``) fills the first TextLineField.

    ``None`` (or no scripted answer) cancels the form, like closing the dialog.
    """
    value = _answer("get_form_input", (tuple(fields), title))
    if value is None:
        return False
    entry = next(field for field in fields if isinstance(field, TextLineField))
    entry.result = value.encode("utf-8") if isinstance(value, str) else value
    return True


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("get_save_filename_input", (prompt, ext, default_name))


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((None, title, contents, contents))


# --------------------------------------------------------------------------- types


class Type:
    type_class = TypeClass.VoidTypeClass
    width = 0

    @staticmethod
    def void() -> "VoidType":
        return VoidType()

    @staticmethod
    def char(alternate_name: str = "") -> "CharType":
        return CharType()

    @staticmethod
    def int(width: int, sign: bool = True, alternate_name: str = "") -> "IntegerType":
        return IntegerType(width, sign)

    @staticmethod
    def wide_char(width: int, alternate_name: str = "") -> "WideCharType":
        return WideCharType(width)

    @staticmethod
    def array(type: "Type", count: int) -> "ArrayType":
        return ArrayType(type, count)

    @staticmethod
    def pointer(arch: Any, type: "Type", const: bool = False, volatile: bool = False, ref_type: Any = None,
                width: Optional[int] = None) -> "PointerType":
        return PointerType(type, width or getattr(arch, "address_size", 8))

    @staticmethod
    def named_type_from_registered_type(view: "BinaryView", name: Any) -> "NamedTypeReferenceType":
        registered = view.get_type_by_name(str(name))
        if registered is None:
            raise ValueError(f"no type named {name}")
        return NamedTypeReferenceType(str(name), registered.width)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Type) and str(self) == str(other)

    def __hash__(self) -> int:
        return hash(str(self))


class VoidType(Type):
    def __str__(self) -> str:
        return "void"


class IntegerType(Type):
    type_class = TypeClass.IntegerTypeClass

    def __init__(self, width: int, sign: bool = True) -> None:
        self.width = width
        self.signed = sign

    def __str__(self) -> str:
        return f"{'' if self.signed else 'u'}int{8 * self.width}_t"


class CharType(IntegerType):
    def __init__(self) -> None:
        super().__init__(1, True)

    def __str__(self) -> str:
        return "char"


class WideCharType(Type):
    type_class = TypeClass.WideCharTypeClass

    def __init__(self, width: int) -> None:
        self.width = width

    def __str__(self) -> str:
        return f"wchar{8 * self.width}"


class ArrayType(Type):
    type_class = TypeClass.ArrayTypeClass

    def __init__(self, element: Type, count: int) -> None:
        self.element_type = element
        self.count = count
        self.width = element.width * count

    def __str__(self) -> str:
        return f"{self.element_type}[{self.count:#x}]"


class PointerType(Type):
    type_class = TypeClass.PointerTypeClass

    def __init__(self, target: Type, width: int = 8) -> None:
        self.target = target
        self.width = width

    def __str__(self) -> str:
        return f"{self.target}*"


class QualifiedName:
    def __init__(self, name: str) -> None:
        self.name = name

    def __str__(self) -> str:
        return self.name


class TypeReferenceSource:
    """A type that refers to another one (``get_type_refs_for_type``)."""

    def __init__(self, name: QualifiedName, offset: int = 0) -> None:
        self.name = name
        self.offset = offset


class ReferenceSource:
    """A code reference (``get_code_refs_for_type``)."""

    def __init__(self, function: Any = None, arch: Any = None, address: int = 0) -> None:
        self.function = function
        self.arch = arch
        self.address = address


class NamedTypeReferenceType(Type):
    type_class = TypeClass.NamedTypeReferenceClass

    def __init__(self, name: str, width: int = 0) -> None:
        self.name = QualifiedName(name)
        self.width = width

    def __str__(self) -> str:
        return str(self.name)


class StructureType(Type):
    type_class = TypeClass.StructureTypeClass

    def __init__(self, width: int, name: Optional[str] = None) -> None:
        self.width = width
        self.registered_name = None if name is None else NamedTypeReferenceType(name, width)

    def __str__(self) -> str:
        return f"struct {self.registered_name or '<anonymous>'}"


class UserStructureType(StructureType):
    """A type defined from C source by ``define_user_type`` (the fake does not compute its layout)."""

    def __init__(self, name: str, source: str, width: int = 0) -> None:
        super().__init__(width, name)
        self.source = source


class FunctionTypeStub(Type):
    type_class = TypeClass.FunctionTypeClass

    def __str__(self) -> str:
        return "void ()"


# --------------------------------------------------------------------------- string recognizers


class CustomStringType:
    def __init__(self, handle: Any = None) -> None:
        self.handle = handle
        self.name = ""
        self.string_prefix = ""
        self.string_postfix = ""

    @staticmethod
    def register(name: str, string_prefix: str = "", string_postfix: str = "") -> "CustomStringType":
        custom = CustomStringType()
        custom.name = name
        custom.string_prefix = string_prefix
        custom.string_postfix = string_postfix
        CUSTOM_STRING_TYPES.append(custom)
        return custom

    def __repr__(self) -> str:
        return f"<CustomStringType: {self.name}>"


class DerivedStringLocation:
    def __init__(self, location_type: DerivedStringLocationType, address: int, length: int) -> None:
        self.location_type = location_type
        self.address = address
        self.length = length


class DerivedString:
    def __init__(self, value: Any, location: Optional[DerivedStringLocation], custom_type: Optional[CustomStringType]):
        if isinstance(value, str):
            value = value.encode("utf-8")
        self.value = bytes(value)
        self.location = location
        self.custom_type = custom_type


class StringRecognizer:
    _registered_recognizers: List[Any] = []
    recognizer_name: Optional[str] = None

    def __init__(self, handle: Any = None) -> None:
        self.handle = handle

    def register(self) -> None:
        if self.__class__.recognizer_name is None:
            raise ValueError("the recognizer class needs a recognizer_name")
        self.__class__._registered_recognizers.append(self)
        RECOGNIZERS.append(self)

    @property
    def name(self) -> Optional[str]:
        return self.__class__.recognizer_name

    def is_valid_for_type(self, func: Any, type: Any) -> bool:
        return True

    def recognize_constant(self, instr: Any, type: Any, val: int) -> Optional[DerivedString]:
        return None

    def recognize_constant_pointer(self, instr: Any, type: Any, val: int) -> Optional[DerivedString]:
        return None

    def recognize_extern_pointer(self, instr: Any, type: Any, val: int, offset: int) -> Optional[DerivedString]:
        return None

    def recognize_import(self, instr: Any, type: Any, val: int) -> Optional[DerivedString]:
        return None


class HighLevelILFunction:
    def __init__(self, view: "BinaryView") -> None:
        self._view = view

    @property
    def view(self) -> "BinaryView":
        return self._view


class HighLevelILInstruction:
    def __init__(self, function: HighLevelILFunction) -> None:
        self.function = function


# --------------------------------------------------------------------------- IL


class Variable:
    def __init__(self, func: Any, source_type: VariableSourceType, index: int, storage: int) -> None:
        self._function = func
        self._source_type = int(source_type)
        self.index = index
        self.storage = storage

    @property
    def source_type(self) -> VariableSourceType:
        return VariableSourceType(self._source_type)

    @property
    def name(self) -> str:
        if self.source_type == VariableSourceType.StackVariableSourceType:
            return f"var_{-self.storage:x}" if self.storage < 0 else f"arg_{self.storage:x}"
        return f"reg_{self.storage}"


class RegisterValue:
    def __init__(self, type: RegisterValueType = RegisterValueType.UndeterminedValue, value: int = 0) -> None:
        self.type = type
        self.value = value


class ConstantReference:
    def __init__(self, value: int, size: int, pointer: bool, intermediate: bool) -> None:
        self.value = value
        self.size = size
        self.pointer = pointer
        self.intermediate = intermediate


class ConstantData:
    def __init__(self, data: bytes) -> None:
        self._data = data

    @property
    def data(self) -> bytes:
        return self._data


class MediumLevelILInstruction:
    """Operand attributes (``dest``, ``src``, ``offset``, ``constant``, ...) are passed as keywords."""

    def __init__(self, operation: MediumLevelILOperation, address: int = 0, size: int = 0, *,
                 value: Optional[RegisterValue] = None, **operands: Any) -> None:
        self.operation = operation
        self.address = address
        self.size = size
        self.value = value if value is not None else RegisterValue()
        for name, operand in operands.items():
            setattr(self, name, operand)


class MediumLevelILFunction:
    def __init__(self, instructions: Sequence[MediumLevelILInstruction] = ()) -> None:
        self._instructions = list(instructions)

    @property
    def instructions(self) -> Iterator[MediumLevelILInstruction]:
        yield from self._instructions


# --------------------------------------------------------------------------- core objects


class Architecture:
    def __init__(self, name: str, address_size: int = 8) -> None:
        self.name = name
        self.address_size = address_size


class Platform:
    def __init__(self, name: str, arch: Optional[Architecture] = None) -> None:
        self.name = name
        self.arch = arch


class FileMetadata:
    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self.session_id = 1


class AddressRange:
    def __init__(self, start: int, end: int) -> None:
        self.start = start
        self.end = end


class Segment:
    def __init__(self, start: int, end: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable) -> None:
        self.start = start
        self.end = end
        self.flags = int(flags)

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)

    @property
    def readable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentWritable)


class Section:
    def __init__(self, name: str, start: int, end: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self.name = name
        self.start = start
        self.end = end
        self.semantics = semantics

    @property
    def length(self) -> int:
        return self.end - self.start


class Symbol:
    def __init__(self, sym_type: SymbolType, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None,
                 ordinal: int = 0) -> None:
        self.type = sym_type
        self.address = addr
        self.name = short_name
        self.short_name = short_name
        self.full_name = full_name or short_name
        self.raw_name = raw_name or short_name
        self.auto = False


class DataVariable:
    def __init__(self, view: "BinaryView", address: int, type: Type, auto_discovered: bool) -> None:
        self.view = view
        self.address = address
        self.type = type
        self.auto_discovered = auto_discovered


class Function:
    def __init__(self, view: "BinaryView", start: int, end: Optional[int] = None, *, name: Optional[str] = None,
                 mlil: Any = None) -> None:
        self._view = view
        self._start = start
        self._end = end if end is not None else start + 1
        self.address_ranges = [AddressRange(start, self._end)]
        self._name = name or f"sub_{start:x}"
        self._mlil = mlil
        self.comments: Dict[int, str] = {}
        self.mlil_requests = 0
        self.constants: Dict[int, List[ConstantReference]] = {}  # test helper: instruction -> constants
        self._analysis_skipped = False
        self.reanalyzed = 0

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        return self._name

    @property
    def arch(self) -> Optional[Architecture]:
        return self._view.arch

    @property
    def mlil(self) -> Optional[MediumLevelILFunction]:
        self.mlil_requests += 1
        if isinstance(self._mlil, Exception):
            raise self._mlil
        return self._mlil

    @property
    def mlil_if_available(self) -> Optional[MediumLevelILFunction]:
        return None if isinstance(self._mlil, Exception) else self._mlil

    @property
    def analysis_skipped(self) -> bool:
        return self._analysis_skipped

    @analysis_skipped.setter
    def analysis_skipped(self, skip: bool) -> None:
        self._analysis_skipped = bool(skip)

    def reanalyze(self, update_type: FunctionUpdateType = FunctionUpdateType.UserFunctionUpdate) -> None:
        self.reanalyzed += 1

    def get_constants_referenced_by(self, addr: int, arch: Optional[Architecture] = None) -> List[ConstantReference]:
        return list(self.constants.get(addr, []))

    def contains(self, addr: int) -> bool:
        return any(r.start <= addr < r.end for r in self.address_ranges)

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self._view.mutations.append(("function_comment", addr))
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)


class BinaryView:
    """Bytearray-backed view with the subset of BinaryView the plugin uses."""

    def __init__(self, data: bytes = b"", *, start: int = 0, address_size: int = 8,
                 endianness: Endianness = Endianness.LittleEndian, segments: Optional[Sequence[Segment]] = None,
                 sections: Optional[Sequence[Section]] = None, view_type: str = "PE", filename: str = "sample.exe",
                 platform: Optional[Platform] = None, arch: Optional[str] = "x86_64") -> None:
        self._data = bytearray(data)
        self._start = start
        self._address_size = address_size
        self._endianness = endianness
        self.arch = Architecture(arch, address_size) if arch else None
        self.platform = platform
        self.view_type = view_type
        self.file = FileMetadata(filename)
        self.segments = list(segments) if segments is not None else [
            Segment(start, start + len(data), SegmentFlag.SegmentReadable | SegmentFlag.SegmentWritable)]
        self.sections = {s.name: s for s in (sections or [])}
        self.comments: Dict[int, str] = {}
        self.data_vars: Dict[int, DataVariable] = {}
        self.functions: List[Function] = []
        self.metadata: Dict[str, Any] = {}
        self._symbols: Dict[int, Symbol] = {}
        self.undo_groups = 0
        self.mutations: List[tuple] = []
        self.reads: List[tuple] = []
        self.fail_reads_at: set = set()
        self.types: Dict[str, Type] = {}
        self.library_types: Dict[str, Type] = {}  # test helper: what import_library_type can provide
        self.tag_types: Dict[str, "TagType"] = {}
        self.tags: Dict[int, List["Tag"]] = {}
        self.code_type_refs: Dict[str, List[ReferenceSource]] = {}  # test helper: code using a type
        self.stale_type_refs: Dict[str, List[int]] = {}  # test helper: data references that lag behind

    # -- geometry / bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    @property
    def address_size(self) -> int:
        return self._address_size

    @property
    def endianness(self) -> Endianness:
        return self._endianness

    def __len__(self) -> int:
        return len(self._data)

    def _mapped(self, addr: int) -> bool:
        if not self._start <= addr < self.end:
            return False
        return any(s.start <= addr < s.end for s in self.segments)

    def read(self, addr: int, length: int) -> bytes:
        """At most ``length`` bytes; stops at the first unmapped byte (empty when ``addr`` is unmapped)."""
        self.reads.append((addr, length))
        if addr in self.fail_reads_at:
            raise RuntimeError("read failed")
        if length <= 0 or not self._mapped(addr):
            return b""
        end = addr
        limit = addr + length
        while end < limit and self._mapped(end):
            segment_end = min(s.end for s in self.segments if s.start <= end < s.end)
            end = min(limit, segment_end, self.end)
        return bytes(self._data[addr - self._start:end - self._start])

    def write(self, addr: int, data: bytes, except_on_relocation: bool = True) -> int:
        if not self._mapped(addr):
            return 0
        count = min(len(data), self.end - addr)
        self._data[addr - self._start:addr - self._start + count] = data[:count]
        self.mutations.append(("write", addr))
        return count

    def get_segment_at(self, addr: int) -> Optional[Segment]:
        return next((s for s in self.segments if s.start <= addr < s.end), None)

    # -- comments
    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.mutations.append(("comment", addr))
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    # -- data variables
    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self.data_vars.get(addr)

    def define_user_data_var(self, addr: int, var_type: Any, name: Optional[Any] = None) -> Optional[DataVariable]:
        if not isinstance(var_type, Type):
            raise TypeError("the data variable type has to be a Type object")
        var = DataVariable(self, addr, var_type, False)
        self.data_vars[addr] = var
        self.mutations.append(("data_var", addr))
        return var

    def define_auto_data_var(self, addr: int, var_type: Type) -> DataVariable:
        """Test helper (not the real API name): an analysis-defined data variable."""
        var = DataVariable(self, addr, var_type, True)
        self.data_vars[addr] = var
        return var

    def undefine_user_data_var(self, addr: int) -> None:
        self.data_vars.pop(addr, None)
        self.mutations.append(("undefine_data_var", addr))

    # -- types
    def get_type_by_name(self, name: Any) -> Optional[Type]:
        return self.types.get(str(name))

    def import_library_type(self, name: str, lib: Any = None) -> Optional[Type]:
        found = self.library_types.get(name)
        if found is None:
            return None
        self.types[name] = found
        return NamedTypeReferenceType(name, found.width)

    def define_user_type(self, name: Any, type_obj: Any) -> None:
        if isinstance(type_obj, str):
            source = type_obj.strip()
            if not (source.startswith("struct ") and source.endswith("}")) or source.count("{") != source.count("}"):
                raise SyntaxError(f"cannot parse type: {type_obj!r}")
            if name is None:
                name = source.split()[1]
            type_obj = UserStructureType(str(name), source)
        if name is None:
            raise ValueError("a type name is required unless type_obj is C source that names the type")
        self.types[str(name)] = type_obj
        self.mutations.append(("type", str(name)))

    def undefine_user_type(self, name: Any) -> None:
        self.types.pop(str(name), None)
        self.mutations.append(("undefine_type", str(name)))

    def get_data_refs_for_type(self, name: str, max_items: Optional[int] = None) -> Iterator[int]:
        """Addresses of data variables typed ``name`` (plus ``stale_type_refs``, a test helper for lagging lists)."""
        found = [addr for addr, var in sorted(self.data_vars.items()) if str(var.type) == str(name)]
        found += [addr for addr in self.stale_type_refs.get(str(name), ()) if addr not in found]
        yield from found[:max_items] if max_items is not None else found

    def get_code_refs_for_type(self, name: str, max_items: Optional[int] = None) -> Iterator["ReferenceSource"]:
        refs = list(self.code_type_refs.get(str(name), ()))  # test helper: code that uses the type
        yield from refs[:max_items] if max_items is not None else refs

    def get_type_refs_for_type(self, name: Any, max_items: Optional[int] = None) -> List["TypeReferenceSource"]:
        """User types whose C source names ``name`` (a whole word)."""
        pattern = re.compile(rf"\b{re.escape(str(name))}\b")
        refs = [TypeReferenceSource(QualifiedName(other), 0) for other, type_obj in sorted(self.types.items())
                if other != str(name) and pattern.search(getattr(type_obj, "source", ""))]
        return refs[:max_items] if max_items is not None else refs

    # -- tags
    def create_tag_type(self, name: str, icon: str) -> "TagType":
        tag_type = TagType(name, icon)
        self.tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional["TagType"]:
        return self.tag_types.get(name)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        if tag_type_name not in self.tag_types:
            raise ValueError(f"unknown tag type {tag_type_name}")
        self.tags.setdefault(addr, []).append(Tag(self.tag_types[tag_type_name], data))
        self.mutations.append(("tag", addr))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List["Tag"]:
        return list(self.tags.get(addr, []))

    def remove_user_data_tags_of_type(self, addr: int, tag_type: str) -> None:
        kept = [tag for tag in self.tags.get(addr, []) if tag.type.name != tag_type]
        if kept:
            self.tags[addr] = kept
        else:
            self.tags.pop(addr, None)

    # -- search
    def find_next_data(self, start: int, data: bytes, flags: FindFlag = FindFlag.FindCaseSensitive) -> Optional[int]:
        index = self._data.find(bytes(data), max(0, start - self._start))
        return None if index < 0 else self._start + index

    # -- functions
    def add_fake_function(self, start: int, end: Optional[int] = None, **kwargs: Any) -> Function:
        func = Function(self, start, end, **kwargs)
        self.functions.append(func)
        return func

    def get_function_at(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        return next((f for f in self.functions if f.start == addr), None)

    def get_functions_containing(self, addr: int, plat: Optional[Platform] = None) -> List[Function]:
        return [f for f in self.functions if f.contains(addr)]

    # -- symbols
    @property
    def symbols(self) -> Dict[str, List[Symbol]]:
        mapping: Dict[str, List[Symbol]] = {}
        for sym in sorted(self._symbols.values(), key=lambda item: (item.address, item.name)):
            mapping.setdefault(sym.name, []).append(sym)
        return mapping

    def define_user_symbol(self, sym: Symbol) -> None:
        if not isinstance(sym, Symbol):
            raise TypeError("the symbol has to be a Symbol object")
        self._symbols[sym.address] = sym
        self.mutations.append(("symbol", sym.address))

    def undefine_user_symbol(self, sym: Symbol) -> None:
        if self._symbols.get(sym.address) is sym:
            del self._symbols[sym.address]

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        return self._symbols.get(addr)

    def get_symbols_by_name(self, name: str, namespace: Any = None,
                            ordered_filter: Optional[List[SymbolType]] = None) -> List[Symbol]:
        found = [sym for sym in self._symbols.values()
                 if sym.name == name and (ordered_filter is None or sym.type in ordered_filter)]
        return sorted(found, key=lambda sym: sym.address)

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None,
                    namespace: Any = None) -> List[Symbol]:
        lo = self.start if start is None else start
        hi = self.end if length is None else lo + length
        return sorted((sym for sym in self._symbols.values() if lo <= sym.address < hi), key=lambda sym: sym.address)

    # -- metadata
    def query_metadata(self, key: str) -> Any:
        return self.metadata[key]  # KeyError when absent, like the real API

    def store_metadata(self, key: str, md: Any,
                       flags: Any = MetadataStoreFlag.MetadataStorePersistent | MetadataStoreFlag.MetadataStoreMarksAnalysisChanged,
                       isAuto: Optional[bool] = None) -> None:
        if not isinstance(md, (str, int, float, bytes, list, dict)):
            raise TypeError("this value cannot be stored as metadata")
        self.metadata[key] = md
        self.mutations.append(("metadata", key))

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    # -- undo
    @contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        self.undo_groups += 1
        yield

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        REPORTS.append((self, title, contents, contents))


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data


FakeBinaryView = BinaryView
