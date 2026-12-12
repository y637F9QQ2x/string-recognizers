"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_COMMANDS = {
    "String Recognizers\\Scan View": "view",
    "String Recognizers\\Scan View (Report Only)": "view",
    "String Recognizers\\Annotate Last Scan Results": "view",
    "String Recognizers\\Recognize String at Address": "address",
    "String Recognizers\\Recover Stack Strings": "function",
    "String Recognizers\\Decode Stack Strings...": "function",
    "String Recognizers\\Decode Stack Strings (Auto-Detect)": "function",
    "String Recognizers\\Recover Stack Strings (All Functions)": "view",
    "String Recognizers\\Decode Selection...": "range",
    "String Recognizers\\Decode Selection (Auto-Detect)": "range",
    "String Recognizers\\Show Last Scan Report": "view",
    "String Recognizers\\Export Last Scan...": "view",
    "String Recognizers\\Clear Annotations...": "view",
}


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    registered = {c["name"]: c["kind"] for c in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert all(callable(c["action"]) and callable(c["is_valid"]) for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.string_recognizers.plugin"]
    assert sys.modules[f"{name}.string_recognizers.bn_adapter"] is plugin.adapter
    assert f"{name}.string_recognizers.core.scanner" in sys.modules  # relative imports resolved in the package
    assert bn.Settings().contains("string_recognizers.hlilRecognizer")
    assert len(bn.RECOGNIZERS) == 1 and bn.RECOGNIZERS[0].recognizer_name == "string_recognizers"


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.string_recognizers.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)
    assert len(bn.RECOGNIZERS) == 1 and len(bn.CUSTOM_STRING_TYPES) == 5


def test_two_installations_do_not_share_state(unload):
    first = load_entry_point()
    second = load_entry_point()
    unload.extend([first, second])
    assert sys.modules[f"{first}.string_recognizers.plugin"] is not sys.modules[f"{second}.string_recognizers.plugin"]
    assert len(bn.PluginCommand.registered) == 2 * len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.string_recognizers.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.string_recognizers.core.scanner", None)
    with pytest.raises(ImportError, match="core.scanner"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) and linters import the repository's __init__.py as the top-level module
    # "__init__", which has no parent package, so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    show = commands["String Recognizers\\Show Last Scan Report"]
    view = bn.BinaryView(b"\x00" * 32, start=0x1000)
    assert show["is_valid"](view) is True and show["is_valid"](None) is False
    assert "No scan has been stored" in show["action"](view)
    recognize = commands["String Recognizers\\Recognize String at Address"]
    assert recognize["is_valid"](view, 0x1000) is True and recognize["is_valid"](view, None) is False
    decode = commands["String Recognizers\\Decode Selection..."]
    assert decode["is_valid"](view, 0x1000, 0) is False
    # The wrapper logs a command's failure instead of raising into Binary Ninja.
    assert recognize["action"](None, 0x1000) is None
    assert any(entry[0] == "error" and "recognize_at_command failed" in entry[1] for entry in bn.LOG)
    clear = commands["String Recognizers\\Clear Annotations..."]
    cleared = clear["action"](None)  # the background task catches and logs its own failures
    assert cleared.finished and cleared.summary is None
    assert any(entry[0] == "error" and "Clear Annotations failed" in entry[1] for entry in bn.LOG)
    scan = commands["String Recognizers\\Scan View"]
    task = scan["action"](None)  # the background task catches and logs its own failures
    assert task.finished and any(entry[0] == "error" and "Scan View failed" in entry[1] for entry in bn.LOG)
