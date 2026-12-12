"""Static policy checks over the plugin sources (no plugin code is executed)."""

import ast
import io
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "string_recognizers"
SOURCES = sorted(PACKAGE.rglob("*.py"))
CORE = [p for p in SOURCES if "core" in p.relative_to(PACKAGE).parts]
ENTRY = ROOT / "__init__.py"
LOCAL_NAMES = {PACKAGE.name} | {p.stem for p in SOURCES} | {"core"}
CORE_STDLIB = {"__future__", "bisect", "codecs", "collections", "dataclasses", "json", "re", "struct", "types",
               "typing", "unicodedata"}
FORBIDDEN_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "ctypes",
                     "pickle", "marshal", "shelve", "requests", "multiprocessing", "webbrowser", "tomllib", "asyncio"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_ATTRIBUTE_CALLS = {("os", "system"), ("os", "popen"), ("os", "startfile"), ("os", "fork"), ("os", "remove"),
                             ("os", "unlink")}
FORBIDDEN_TYPING = {"Self", "override", "TypeAliasType", "ReadOnly", "TypeIs", "Never", "LiteralString", "Required",
                    "NotRequired", "Unpack", "assert_never", "reveal_type", "dataclass_transform"}
POST_310_NODES = {"TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"}
MUTABLE_NODES = (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)
MUTABLE_FACTORIES = {"list", "dict", "set", "bytearray", "defaultdict", "OrderedDict", "Counter", "deque"}


def parse(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node, node.level, node.module or ""


def ids(path):
    return str(path.relative_to(ROOT))


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=ids)
def test_sources_parse_with_python_3_10_grammar(path):
    tree = parse(path)
    assert not [type(n).__name__ for n in ast.walk(tree) if type(n).__name__ in POST_310_NODES]


@pytest.mark.parametrize("path", [p for p in SOURCES if p.name != "__init__.py"], ids=ids)
def test_future_annotations(path):
    tree = parse(path)
    assert any(isinstance(n, ast.ImportFrom) and n.module == "__future__" and
               any(a.name == "annotations" for a in n.names) for n in tree.body)


@pytest.mark.parametrize("path", CORE, ids=ids)
def test_core_is_binary_ninja_free_and_stdlib_only(path):
    for _node, level, module in imports(parse(path)):
        top = module.split(".")[0]
        assert "binaryninja" not in module, f"{path.name} imports {module}"
        if level == 0:
            assert top in CORE_STDLIB, f"{path.name} imports {module}"


@pytest.mark.parametrize("path", CORE, ids=ids)
def test_core_has_no_mutable_module_state(path):
    for node in parse(path).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if [getattr(t, "id", None) for t in targets] == ["__all__"]:
                continue  # module metadata, never mutated
            value = node.value
            assert not isinstance(value, MUTABLE_NODES), f"{path.name}:{node.lineno} module-level mutable container"
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                assert value.func.id not in MUTABLE_FACTORIES, f"{path.name}:{node.lineno} mutable factory"
        if isinstance(node, ast.Global):
            pytest.fail(f"{path.name}:{node.lineno} uses global")
    for node in ast.walk(parse(path)):
        assert not isinstance(node, ast.Global), f"{path.name}:{node.lineno} uses global"


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=ids)
def test_package_internal_imports_are_relative(path):
    for _node, level, module in imports(parse(path)):
        if level == 0:
            assert module.split(".")[0] not in LOCAL_NAMES, f"{path.name}: absolute import of {module}"


def test_only_adapter_and_plugin_import_binaryninja():
    importers = {p.name for p in SOURCES for _n, level, module in imports(parse(p))
                 if level == 0 and module.split(".")[0] == "binaryninja"}
    assert importers == {"bn_adapter.py", "plugin.py"}


def test_entry_point_shape():
    tree = parse(ENTRY)
    [try_node] = tree.body
    assert isinstance(try_node, ast.Try)
    [handler] = try_node.handlers
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    first = try_node.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == "string_recognizers.plugin"
    assert [a.name for a in first.names] == ["register"]


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=ids)
def test_no_dangerous_code(path):
    tree = parse(path)
    for _node, _level, module in imports(tree):
        assert module.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in FORBIDDEN_CALLS, f"{path.name} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                assert (func.value.id, func.attr) not in FORBIDDEN_ATTRIBUTE_CALLS
                assert not (func.value.id == "os" and func.attr.startswith(("exec", "spawn")))
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {a.name for a in node.names} & FORBIDDEN_TYPING
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in {("datetime", "UTC"), ("enum", "StrEnum"),
                                                      ("itertools", "batched")}
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}


def test_forbidden_calls_are_detected():
    """The checks above catch what they are meant to catch."""
    for snippet in ("import ssl", "os.fork()", "os.remove(p)", "os.unlink(p)", "os.spawnv(0, p, [])",
                    "os.execv(p, [])"):
        tree = ast.parse(snippet)
        imported = {module.split(".")[0] for _node, _level, module in imports(tree)}
        calls = {(n.func.value.id, n.func.attr) for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)}
        assert imported & FORBIDDEN_MODULES or calls & FORBIDDEN_ATTRIBUTE_CALLS or any(
            module == "os" and attr.startswith(("exec", "spawn")) for module, attr in calls), snippet


@pytest.mark.parametrize("path", CORE, ids=ids)
def test_core_does_no_file_io(path):
    for node in ast.walk(parse(path)):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        assert not (isinstance(func, ast.Name) and func.id == "open"), f"{path.name}:{node.lineno} calls open()"
        if isinstance(func, ast.Attribute):
            assert not func.attr.startswith(("read_", "write_")) or func.attr in {"read_exact"}, \
                f"{path.name}:{node.lineno} calls {func.attr}() (file access belongs to the adapter)"
            assert func.attr not in {"open", "mkdir", "rmdir", "unlink", "touch"}, \
                f"{path.name}:{node.lineno} calls {func.attr}()"


def _quote(token_text):
    return token_text.lstrip("rRbBuUfF")[:1]


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"),
                    reason="Python < 3.12 already refuses to compile PEP 701 f-strings")
@pytest.mark.parametrize("path", SOURCES + sorted((ROOT / "tests").rglob("*.py")) + [ENTRY], ids=ids)
def test_fstrings_are_python_3_10_compatible(path):
    """No PEP 701 f-strings: no reused quote character or backslash inside a replacement field."""
    problems = []
    quotes = []
    for token in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        if token.type == tokenize.FSTRING_START:
            if quotes and _quote(token.string) == quotes[-1]:
                problems.append((token.start, token.string))
            quotes.append(_quote(token.string))
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            if _quote(token.string) == quotes[-1] or "\\" in token.string:
                problems.append((token.start, token.string))
    assert not problems, problems
