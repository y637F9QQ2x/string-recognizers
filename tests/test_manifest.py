"""plugin.json and the repository files must satisfy the Binary Ninja extension-repository rules."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key
    assert set(manifest) == set(REQUIRED)


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= VALID_TYPES
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(v, str) and v for v in manifest["installinstructions"].values())
    assert set(manifest["installinstructions"].values()) == {
        "Install via the Extension Manager (Plugins > Manage Extensions)."}
    assert manifest["dependencies"] == {}
    long = manifest["longdescription"]
    assert long.strip() and "[SR]" in long and "Clear Annotations" in long
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "String Recognizers" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    description = manifest["description"]
    assert description == "Finds Delphi, BSTR, UNICODE_STRING, std::string and stack strings, also in HLIL"
    assert 0 < len(description) <= 80 and "\n" not in description


def test_version(manifest):
    assert VERSION_RE.match(manifest["version"]) and manifest["version"] == "1.0.5"
    from string_recognizers import __version__

    assert __version__ == manifest["version"]


def test_license(manifest):
    assert (ROOT / "LICENSE").read_bytes() == MIT_TEXT.encode("ascii")  # exact text, LF line endings
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_plugin_json_bytes():
    raw = (ROOT / "plugin.json").read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw
    document = json.loads(raw.decode("utf-8"))
    assert raw.decode("utf-8") == json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def test_repository_files():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", ".gitattributes",
                 "pyproject.toml", ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        assert (ROOT / name).is_file(), name
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert pyproject.split("\n", 1)[0] == ("# String Recognizers is a Binary Ninja plugin, not an installable Python "
                                           "distribution.")
    assert "[tool.pytest.ini_options]" in pyproject
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    assert 'include = ["string_recognizers/core/*"]' in pyproject and "fail_under = 90" in pyproject
    assert "branch = true" in pyproject


def test_ci_runs_the_full_matrix_with_the_coverage_gate():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for needle in ("ubuntu-latest", "windows-latest", '"3.10"', '"3.11"', '"3.12"', '"3.13"',
                   "fail-fast: false", 'pytest "coverage[toml]"', "coverage run -m pytest", "coverage report"):
        assert needle in ci, needle
    assert "macos" not in ci.lower()  # macOS runners are not in the matrix (they get cancelled under load)
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Vector35/plugin_actions@v1" in release and "workflow_dispatch" in release


def test_longdescription_says_what_report_only_scans_store():
    long = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))["longdescription"]
    assert "without changing anything" not in long  # the result is stored in the database
    assert "*Scan View (Report Only)* previews without changing comments, types or tags (the result is stored" in long


def test_wall_clock_budgets_are_opt_in():
    """Every assertion on an elapsed time is gated behind STRING_RECOGNIZERS_PERF (shared CI runners are slow)."""
    clock = re.compile(r"time\.(?:monotonic|perf_counter|process_time)\(\)\s*-")
    gate = 'os.environ.get("STRING_RECOGNIZERS_PERF")'
    for path in sorted((ROOT / "tests").glob("*.py")):
        lines = path.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines):
            if "assert" in line and clock.search(line):
                assert number and gate in lines[number - 1], f"{path.name}:{number + 1}"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "`STRING_RECOGNIZERS_PERF`" in readme


def test_readme_names_only_the_ci_platforms():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    development = readme.split("## Development", 1)[1].split("\n## ", 1)[0]
    assert "on Linux and Windows" in development and "macos" not in development.lower()


def test_readme_has_no_ai_wording_and_no_byline():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    lowered = readme.lower()
    for phrase in ("co-authored" + "-by", "generated " + "with", "anthro" + "pic", "clau" + "de", "chat" + "gpt",
                   "open" + "ai", "created by", "author:"):
        assert phrase not in lowered, phrase
    # No byline: the copyright holder is named in LICENSE and plugin.json only.
    assert "Kazuma Matsumoto" not in readme
    assert readme.rstrip().endswith("\n\nMIT, see [LICENSE](LICENSE).")
    license_section = readme.split("\n## License\n", 1)[1]
    assert "\n## " not in license_section
    # The one third-party file (Vector 35's release workflow, MIT) is credited where the licence is stated.
    assert "release.yml" in license_section and "Vector35/sample_plugin" in license_section
    assert "MIT License" in license_section


def test_readme_sections_and_prior_art():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    headings = re.findall(r"^## (.+)$", readme, re.M)
    for heading in ("Installation", "Commands", "Settings", "Limitations", "Prior art", "Development", "License"):
        assert heading in headings, heading
    prior_art = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    for credited in ("FLOSS", "Mandiant", "Apache-2.0", "IDR", "crypto2011", "DelphiHelper", "ESET", "BSD 2-Clause",
                     "Dhrake", "huettenhain", "no license stated", "Delphinja", "Jordan Wiens", "Delphi VMT Analyzer",
                     "ImNotAVirus", "Delphi Mapper", "BinjaDelphiMapper", "Claudio Teixeira", "CTM1", "(MIT)",
                     "StringRecognizer", "Vector 35", "analysis.outlining.builtins", "core.module.stringsAnalysis",
                     "encoded_strings.py", "String Decoder"):
        assert credited in " ".join(prior_art.split()), credited
    flat = " ".join(prior_art.split())
    assert "No code from these projects is used; this implementation follows the public" in flat
    assert "not affiliated with or endorsed by" in flat
    # Credit, not comparison: no claim of being first, best or better than the projects credited.
    words = set(re.findall(r"[a-z]+", prior_art.lower()))
    assert not words & {"first", "best", "better", "faster", "superior", "unlike", "outperforms"}
    # The StringRecognizer API exists since Binary Ninja 5.2; the README must not date it to 6.0.
    assert "(6.0 and later)" not in readme
    assert "available since Binary Ninja 5.2" in " ".join(readme.split())
    development = readme.split("\n## Development\n", 1)[1].split("\n## ", 1)[0]
    assert "coverage run -m pytest" in development and "coverage report" in development
    assert "`BN_PYTHON_API`" in development
    assert "All test data is synthetic" in " ".join(development.split())


def test_test_data_is_synthetic():
    """The shared known-answer vectors are built by the tests, not copied from third-party programs."""
    fixtures = (ROOT / "tests" / "_fixtures.py").read_text(encoding="utf-8")
    assert "every byte vector here is synthetic" in fixtures
    lowered = fixtures.lower()
    for phrase in ("copied from", "unins0", "keepass", "oleaut32.dll", "ntdll.dll"):
        assert phrase not in lowered, phrase
    assert not [p for p in (ROOT / "tests").rglob("*") if p.is_file() and p.suffix.lower() in
                {".exe", ".dll", ".sys", ".bin", ".dmp", ".bndb", ".so", ".dylib"}]


def test_readme_documents_every_command_and_setting():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    from string_recognizers import plugin

    for _method, name, *_rest in plugin.COMMANDS:
        assert f"`{name}`" in readme, name
        assert f"Plugins > String Recognizers > {name} |" in readme, name  # the menu path of every command
        assert name in json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))["longdescription"], name
    for name, props in plugin.SETTINGS:
        assert f"string_recognizers.{name}" in readme, name
        assert f"| `string_recognizers.{name}` | {props['title']} |" in readme, name  # and its title
