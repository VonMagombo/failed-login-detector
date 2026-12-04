"""The repo's own files must not hide characters a reviewer can't see.

A bidi override (U+202E) or zero-width character in source or docs makes text
render differently from what it is ("Trojan Source", CVE-2021-42574). This
project escapes them in everything it outputs; this test keeps them out of the
code and docs themselves. Write them as escapes ("\\u202E") instead.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECKED = ("*.py", "*.md", "*.html", "*.yml", "*.txt", "*.cfg", "*.toml")
SKIPPED_DIRS = {"venv", ".venv", ".git", "__pycache__", ".pytest_cache", "reports", "database", "data"}

# C0 controls except tab/newline/CR, DEL, C1, zero-width, bidi controls,
# line/paragraph separators, BOM.
INVISIBLE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2028\u2029\u2060-\u2064\u2066-\u206f\ufeff]")


def repo_text_files():
    for pattern in CHECKED:
        for path in ROOT.rglob(pattern):
            if not SKIPPED_DIRS.intersection(path.relative_to(ROOT).parts):
                yield path


def test_no_invisible_characters_in_source_or_docs():
    found = []
    for path in repo_text_files():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for match in INVISIBLE.finditer(line):
                found.append(f"{path.relative_to(ROOT)}:{number}: U+{ord(match.group()):04X}")
    assert found == []


def test_the_check_would_catch_a_planted_override(tmp_path):
    planted = "x = 'admin\u202e'\n"
    assert INVISIBLE.search(planted)
