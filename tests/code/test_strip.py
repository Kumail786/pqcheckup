"""Comment stripping keeps line numbers and string literals (IMPLEMENTATION_PLAN.md §6.1 step 4)."""

from __future__ import annotations

import pytest

from pqcheckup.code.classify import LANGUAGES, MAX_LINE_CHARS
from pqcheckup.code.strip import strip_comments

# One sample per language: every line holding CODE must survive, every NOPE must be blanked.
SAMPLES: dict[str, str] = {
    "python": (
        '"""NOPE module docstring\nNOPE second line\n"""\n'
        "import os  # NOPE trailing\n"
        "url = 'https://x.example/#CODE'  # NOPE\n"
        'doc = """CODE kept: assigned string"""\n'
        "def f():\n"
        "    '''NOPE function docstring'''\n"
        '    return f"{os.sep}#CODE"\n'
        "call(\n"
        '    """CODE argument string"""\n'
        ")\n"
        "x = 1 + \\\n"
        "    2  # NOPE\n"
    ),
    "javascript": (
        "// NOPE line\n"
        "const url = 'https://example.com//CODE'; /* NOPE */ const y = 1;\n"
        "/** NOPE\n * NOPE jsdoc\n */\n"
        "const t = `CODE ${a} // CODE`;\n"
        'const s = "a \\" // CODE";\n'
    ),
    "java": (
        "/* NOPE\n NOPE */ class A {\n"
        '  String u = "https://example.com/*CODE*/"; // NOPE\n'
        '  char c = \'"\'; String d = "CODE"; // NOPE\n'
        '  String block = """\n    CODE text block // CODE\n    """;\n'
        "}\n"
    ),
    "go": (
        "// NOPE\n"
        'var u = "https://example.com//CODE" /* NOPE */\n'
        "var r = `CODE raw // CODE\nCODE line two /* CODE */`\n"
        "var c = '\"' // NOPE\n"
    ),
    "c": (
        "#include <stdio.h> // NOPE\n"
        '/* NOPE */ const char *s = "CODE /* CODE */"; // NOPE\n'
        "int x = 1; /* NOPE\n   NOPE */ int y = 2;\n"
        'char q = \'"\'; const char *t = "CODE";\n'
    ),
    "csharp": (
        "// NOPE\n"
        'var p = @"C:\\CODE\\"; // NOPE\n'
        'var i = $"CODE {x} // CODE"; /* NOPE */\n'
        'var raw = """\n  CODE raw // CODE\n  """;\n'
    ),
    "php": (
        "<?php\n"
        "// NOPE\n"
        "# NOPE\n"
        "#[CODE_Attribute]\n"
        "$u = 'https://example.com/#CODE'; /* NOPE */\n"
        "$h = <<<EOT\nCODE heredoc // CODE /* CODE\n  EOT;\n"
        "$n = <<<'RAW'\nCODE # CODE\nRAW;\n"
        "$z = 1; // NOPE\n"
    ),
    "ruby": (
        "# NOPE\n"
        "=begin\nNOPE block\n=end\n"
        "url = 'https://example.com/#CODE' # NOPE\n"
        's = "CODE #{x} CODE" # NOPE\n'
        "sql = <<~SQL\n  CODE /* CODE # CODE\nSQL\n"
        "x = a << b # NOPE\n"
    ),
    "rust": (
        "// NOPE\n"
        "/* NOPE /* NOPE nested */ NOPE still */ fn f<'a>(x: &'a str) {}\n"
        'let c = \'"\'; let s = "CODE // CODE";\n'
        'let r = r#"CODE "quoted" // CODE"#;\n'
        "/// NOPE doc comment\n"
    ),
    "swift": (
        "// NOPE\n"
        "/* NOPE /* NOPE nested */ NOPE */ let a = 1\n"
        'let s = "https://example.com//CODE"\n'
        'let r = #"CODE "raw" // CODE"#\n'
        'let m = """\n  CODE multi // CODE\n  """\n'
    ),
}


def test_samples_cover_every_language() -> None:
    assert set(SAMPLES) == set(LANGUAGES)


@pytest.mark.parametrize("lang", LANGUAGES)
def test_line_numbers_and_lengths_are_preserved(lang: str) -> None:
    text = SAMPLES[lang]
    out = strip_comments(text, lang)
    assert out.count("\n") == text.count("\n")
    assert [len(x) for x in out.split("\n")] == [len(x) for x in text.split("\n")]


@pytest.mark.parametrize("lang", LANGUAGES)
def test_comments_go_and_code_stays(lang: str) -> None:
    text = SAMPLES[lang]
    out = strip_comments(text, lang)
    assert "NOPE" not in out
    assert out.count("CODE") == text.count("CODE")


@pytest.mark.parametrize("lang", LANGUAGES)
def test_code_keeps_its_column(lang: str) -> None:
    text = SAMPLES[lang]
    out = strip_comments(text, lang)
    for before, after in zip(text.split("\n"), out.split("\n"), strict=True):
        for i, ch in enumerate(after):
            assert ch in (before[i], " ")


@pytest.mark.parametrize("lang", LANGUAGES)
def test_unterminated_constructs_do_not_crash(lang: str) -> None:
    text = 'x = "open string\n/* open comment\n"""\n\'\nend\n'
    out = strip_comments(text, lang)
    assert out.count("\n") == text.count("\n")


@pytest.mark.parametrize("lang", LANGUAGES)
def test_very_long_lines_are_blanked(lang: str) -> None:
    long_line = "a = '" + "x" * (MAX_LINE_CHARS + 10) + "'"
    out = strip_comments(f"keep = 1\n{long_line}\nkeep = 2\n", lang)
    lines = out.split("\n")
    assert lines[0] == "keep = 1" and lines[2] == "keep = 2"
    assert lines[1].strip() == ""


def test_python_docstring_after_decorator_and_class() -> None:
    text = 'class A:\n    """NOPE class doc"""\n    x = "CODE"\n'
    out = strip_comments(text, "python")
    assert "NOPE" not in out and "CODE" in out


def test_python_string_statement_after_backslash_continuation_is_kept() -> None:
    text = 'x = \\\n    "CODE"\n'
    assert "CODE" in strip_comments(text, "python")
