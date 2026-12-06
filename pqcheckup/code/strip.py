"""Comment stripping that keeps line numbers and string literals (IMPLEMENTATION_PLAN.md §6.1).

``strip_comments(text, lang)`` returns text of the same length line-for-line: every comment
character becomes a space, newlines are kept, string literals are copied unchanged. A ``//`` inside
``"https://…"`` is part of the string, not a comment. Python statement-level strings (docstrings)
are documentation and are blanked like comments. PHP and Ruby heredocs are strings. Finally, lines
longer than 5,000 characters (minified code) are blanked.

Known limits: comments inside JavaScript template expressions (``${ /* x */ }``) are kept, and a
JavaScript regex literal containing ``/*`` is read as a comment start. After ``MAX_TOKENS`` strings
and comments the rest of a file is left unstripped (a time bound for adversarial input).

The scanner is a small state machine driven by one "next interesting token" regex per language;
every regex here is linear (no nested or overlapping quantifiers).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from pqcheckup.code.classify import LANGUAGES, MAX_LINE_CHARS
from pqcheckup.code.limits import check_deadline

__all__ = ["blank", "strip_comments"]


def blank(segment: str) -> str:
    """Replace every character except newlines with a space."""
    if "\n" not in segment:
        return " " * len(segment)
    return "\n".join(" " * len(part) for part in segment.split("\n"))


# ----------------------------------------------------------------------------- string end finders
def _single_line(quote: str) -> re.Pattern[str]:
    q = re.escape(quote)
    # Escapes allowed; the string ends at the quote, an unescaped newline, or EOF.
    return re.compile(rf"[^{q}\\\n]*(?:\\[\s\S][^{q}\\\n]*)*(?:{q}|(?=\n)|\Z)")


def _multi_line(quote: str) -> re.Pattern[str]:
    q = re.escape(quote)
    return re.compile(rf"[^{q}\\]*(?:\\[\s\S][^{q}\\]*)*(?:{q}|\Z)")


def _triple(quote: str) -> re.Pattern[str]:
    q = re.escape(quote)
    return re.compile(rf"(?:[^{q}\\]|\\[\s\S]|{q}(?!{q}{q}))*(?:{q}{q}{q}|\Z)")


_SL = {q: _single_line(q) for q in ("'", '"', "`")}
_ML = {q: _multi_line(q) for q in ("'", '"', "`")}
_TRIPLE = {q: _triple(q) for q in ("'", '"')}
_RAW_BACKTICK = re.compile(r"[^`]*(?:`|\Z)")  # Go raw strings: no escapes
_VERBATIM = re.compile(r'(?:[^"]|"")*(?:"|\Z)')  # C# @"…": "" is an escaped quote
_RUST_CHAR = re.compile(r"'(?:[^'\\\n]|\\(?:[nrt0\\'\"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}))'")
_BLOCK = re.compile(r"/\*|\*/")
_RUBY_END = re.compile(r"(?m)^=end\b[^\n]*")
_OUTER = {"hashes": "rraw", "shashes": "sraw", "hdid": "hd"}
_LINE_BLANKS = re.compile(r"[^\S\n]*")
_BRACKETS = re.compile(r"[()\[\]{}]")
#: Deadline checks happen every this many tokens (a token costs about a microsecond).
_CHECK_EVERY = 4096
#: Stop after this many strings/comments in one file (real source files stay far below it);
#: the rest of the file is then left as it is, so it is still scanned, comments included.
MAX_TOKENS = 250_000


@dataclass(frozen=True)
class _Spec:
    line_comments: tuple[str, ...] = ()
    block: bool = False  # /* */
    nested: bool = False  # nested /* */ (Rust, Swift)
    single_line_quotes: tuple[str, ...] = ()  # strings that end at a newline
    multi_line_quotes: tuple[str, ...] = ()  # strings that may span lines
    triple: tuple[str, ...] = ()  # """ (and ''' for Python)
    backtick: str = ""  # "template" (JS, escapes) | "raw" (Go, no escapes) | ""
    python: bool = False  # string prefixes + docstring blanking
    rust: bool = False  # r#"…"# raw strings, char literals vs lifetimes
    csharp: bool = False  # @"…" verbatim strings
    swift: bool = False  # #"…"# raw strings
    ruby: bool = False  # =begin / =end
    php: bool = False  # "#[" is an attribute, not a comment
    heredoc: str = ""  # "php" (<<<ID) | "ruby" (<<~ID, <<-ID, <<ID) | ""
    token: re.Pattern[str] = field(default=re.compile(r"\Z"), compare=False)


def _token_regex(spec: _Spec) -> re.Pattern[str]:
    alts: list[str] = []
    if spec.ruby:
        alts.append(r"(?P<rbegin>(?m:^)=begin\b)")
    if spec.heredoc == "php":
        alts.append(
            r"(?P<hd><<<[ \t]{0,5}[\"']?(?P<hdid>[A-Za-z_][A-Za-z0-9_]{0,40})[\"']?"
            r"[ \t]{0,5}(?=\r?\n))"
        )
    elif spec.heredoc == "ruby":
        alts.append(
            r"(?P<hd>(?<![\w)\]])<<[~-]?[\"'`]?(?P<hdid>[A-Za-z_][A-Za-z0-9_]{0,40})[\"'`]?)"
        )
    if spec.block:
        alts.append(r"(?P<block>/\*)")
    if spec.line_comments:
        starters = [
            r"#(?!\[)" if (lc == "#" and spec.php) else re.escape(lc) for lc in spec.line_comments
        ]
        alts.append(rf"(?P<line>{'|'.join(starters)})")
    if spec.rust:
        alts.append(r'(?P<rraw>(?<![A-Za-z0-9_])b?r(?P<hashes>#{0,8})")')
    if spec.csharp:
        alts.append(r'(?P<verb>(?:\$@|@\$|@)")')
    if spec.swift:
        alts.append(r'(?P<sraw>(?P<shashes>#{1,5})"(?:"")?)')
    if spec.python:
        alts.append(r"(?P<py>(?:(?<![A-Za-z0-9_])[rRbBuUfFtT]{1,2})?(?:\"\"\"|'''|\"|'))")
    else:
        for q in spec.triple:
            alts.append(rf"(?P<tri>{re.escape(q * 3)})")
        quotes = sorted(set(spec.single_line_quotes) | set(spec.multi_line_quotes))
        if quotes:
            alts.append(rf"(?P<q>[{''.join(re.escape(q) for q in quotes)}])")
    if spec.backtick:
        alts.append(r"(?P<bt>`)")
    return re.compile("|".join(alts))


def _mk(**kwargs: object) -> _Spec:
    spec = _Spec(**kwargs)  # type: ignore[arg-type]
    return _Spec(**{**kwargs, "token": _token_regex(spec)})  # type: ignore[arg-type]


_C_LIKE: dict[str, object] = {"line_comments": ("//",), "block": True}
_SPECS: dict[str, _Spec] = {
    "python": _mk(line_comments=("#",), python=True),
    "javascript": _mk(**_C_LIKE, single_line_quotes=("'", '"'), backtick="template"),
    "java": _mk(**_C_LIKE, single_line_quotes=("'", '"'), triple=('"',)),
    "go": _mk(**_C_LIKE, single_line_quotes=("'", '"'), backtick="raw"),
    "csharp": _mk(**_C_LIKE, single_line_quotes=("'", '"'), triple=('"',), csharp=True),
    "php": _mk(
        line_comments=("//", "#"),
        block=True,
        multi_line_quotes=("'", '"'),
        php=True,
        heredoc="php",
    ),
    "ruby": _mk(line_comments=("#",), multi_line_quotes=("'", '"'), ruby=True, heredoc="ruby"),
    # "'" is routed to the char-literal / lifetime check in _quote.
    "rust": _mk(
        **_C_LIKE, nested=True, single_line_quotes=("'",), multi_line_quotes=('"',), rust=True
    ),
    "c": _mk(**_C_LIKE, single_line_quotes=("'", '"')),
    "swift": _mk(**_C_LIKE, nested=True, single_line_quotes=('"',), triple=('"',), swift=True),
}
if set(_SPECS) != set(LANGUAGES):  # pragma: no cover - import-time consistency check
    raise RuntimeError("strip specs out of sync with classify.LANGUAGES")


# ----------------------------------------------------------------------------- the state machine
class _Stripper:
    def __init__(self, text: str, spec: _Spec, deadline: float | None = None) -> None:
        self.text = text
        self.spec = spec
        self.deadline = deadline
        self.depth = 0  # Python bracket depth (docstring detection)
        # Incremental line tracking for _statement_start (queries come in increasing order).
        self._scanned = 0
        self._line_start = 0
        self._line_info: tuple[int, int, bool] = (-1, 0, False)

    # -- helpers ---------------------------------------------------------------------------------
    def _code(self, start: int, end: int) -> None:
        """Python: track bracket depth over a code range (no copy unless it holds a bracket)."""
        if end > start and _BRACKETS.search(self.text, start, end):
            chunk = self.text[start:end]
            depth = self.depth + chunk.count("(") + chunk.count("[") + chunk.count("{")
            depth -= chunk.count(")") + chunk.count("]") + chunk.count("}")
            self.depth = max(depth, 0)

    def _end_of(self, regex: re.Pattern[str], pos: int) -> int:
        m = regex.match(self.text, pos)
        return m.end() if m else len(self.text)

    def _line_end(self, pos: int) -> int:
        nl = self.text.find("\n", pos)
        return len(self.text) if nl < 0 else nl

    def _block_end(self, pos: int) -> int:
        """End of a /* */ comment whose opener ends at ``pos`` (nesting per spec)."""
        if not self.spec.nested:
            close = self.text.find("*/", pos)
            return len(self.text) if close < 0 else close + 2
        depth = 1
        for m in _BLOCK.finditer(self.text, pos):
            depth += 1 if m.group() == "/*" else -1
            if depth == 0:
                return m.end()
        return len(self.text)

    def _statement_start(self, pos: int) -> bool:
        """Python: is ``pos`` the first token of a logical line at bracket depth 0?

        Linear overall: the line start is tracked incrementally and each line's first non-blank
        offset and continuation flag are computed once (no slicing back to the file start).
        """
        text = self.text
        if self.depth:
            return False
        if pos > 0:
            before = text[pos - 1]
            if before == "\n":  # fast path: the token opens its line
                j = pos - 2
                while j >= 0 and text[j] == "\r":
                    j -= 1
                return j < 0 or text[j] != "\\"
            if before not in " \t\f\v\r":
                return False
        if pos < self._scanned:  # never happens in run(); recompute from scratch
            self._scanned, self._line_start = 0, 0
        nl = text.rfind("\n", self._scanned, pos)
        if nl >= 0:
            self._line_start = nl + 1
        self._scanned = pos
        ls = self._line_start
        if self._line_info[0] != ls:
            first = _LINE_BLANKS.match(text, ls).end()  # type: ignore[union-attr]
            j = ls - 2  # last character of the previous line, before any "\r"
            while j >= 0 and text[j] == "\r":
                j -= 1
            self._line_info = (ls, first, ls > 0 and j >= 0 and text[j] == "\\")
        _, first, continued = self._line_info
        return pos <= first and not continued

    # -- main loop -------------------------------------------------------------------------------
    def run(self) -> str:
        text, spec = self.text, self.spec
        pos = 0
        n = len(text)
        handlers: dict[str, Callable[[re.Match[str]], tuple[int, bool]]] = {
            "rbegin": self._ruby_block,
            "hd": self._heredoc,
            "block": lambda m: (self._block_end(m.end()), True),
            "line": lambda m: (self._line_end(m.end()), True),
            "rraw": self._rust_raw,
            "verb": lambda m: (self._end_of(_VERBATIM, m.end()), False),
            "sraw": self._swift_raw,
            "py": self._python_string,
            "tri": lambda m: (self._end_of(_TRIPLE['"'], m.end()), False),
            "q": self._quote,
            "bt": self._backtick,
        }
        deadline = self.deadline
        search = spec.token.search
        python = spec.python
        comments: list[tuple[int, int]] = []  # only comments change; code and strings are kept
        tokens = 0
        while pos < n:
            m = search(text, pos)
            if m is None:
                break
            start, tok_end = m.span()
            if start == tok_end:
                break
            tokens += 1
            if tokens > MAX_TOKENS:
                break
            if deadline is not None and tokens % _CHECK_EVERY == 0:
                check_deadline(deadline)
            if python:
                self._code(pos, start)
            kind = m.lastgroup or ""
            kind = _OUTER.get(kind, kind)  # inner groups map to their outer token
            end, is_comment = handlers[kind](m)
            end = max(end, tok_end)
            if is_comment:
                comments.append((start, end))
            pos = end
        if not comments:
            return text
        out: list[str] = []
        last = 0
        for start, end in comments:
            out.append(text[last:start])
            out.append(blank(text[start:end]))
            last = end
        out.append(text[last:])
        return "".join(out)

    # -- token handlers (return (end, blank?)) ---------------------------------------------------
    def _ruby_block(self, m: re.Match[str]) -> tuple[int, bool]:
        e = _RUBY_END.search(self.text, m.end())
        return (e.end() if e else len(self.text)), True

    def _heredoc(self, m: re.Match[str]) -> tuple[int, bool]:
        """Heredoc body runs from the next line to a line starting with the identifier."""
        body = self._line_end(m.end()) + 1
        closer = re.compile(rf"(?m)^[ \t]{{0,40}}{re.escape(m.group('hdid'))}\b")
        c = closer.search(self.text, min(body, len(self.text)))
        return (c.end() if c else len(self.text)), False

    def _rust_raw(self, m: re.Match[str]) -> tuple[int, bool]:
        closer = '"' + (m.group("hashes") or "")
        close = self.text.find(closer, m.end())
        return (len(self.text) if close < 0 else close + len(closer)), False

    def _swift_raw(self, m: re.Match[str]) -> tuple[int, bool]:
        hashes = m.group("shashes") or "#"
        multi = m.group().endswith('"""')
        closer = ('"""' if multi else '"') + hashes
        close = self.text.find(closer, m.end())
        return (len(self.text) if close < 0 else close + len(closer)), False

    def _python_string(self, m: re.Match[str]) -> tuple[int, bool]:
        tok = m.group()
        quote = tok.lstrip("rRbBuUfFtT")
        if quote in ('"""', "'''"):
            end = self._end_of(_TRIPLE[quote[0]], m.end())
        else:
            end = self._end_of(_SL[quote], m.end())
        return end, self._statement_start(m.start())

    def _quote(self, m: re.Match[str]) -> tuple[int, bool]:
        q = m.group()
        if self.spec.rust and q == "'":
            c = _RUST_CHAR.match(self.text, m.start())
            if c is None:  # a lifetime or label such as 'a / 'outer
                return m.end(), False
            return c.end(), False
        regex = _ML[q] if q in self.spec.multi_line_quotes else _SL[q]
        return self._end_of(regex, m.end()), False

    def _backtick(self, m: re.Match[str]) -> tuple[int, bool]:
        if self.spec.backtick == "raw":
            return self._end_of(_RAW_BACKTICK, m.end()), False
        return self._end_of(_ML["`"], m.end()), False


def _blank_long_lines(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    lines = text.split("\n")
    if not any(len(ln) > limit for ln in lines):
        return text
    return "\n".join("" if len(ln) > limit else ln for ln in lines)


def strip_comments(text: str, lang: str, *, deadline: float | None = None) -> str:
    """Blank comments (and Python docstrings) in ``text``; keep newlines and string literals.

    Raises ``KeyError`` for an unknown language (see ``classify.LANGUAGES``) and
    ``DeadlineReached`` once ``time.monotonic()`` passes ``deadline``.
    """
    spec = _SPECS[lang]
    stripped = _Stripper(text, spec, deadline).run()
    return _blank_long_lines(stripped, MAX_LINE_CHARS)
