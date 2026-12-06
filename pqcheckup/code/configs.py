"""Config parsers and config-rule checks (IMPLEMENTATION_PLAN.md §6.3).

Each parser turns a file into ``ConfigDirective(path, line, block, name, args)`` records:

* **nginx** — tokenizer for ``;``, ``{``, ``}``, quotes and ``#`` comments; ``block`` is the stack
  of enclosing block names (``("http", "server")``).
* **apache** — line based, ``<Section>`` / ``</Section>`` blocks, ``\\`` continuations.
* **haproxy** — line based; ``global`` / ``defaults`` / ``frontend x`` … start a section.
* **ssh** — ``Keyword value`` or ``Keyword=value`` lines (sshd_config, ssh_config, Apple's
  ``crypto.conf``, ``*_config.d/*``); ``Host``/``Match`` start a block.
* **openssl** — INI sections; ``block`` is ``(section,)``.
* **terraform** — ``resource "type" "name" { … }`` blocks with nested blocks; ``block`` is
  ``(type, name, nested…)``. A synthetic ``resource`` directive marks each block's first line.

``evaluate()`` runs the config rules (checks ``list_lacks_all``, ``list_contains_any``,
``value_matches``, ``int_lt``, ``missing_in_block``) and returns hits. Values that are templates or
variables (``{{ … }}``, ``${…}``, ``var.x``, ``$var``) are unresolved and never judged.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from pqcheckup.code.rules import ConfigRule

__all__ = ["ConfigDirective", "ConfigHit", "evaluate", "parse_config"]


@dataclass(frozen=True)
class ConfigDirective:
    path: str
    line: int
    block: tuple[str, ...]
    name: str
    args: tuple[str, ...]

    @property
    def text(self) -> str:
        return " ".join((self.name, *self.args)).strip()


@dataclass(frozen=True)
class ConfigHit:
    rule: ConfigRule
    directive: ConfigDirective
    value: str
    matched: tuple[str, ...] = ()


# ----------------------------------------------------------------------------------- parsers
_NGINX_TOKEN = re.compile(
    r"""(?P<comment>\#[^\n]*)|(?P<dq>"(?:[^"\\]|\\.)*"?)|(?P<sq>'(?:[^'\\]|\\.)*'?)"""
    r"""|(?P<punct>[{};])|(?P<word>[^\s{};"'\#]+)|(?P<nl>\n)""",
    re.DOTALL,
)


#: Blocks nested deeper than this are not tracked (each directive copies its block path).
MAX_BLOCK_DEPTH = 32
#: Lines longer than this are split on whitespace instead of with shlex (a Python char loop).
_SHLEX_MAX = 1000


def _parse_nginx(path: str, text: str) -> list[ConfigDirective]:
    out: list[ConfigDirective] = []
    stack: list[str] = []
    overflow = 0  # open blocks beyond MAX_BLOCK_DEPTH
    words: list[str] = []
    first_line = 0
    line = 1
    for m in _NGINX_TOKEN.finditer(text):
        kind = m.lastgroup
        tok = m.group()
        if kind == "nl":
            line += 1
            continue
        if kind == "comment":
            continue
        if kind in ("dq", "sq"):
            if not words:
                first_line = line
            words.append(tok[1:-1] if len(tok) >= 2 and tok[-1] == tok[0] else tok[1:])
            line += tok.count("\n")
            continue
        if kind == "word":
            if not words:
                first_line = line
            words.append(tok)
            continue
        # punctuation
        if tok == ";":
            if words:
                out.append(
                    ConfigDirective(
                        path, first_line, tuple(stack), words[0].lower(), tuple(words[1:])
                    )
                )
            words = []
        elif tok == "{":
            if len(stack) < MAX_BLOCK_DEPTH:
                stack.append(" ".join(words).lower()[:200] if words else "")
            else:
                overflow += 1
            words = []
        elif tok == "}":
            if overflow:
                overflow -= 1
            elif stack:
                stack.pop()
            words = []
    return out


def _logical_lines(text: str, *, continuation: bool) -> Iterator[tuple[int, str]]:
    """(first line number, text) with ``\\`` continuations joined when asked."""
    buf: list[str] = []
    start = 0
    for i, raw in enumerate(text.split("\n"), start=1):
        line = raw.rstrip("\r")
        if continuation and line.endswith("\\"):
            if not buf:
                start = i
            buf.append(line[:-1])
            continue
        if buf:
            buf.append(line)
            yield start, " ".join(buf)
            buf = []
        else:
            yield i, line
    if buf:
        yield start, " ".join(buf)


def _split_args(text: str) -> list[str]:
    if len(text) > _SHLEX_MAX:
        return text.split()
    try:
        return shlex.split(text, comments=False, posix=True)
    except ValueError:
        return text.split()


_APACHE_OPEN = re.compile(r"^<\s{0,4}([A-Za-z][A-Za-z0-9_]{0,40})([^>]{0,500})>$")
_APACHE_CLOSE = re.compile(r"^</\s{0,4}([A-Za-z][A-Za-z0-9_]{0,40})\s{0,4}>$")


def _parse_apache(path: str, text: str) -> list[ConfigDirective]:
    out: list[ConfigDirective] = []
    stack: list[str] = []
    overflow = 0  # open sections beyond MAX_BLOCK_DEPTH
    for lineno, raw in _logical_lines(text, continuation=True):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        close = _APACHE_CLOSE.match(line)
        if close:
            if overflow:
                overflow -= 1
            elif stack:
                stack.pop()
            continue
        opened = _APACHE_OPEN.match(line)
        if opened:
            if len(stack) < MAX_BLOCK_DEPTH:
                stack.append(f"{opened[1].lower()}{opened[2]}".strip())
            else:
                overflow += 1
            continue
        parts = _split_args(line)
        if parts:
            out.append(
                ConfigDirective(path, lineno, tuple(stack), parts[0].lower(), tuple(parts[1:]))
            )
    return out


_HAPROXY_SECTIONS = frozenset(
    {
        "global",
        "defaults",
        "frontend",
        "backend",
        "listen",
        "peers",
        "resolvers",
        "userlist",
        "program",
        "http-errors",
        "ring",
        "mailers",
        "cache",
    }
)


def _strip_hash_comment(line: str) -> str:
    """Drop a ``#`` comment that is outside quotes."""
    if "#" not in line:
        return line
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#":
            return line[:i]
    return line


def _parse_haproxy(path: str, text: str) -> list[ConfigDirective]:
    out: list[ConfigDirective] = []
    section: tuple[str, ...] = ()
    for lineno, raw in _logical_lines(text, continuation=False):
        line = _strip_hash_comment(raw).strip()
        if not line:
            continue
        parts = line.split()
        if parts[0].lower() in _HAPROXY_SECTIONS:
            section = (" ".join(parts).lower(),)
            continue
        out.append(ConfigDirective(path, lineno, section, parts[0].lower(), tuple(parts[1:])))
    return out


_SSH_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9]{0,60})(?:\s{0,40}=\s{0,40}|\s{1,40})(.{0,4000})$")


def _parse_ssh(path: str, text: str) -> list[ConfigDirective]:
    out: list[ConfigDirective] = []
    block: tuple[str, ...] = ()
    for lineno, raw in _logical_lines(text, continuation=False):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _SSH_LINE.match(line)
        if not m:
            continue
        name = m[1].lower()
        value = m[2].strip()
        if name in ("host", "match"):
            block = (f"{name} {value}",)
            continue
        args = tuple(value.split()) if value else ()
        out.append(ConfigDirective(path, lineno, block, name, args))
    return out


_INI_SECTION = re.compile(r"^\[\s{0,10}([^\]\s]{1,100})\s{0,10}\]$")
_INI_KV = re.compile(r"^([A-Za-z0-9_.$-]{1,100})\s{0,20}=\s{0,20}(.{0,4000})$")


def _parse_openssl(path: str, text: str) -> list[ConfigDirective]:
    out: list[ConfigDirective] = []
    section = "default"
    for lineno, raw in _logical_lines(text, continuation=True):
        line = _strip_hash_comment(raw).strip()
        if not line or line.startswith(";"):
            continue
        sec = _INI_SECTION.match(line)
        if sec:
            section = sec[1].lower()
            continue
        kv = _INI_KV.match(line)
        if kv:
            value = kv[2].strip()
            out.append(
                ConfigDirective(path, lineno, (section,), kv[1].lower(), (value,) if value else ())
            )
    return out


_TF_RESOURCE = re.compile(
    r'^(resource|data)\s{1,10}"([A-Za-z0-9_-]{1,100})"\s{1,10}"([^"\n]{1,200})"\s{0,10}\{\s{0,10}$'
)
_TF_BLOCK = re.compile(
    r"^([A-Za-z0-9_-]{1,100})(?:\s{1,10}\"[^\"\n]{0,200}\"){0,2}\s{0,10}\{\s{0,10}$"
)
_TF_ATTR = re.compile(r"^([A-Za-z0-9_-]{1,100})\s{0,20}=\s{0,20}(.{0,4000})$")
_TF_HEREDOC = re.compile(r"<<-?\s{0,3}([A-Z_][A-Z0-9_]{0,40})\s{0,3}$")


def _tf_strip_comment(line: str) -> str:
    if "#" not in line and "//" not in line:
        return line
    quote = False
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = False
        elif ch == '"':
            quote = True
        elif ch == "#" or line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def _tf_braces(line: str) -> int:
    if "{" not in line and "}" not in line:
        return 0
    depth = 0
    quote = False
    for ch in line:
        if ch == '"':
            quote = not quote
        elif not quote:
            depth += (ch == "{") - (ch == "}")
    return depth


def _parse_terraform(path: str, text: str) -> list[ConfigDirective]:
    out: list[ConfigDirective] = []
    stack: list[str] = []  # block labels; for resources: type, name
    frames: list[int] = []  # labels pushed per open brace
    heredoc: str | None = None
    in_comment = False
    for lineno, raw in enumerate(text.split("\n"), start=1):
        line = raw.strip()
        if heredoc is not None:
            if line == heredoc:
                heredoc = None
            continue
        if in_comment:
            if "*/" in line:
                in_comment = False
                line = line.split("*/", 1)[1].strip()
            else:
                continue
        if line.startswith("/*"):
            if "*/" not in line:
                in_comment = True
            continue
        line = _tf_strip_comment(line).strip()
        if not line:
            continue
        res = _TF_RESOURCE.match(line)
        if res:
            labels = [res[2].lower(), res[3]]
            if res[1] == "data":
                labels = ["data." + res[2].lower(), res[3]]
            out.append(ConfigDirective(path, lineno, tuple(stack), res[1], (res[2], res[3])))
            if len(stack) >= MAX_BLOCK_DEPTH:
                labels = []
            stack.extend(labels)
            frames.append(len(labels))
            continue
        blk = _TF_BLOCK.match(line)
        if blk:
            pushed = 1 if len(stack) < MAX_BLOCK_DEPTH else 0
            stack.extend([blk[1].lower()] * pushed)
            frames.append(pushed)
            continue
        if line.startswith("}"):
            closes = -_tf_braces(line)
            for _ in range(max(closes, 1)):
                if frames:
                    for _ in range(frames.pop()):
                        stack.pop()
            continue
        attr = _TF_ATTR.match(line)
        if attr:
            value = attr[2].strip()
            hd = _TF_HEREDOC.search(value)
            if hd:
                heredoc = hd[1]
            depth = _tf_braces(value)
            out.append(ConfigDirective(path, lineno, tuple(stack), attr[1].lower(), (value,)))
            if depth > 0:  # e.g. `tags = {` opens an object
                pushed = 1 if len(stack) < MAX_BLOCK_DEPTH else 0
                stack.extend([attr[1].lower()] * pushed)
                frames.append(pushed)
    return out


_PARSERS = {
    "nginx": _parse_nginx,
    "apache": _parse_apache,
    "haproxy": _parse_haproxy,
    "ssh": _parse_ssh,
    "openssl": _parse_openssl,
    "terraform": _parse_terraform,
}


def parse_config(config_type: str, path: str, text: str) -> list[ConfigDirective]:
    """Parse ``text`` with the parser for ``config_type`` (see module docstring)."""
    return _PARSERS[config_type](path, text)


# ----------------------------------------------------------------------------------- checks
_UNRESOLVED = re.compile(r"\{\{|\$\{|^\s{0,3}(?:var|local|module|data)\.|^\$[A-Za-z_]")


def _unquote(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def _value_for(rule: ConfigRule, d: ConfigDirective) -> str | None:
    args = d.args
    if rule.arg0:
        if not args or _unquote(args[0]).lower() not in rule.arg0:
            return None
        return _unquote(" ".join(args[1:]))
    if rule.option:
        lowered = [a.lower() for a in args]
        if rule.option not in lowered:
            return None
        i = lowered.index(rule.option)
        return _unquote(args[i + 1]) if i + 1 < len(args) else None
    return _unquote(" ".join(args))


def _items(rule: ConfigRule, value: str) -> list[str]:
    assert rule.split is not None  # noqa: S101 - guaranteed by the rule validator
    out = []
    for raw in rule.split.split(value):
        item = raw.strip().strip(rule.strip_chars) if rule.strip_chars else raw.strip()
        if item:
            out.append(item)
    return out


def _in_block(rule: ConfigRule, d: ConfigDirective) -> bool:
    if not rule.block:
        return True
    want = rule.block.lower()
    return bool(d.block) and (d.block[0] == want or want in d.block)


def _check_value(rule: ConfigRule, d: ConfigDirective) -> ConfigHit | None:
    value = _value_for(rule, d)
    if value is None or not value.strip() or _UNRESOLVED.search(value):
        return None
    if rule.ignore_values and value.strip().lower() in rule.ignore_values:
        return None
    if rule.check in ("list_lacks_all", "list_contains_any"):
        if rule.skip_prefixes and value.lstrip().startswith(rule.skip_prefixes):
            return None
        items = _items(rule, value)
        lowered = [i.lower() for i in items]
        if rule.check == "list_lacks_all":
            if not any(i in rule.tokens for i in lowered):
                return ConfigHit(rule, d, value)
            return None
        found = tuple(items[i] for i, low in enumerate(lowered) if low in rule.tokens)
        return ConfigHit(rule, d, value, found) if found else None
    if rule.check == "value_matches":
        hit = any(p.search(value) for p in rule.patterns)
        return ConfigHit(rule, d, value) if hit != rule.negate else None
    if rule.check == "int_lt":
        try:
            number = int(value.strip().split()[0])
        except (ValueError, IndexError):
            return None
        if rule.threshold is not None and number < rule.threshold:
            return ConfigHit(rule, d, value)
    return None


def _block_index(
    directives: Sequence[ConfigDirective],
) -> dict[tuple[str, ...], list[ConfigDirective]]:
    """Directives grouped by their resource (first two block labels): one pass, not per block."""
    index: dict[tuple[str, ...], list[ConfigDirective]] = {}
    for d in directives:
        if len(d.block) >= 2:
            index.setdefault(d.block[:2], []).append(d)
    return index


def _missing_in_block(
    rule: ConfigRule,
    directives: Sequence[ConfigDirective],
    index: dict[tuple[str, ...], list[ConfigDirective]],
) -> list[ConfigHit]:
    hits: list[ConfigHit] = []
    verdicts: dict[tuple[str, str], bool] = {}
    want = (rule.block or "").lower()
    for opener in directives:
        if opener.name not in ("resource", "data") or len(opener.args) < 2:
            continue
        rtype = opener.args[0].lower() if opener.name == "resource" else "data." + opener.args[0]
        if rtype != want:
            continue
        key = (rtype, opener.args[1])
        missing = verdicts.get(key)
        if missing is None:  # same-named resources share one verdict (computed once)
            inside = index.get(key, [])
            names = {d.name for d in inside}
            ok = True
            for attr, pattern in rule.block_match:
                vals = [_unquote(d.args[0]) for d in inside if d.name == attr and d.args]
                if not any(pattern.search(v) for v in vals):
                    ok = False
                    break
            missing = verdicts[key] = ok and not (set(rule.directives) & names)
        if missing:
            hits.append(ConfigHit(rule, opener, ""))
    return hits


def evaluate(
    config_type: str, directives: Sequence[ConfigDirective], rules: Sequence[ConfigRule]
) -> list[ConfigHit]:
    """Run every rule for ``config_type`` over ``directives``."""
    hits: list[ConfigHit] = []
    index: dict[tuple[str, ...], list[ConfigDirective]] | None = None
    for rule in rules:
        if config_type not in rule.config_types:
            continue
        if rule.check == "missing_in_block":
            if index is None:
                index = _block_index(directives)
            hits.extend(_missing_in_block(rule, directives, index))
            continue
        for d in directives:
            if d.name in rule.directives and _in_block(rule, d):
                hit = _check_value(rule, d)
                if hit is not None:
                    hits.append(hit)
    return hits
