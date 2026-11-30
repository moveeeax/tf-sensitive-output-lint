"""Text-level HCL reader.

Everything here works on HCL as text: no terraform binary, no provider schemas, no
state. That is the whole point of the tool, so the parsing has to survive real-world
files: comments in three syntaxes, heredocs, multi-line expressions and the odd
unclosed brace.

The reader does three things:

* :func:`strip_noise` blanks comments and heredoc bodies while keeping every newline,
  so line numbers reported later still match the file on disk.
* :func:`split_blocks` returns the top-level blocks with their bodies.
* :func:`parse_arguments` returns the ``name = expression`` pairs of a block body,
  keeping multi-line expressions whole.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

IDENT = r"[A-Za-z_][A-Za-z0-9_-]*"

_HEADER_RE = re.compile(
    r"(" + IDENT + r")((?:[ \t]+(?:\"[^\"\n]*\"|" + IDENT + r"))*)[ \t]*\{"
)
_ARG_START_RE = re.compile(r"(" + IDENT + r")[ \t]*=[ \t]*(?!=)")
_HEREDOC_RE = re.compile(r"<<-?[ \t]*\"?(" + IDENT + r")\"?")
_LABEL_RE = re.compile(r"\"([^\"\n]*)\"|(" + IDENT + r")")


@dataclass
class Block:
    """One HCL block, e.g. ``output "db" { ... }``."""

    type: str
    labels: list[str]
    body: str
    line: int
    nested: list["Block"] = field(default_factory=list)

    @property
    def label(self) -> str:
        return self.labels[0] if self.labels else ""


@dataclass
class Argument:
    """One ``name = expression`` pair."""

    name: str
    value: str
    line: int

    def is_true(self) -> bool:
        return self.value.strip().lower() == "true"

    def literal(self) -> str | None:
        """The string literal, when the expression is exactly one."""
        value = self.value.strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            inner = value[1:-1]
            if '"' not in inner.replace('\\"', ""):
                return inner.replace('\\"', '"').replace("\\n", "\n")
        return None


def skip_string(text: str, i: int) -> int:
    """Return the index just past the double-quoted string starting at ``i``."""
    n = len(text)
    i += 1
    while i < n:
        c = text[i]
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if c == '"':
            return i + 1
        if c == "\n":  # unterminated literal; do not swallow the rest of the file
            return i
        i += 1
    return n


def strip_noise(text: str) -> str:
    """Blank out comments and heredoc bodies, preserving offsets line by line.

    Heredoc bodies collapse to an empty string literal so the surrounding
    expression stays readable, and the newlines they occupied are kept so a
    finding's line number is still the line in the original file.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            end = skip_string(text, i)
            out.append(text[i:end])
            i = end
            continue
        if c == "#" or (c == "/" and text[i : i + 2] == "//"):
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if c == "/" and text[i : i + 2] == "/*":
            out.append("  ")
            i += 2
            while i < n and text[i : i + 2] != "*/":
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
            continue
        if c == "<" and text[i : i + 2] == "<<":
            m = _HEREDOC_RE.match(text, i)
            if m:
                end = _skip_heredoc(text, m)
                out.append('""' + "\n" * text.count("\n", i, end))
                i = end
                continue
        out.append(c)
        i += 1
    return "".join(out)


def _skip_heredoc(text: str, m: re.Match[str]) -> int:
    """Return the index of the newline that closes the heredoc opened by ``m``."""
    tag = m.group(1)
    n = len(text)
    eol = text.find("\n", m.end())
    if eol == -1:
        return n
    k = eol + 1
    while k <= n:
        nxt = text.find("\n", k)
        line = text[k : nxt if nxt != -1 else n]
        if line.strip().rstrip(",") == tag:
            return nxt if nxt != -1 else n
        if nxt == -1:
            return n
        k = nxt + 1
    return n


def match_brace(text: str, idx: int) -> int:
    """Index of the ``}`` closing the ``{`` at ``idx``, or -1 when unclosed."""
    depth = 0
    i = idx
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i = skip_string(text, i)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _labels(raw: str) -> list[str]:
    labels = []
    for m in _LABEL_RE.finditer(raw):
        labels.append(m.group(1) if m.group(1) is not None else m.group(2))
    return labels


def split_blocks(text: str, nested: bool = True) -> tuple[list[Block], list[str]]:
    """Split ``text`` into its top-level blocks.

    Returns the blocks plus a list of human-readable warnings (currently only
    unclosed blocks). A block that never closes is reported and skipped; the
    blocks before it are still returned.
    """
    blocks: list[Block] = []
    warnings: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        m = _HEADER_RE.search(text, i)
        if not m:
            break
        open_idx = m.end() - 1
        close_idx = match_brace(text, open_idx)
        line = text.count("\n", 0, m.start()) + 1
        if close_idx == -1:
            warnings.append(f"unclosed block {m.group(1)!r} opened on line {line}")
            break
        body = text[open_idx + 1 : close_idx]
        block = Block(type=m.group(1), labels=_labels(m.group(2)), body=body, line=line)
        if nested:
            inner, inner_warnings = split_blocks(_pad(text, open_idx + 1, body), nested=False)
            block.nested = inner
            warnings.extend(inner_warnings)
        blocks.append(block)
        i = close_idx + 1
    return blocks, warnings


def _pad(text: str, offset: int, body: str) -> str:
    """Prefix ``body`` with newlines so nested blocks keep absolute line numbers."""
    return "\n" * text.count("\n", 0, offset) + body


def read_value(text: str, i: int) -> int:
    """Index just past the expression starting at ``i``.

    An expression ends at a newline reached outside any bracket, which keeps
    ``value = {\\n  pw = ...\\n}`` and ``value = merge(\\n a,\\n b\\n)`` whole instead
    of truncating at the first newline.
    """
    depth = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i = skip_string(text, i)
            continue
        if c in "{[(":
            depth += 1
        elif c in "}])":
            if depth == 0:
                return i
            depth -= 1
        elif c == "\n" and depth == 0:
            return i
        i += 1
    return n


def parse_arguments(body: str, base_line: int = 1) -> dict[str, Argument]:
    """Return the ``name = expression`` arguments of a block body.

    Nested blocks are skipped. The first assignment wins, which matches how
    Terraform treats a duplicated argument (it is an error there, so either line
    is a fair thing to report).
    """
    args: dict[str, Argument] = {}
    i = 0
    n = len(body)
    at_line_start = True
    while i < n:
        c = body[i]
        if c in " \t":
            i += 1
            continue
        if c == "\n":
            at_line_start = True
            i += 1
            continue
        if at_line_start:
            m = _ARG_START_RE.match(body, i)
            if m:
                end = read_value(body, m.end())
                line = base_line + body.count("\n", 0, i)
                args.setdefault(m.group(1), Argument(m.group(1), body[m.end() : end].strip(), line))
                i = end
                continue
            header = _HEADER_RE.match(body, i)
            if header:
                close = match_brace(body, header.end() - 1)
                i = (close + 1) if close != -1 else n
                continue
        at_line_start = False
        i += 1
    return args
