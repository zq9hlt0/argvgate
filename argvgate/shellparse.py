"""A small, conservative POSIX-shell command parser.

It does not execute or fully emulate a shell. It extracts the simple commands
a line would run (argv, redirections, nested substitutions) and reports what it
could not understand as ``opaque`` notes, so callers can fail closed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_VAR_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_RESERVED_PREFIX = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "time"}
_RESERVED_SKIP = {"fi", "done", "esac", "}"}
_UNSUPPORTED_START = {"case", "function", "coproc", "select"}


@dataclass
class Word:
    """One shell word after quote removal."""

    text: str
    dynamic: bool = False  # contains an expansion we could not resolve
    glob: bool = False  # contains an unquoted glob character
    quoted: bool = False  # any part was quoted

    def __str__(self) -> str:  # pragma: no cover - debugging helper
        return self.text


@dataclass
class Redirect:
    op: str  # '>', '>>', '<', '>|', '&>', '&>>'
    target: Word


@dataclass
class SimpleCommand:
    argv: List[Word]
    redirects: List[Redirect] = field(default_factory=list)
    assigns: List[Tuple[str, Word]] = field(default_factory=list)
    piped_from: bool = False
    piped_to: bool = False
    depth: int = 0  # nesting depth of substitution / wrapper recursion


@dataclass
class Parsed:
    commands: List[SimpleCommand] = field(default_factory=list)
    opaque: List[Tuple[str, str]] = field(default_factory=list)  # (kind, detail)


class _Tok:
    __slots__ = ("kind", "word", "op", "fd")

    def __init__(self, kind: str, word: Optional[Word] = None, op: str = "", fd: str = ""):
        self.kind = kind  # 'word' | 'op' | 'redir'
        self.word = word
        self.op = op
        self.fd = fd


class ShellSyntaxError(ValueError):
    pass


def parse(command: str, env: Optional[dict] = None, _depth: int = 0) -> Parsed:
    """Parse ``command`` into simple commands. Never raises on odd input."""
    out = Parsed()
    if _depth > 8:
        out.opaque.append(("unparsed", "nesting too deep"))
        return out
    try:
        toks = _tokenize(command, env or {}, out, _depth)
    except ShellSyntaxError as exc:
        out.opaque.append(("unparsed", str(exc)))
        return out
    _group(toks, out, _depth)
    return out


# ---------------------------------------------------------------- tokenizer


def _find_close(s: str, i: int, open_c: str, close_c: str) -> int:
    """Index of the matching close char for the opener at s[i-1]; quote aware."""
    depth = 1
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                raise ShellSyntaxError("unterminated single quote")
            i = j + 1
            continue
        if c == '"':
            i += 1
            while i < n and s[i] != '"':
                if s[i] == "\\":
                    i += 1
                elif s[i] == "$" and i + 1 < n and s[i + 1] == "(":
                    i = _find_close(s, i + 2, "(", ")")
                    continue
                i += 1
            i += 1
            continue
        if c == open_c and open_c != close_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ShellSyntaxError("unterminated %s" % open_c)


_ANSI_ESC = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
             "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _ansi_c(s: str, i: int) -> Tuple[str, int]:
    """Decode $'...' starting after the opening quote."""
    buf = []
    n = len(s)
    while i < n:
        c = s[i]
        if c == "'":
            return "".join(buf), i + 1
        if c == "\\" and i + 1 < n:
            d = s[i + 1]
            if d in _ANSI_ESC:
                buf.append(_ANSI_ESC[d])
                i += 2
            elif d == "x":
                m = re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:])
                if m:
                    buf.append(chr(int(m.group(0), 16)))
                    i += 2 + len(m.group(0))
                else:
                    buf.append("\\x")
                    i += 2
            elif d in "01234567":
                m = re.match(r"[0-7]{1,3}", s[i + 1:])
                buf.append(chr(int(m.group(0), 8) & 0xFF))
                i += 1 + len(m.group(0))
            elif d == "u" or d == "U":
                m = re.match(r"[0-9a-fA-F]{1,%d}" % (4 if d == "u" else 8), s[i + 2:])
                if m:
                    try:
                        buf.append(chr(int(m.group(0), 16)))
                    except (ValueError, OverflowError):
                        buf.append("?")
                    i += 2 + len(m.group(0))
                else:
                    buf.append("\\" + d)
                    i += 2
            else:
                buf.append("\\" + d)
                i += 2
            continue
        buf.append(c)
        i += 1
    raise ShellSyntaxError("unterminated $'...' string")


def _expand_var(s: str, i: int, env: dict) -> Tuple[Optional[str], int]:
    """Handle $NAME / ${NAME} at s[i]=='$'. Returns (value|None, new_i)."""
    n = len(s)
    if i + 1 < n and s[i + 1] == "{":
        j = s.find("}", i + 2)
        if j < 0:
            raise ShellSyntaxError("unterminated ${")
        name = s[i + 2:j]
        if _VAR_NAME_RE.fullmatch(name) and name in env:
            return env[name], j + 1
        return None, j + 1
    m = _VAR_NAME_RE.match(s, i + 1)
    if m:
        name = m.group(0)
        return (env[name] if name in env else None), m.end()
    if i + 1 < n and s[i + 1] in "@*#?$!-0123456789":
        return None, i + 2
    return "$", i + 1  # lone '$'


def _tokenize(s: str, env: dict, out: Parsed, depth: int) -> List[_Tok]:
    toks: List[_Tok] = []
    n = len(s)
    i = 0
    pending_heredocs: List[Tuple[str, bool, bool]] = []  # (delim, strip_tabs, quoted)
    heredoc_targets: List[Redirect] = []

    def read_word(i: int) -> Tuple[Word, int]:
        buf: List[str] = []
        dynamic = False
        glob = False
        quoted = False
        while i < n:
            c = s[i]
            if c in " \t\n;&|()<>":
                if c in "<>" and i + 1 < n and s[i + 1] == "(" and not buf:
                    pass
                else:
                    break
            if c == "\\":
                if i + 1 < n:
                    if s[i + 1] == "\n":
                        i += 2
                        continue
                    buf.append(s[i + 1])
                    quoted = True
                    i += 2
                else:
                    i += 1
                continue
            if c == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise ShellSyntaxError("unterminated single quote")
                buf.append(s[i + 1:j])
                quoted = True
                i = j + 1
                continue
            if c == '"':
                quoted = True
                i += 1
                while i < n and s[i] != '"':
                    d = s[i]
                    if d == "\\" and i + 1 < n:
                        if s[i + 1] in '$`"\\':
                            buf.append(s[i + 1])
                        elif s[i + 1] == "\n":
                            pass
                        else:
                            buf.append("\\" + s[i + 1])
                        i += 2
                    elif d == "$" and i + 1 < n and s[i + 1] == "(":
                        j = _find_close(s, i + 2, "(", ")")
                        _sub(out, s[i + 2:j], env, depth)
                        buf.append(s[i:j + 1])
                        dynamic = True
                        i = j + 1
                    elif d == "$":
                        val, i2 = _expand_var(s, i, env)
                        if val is None:
                            buf.append(s[i:i2])
                            dynamic = True
                        else:
                            buf.append(val)
                        i = i2
                    elif d == "`":
                        j = s.find("`", i + 1)
                        if j < 0:
                            raise ShellSyntaxError("unterminated backtick")
                        _sub(out, s[i + 1:j], env, depth)
                        buf.append(s[i:j + 1])
                        dynamic = True
                        i = j + 1
                    else:
                        buf.append(d)
                        i += 1
                if i >= n:
                    raise ShellSyntaxError("unterminated double quote")
                i += 1
                continue
            if c == "$":
                if i + 1 < n and s[i + 1] == "'":
                    text, i = _ansi_c(s, i + 2)
                    buf.append(text)
                    quoted = True
                    continue
                if i + 1 < n and s[i + 1] == '"':
                    i += 1
                    continue
                if i + 1 < n and s[i + 1] == "(":
                    if s[i + 2:i + 3] == "(":  # arithmetic $(( ))
                        j = _find_close(s, i + 2, "(", ")")
                        buf.append(s[i:j + 1])
                        dynamic = True
                        i = j + 1
                        continue
                    j = _find_close(s, i + 2, "(", ")")
                    _sub(out, s[i + 2:j], env, depth)
                    buf.append(s[i:j + 1])
                    dynamic = True
                    i = j + 1
                    continue
                val, i2 = _expand_var(s, i, env)
                if val is None:
                    buf.append(s[i:i2])
                    dynamic = True
                else:
                    buf.append(val)
                i = i2
                continue
            if c == "`":
                j = s.find("`", i + 1)
                if j < 0:
                    raise ShellSyntaxError("unterminated backtick")
                _sub(out, s[i + 1:j], env, depth)
                buf.append(s[i:j + 1])
                dynamic = True
                i = j + 1
                continue
            if c in "<>" and i + 1 < n and s[i + 1] == "(":
                j = _find_close(s, i + 2, "(", ")")
                _sub(out, s[i + 2:j], env, depth)
                buf.append(s[i:j + 1])
                dynamic = True
                i = j + 1
                continue
            if c == "~" and not buf:
                # tilde expansion at word start
                m = re.match(r"~([A-Za-z0-9_.-]*)", s[i:])
                user = m.group(1)
                if user == "" and "HOME" in env:
                    buf.append(env["HOME"])
                    i += 1
                    continue
                if user == "" :
                    buf.append("~")
                    i += 1
                    continue
                buf.append("~" + user)
                dynamic = True  # ~user: unknown home
                i += 1 + len(user)
                continue
            if c in "*?[":
                glob = True
            buf.append(c)
            i += 1
        return Word("".join(buf), dynamic, glob, quoted), i

    while i < n:
        c = s[i]
        if c in " \t":
            i += 1
            continue
        if c == "\n":
            toks.append(_Tok("op", op="\n"))
            i += 1
            if pending_heredocs:
                i = _consume_heredocs(s, i, pending_heredocs, heredoc_targets, env, out, depth)
                pending_heredocs = []
                heredoc_targets = []
            continue
        if c == "#" and (i == 0 or s[i - 1] in " \t\n;&|()"):
            j = s.find("\n", i)
            i = n if j < 0 else j
            continue
        if c in ";&|":
            two = s[i:i + 2]
            if two in ("&&", "||", ";;", "|&"):
                toks.append(_Tok("op", op=two))
                i += 2
            elif s[i:i + 3] == ";;&":
                toks.append(_Tok("op", op=";;"))
                i += 3
            elif c == "&" and s[i:i + 2] == "&>":
                # &> / &>> redirection handled below
                op = "&>>" if s[i:i + 3] == "&>>" else "&>"
                i += len(op)
                while i < n and s[i] in " \t":
                    i += 1
                w, i = read_word(i)
                toks.append(_Tok("redir", word=w, op=op))
            else:
                toks.append(_Tok("op", op=c))
                i += 1
            continue
        if c in "()":
            if c == "(" and s[i:i + 2] == "((":
                out.opaque.append(("unparsed", "arithmetic command (( ))"))
            toks.append(_Tok("op", op=c))
            i += 1
            continue
        # redirections, possibly with a leading fd number
        m = None if s[i:i + 2] in ("<(", ">(") else re.match(r"(\d*)(>>|>\||>&|<<<|<<-|<<|<&|<>|>|<)", s[i:])
        if m:
            fd, op = m.group(1), m.group(2)
            i += len(m.group(0))
            while i < n and s[i] in " \t":
                i += 1
            if op in ("<<", "<<-"):
                w, i = read_word(i)
                pending_heredocs.append((w.text, op == "<<-", w.quoted))
                continue
            w, i = read_word(i)
            if op in (">&", "<&"):
                if w.text.isdigit() or w.text == "-":
                    continue
                toks.append(_Tok("redir", word=w, op=">" if op == ">&" else "<", fd=fd))
                continue
            if op == "<<<":
                continue  # here-string is data; substitutions were already extracted
            toks.append(_Tok("redir", word=w, op=op, fd=fd))
            continue
        w, i = read_word(i)
        if w.text == "" and not w.quoted and not w.dynamic:
            i += 1
            continue
        toks.append(_Tok("word", word=w))
    if pending_heredocs:
        _consume_heredocs(s, n, pending_heredocs, heredoc_targets, env, out, depth)
    return toks


def _consume_heredocs(s, i, pending, targets, env, out, depth) -> int:
    n = len(s)
    for delim, strip, quoted in pending:
        body_lines = []
        found = False
        while i < n:
            j = s.find("\n", i)
            line = s[i:] if j < 0 else s[i:j]
            i = n if j < 0 else j + 1
            check = line.lstrip("\t") if strip else line
            if check == delim:
                found = True
                break
            body_lines.append(line)
        if not found:
            out.opaque.append(("unparsed", "unterminated heredoc"))
        body = "\n".join(body_lines)
        if not quoted and ("$(" in body or "`" in body):
            # An unquoted heredoc body runs command substitutions.
            for m in re.finditer(r"\$\(", body):
                try:
                    j = _find_close(body, m.end(), "(", ")")
                except ShellSyntaxError:
                    out.opaque.append(("unparsed", "unterminated substitution in heredoc"))
                    continue
                _sub(out, body[m.end():j], env, depth)
            for m in re.finditer(r"`([^`]*)`", body):
                _sub(out, m.group(1), env, depth)
    return i


def _sub(out: Parsed, text: str, env: dict, depth: int) -> None:
    inner = parse(text, env, depth + 1)
    for c in inner.commands:
        c.depth = max(c.depth, depth + 1)
        out.commands.append(c)
    out.opaque.extend(inner.opaque)


# ------------------------------------------------------------------ grouping


def _group(toks: List[_Tok], out: Parsed, depth: int) -> None:
    cur_words: List[Word] = []
    cur_redirs: List[Redirect] = []
    piped_from = False

    def flush(next_is_pipe: bool) -> None:
        nonlocal cur_words, cur_redirs, piped_from
        words = cur_words
        redirs = cur_redirs
        cur_words, cur_redirs = [], []
        was_piped_from = piped_from
        piped_from = next_is_pipe
        if not words and not redirs:
            return
        assigns: List[Tuple[str, Word]] = []
        # leading reserved words / assignments
        k = 0
        while k < len(words):
            w = words[k]
            if not w.quoted and not w.dynamic and w.text in _RESERVED_PREFIX:
                k += 1
                continue
            if not w.quoted and not w.dynamic and w.text in _RESERVED_SKIP and k == len(words) - 1:
                k += 1
                continue
            if _ASSIGN_RE.match(w.text) and not w.quoted:
                name, _, val = w.text.partition("=")
                assigns.append((name.rstrip("+"), Word(val, w.dynamic, w.glob, w.quoted)))
                k += 1
                continue
            break
        words = words[k:]
        if words and not words[0].quoted and words[0].text in _UNSUPPORTED_START:
            out.opaque.append(("unparsed", "unsupported shell construct: %s" % words[0].text))
        if words and not words[0].quoted and words[0].text == "for":
            # for NAME in WORDS; do ...  -> the word list is data, but it feeds the loop body.
            if "in" in [w.text for w in words]:
                idx = [w.text for w in words].index("in")
                words = [Word("for-list")] + words[idx + 1:]
            else:
                words = []
        if words or redirs or assigns:
            out.commands.append(SimpleCommand(words, redirs, assigns, was_piped_from, next_is_pipe, depth))

    for t in toks:
        if t.kind == "word":
            cur_words.append(t.word)
        elif t.kind == "redir":
            cur_redirs.append(Redirect(t.op, t.word))
        else:
            op = t.op
            if op in ("|", "|&"):
                flush(True)
            elif op in (";", "&&", "||", "&", "\n", "(", ")", ";;"):
                flush(False)
    flush(False)
