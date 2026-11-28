"""Path pattern matching and normalization for argvgate."""

from __future__ import annotations

import os
import re
import sys
from typing import Iterable, List, Optional

DEFAULT_CASE_INSENSITIVE = sys.platform in ("darwin", "win32")


def expand_home(p: str, home: str) -> str:
    if p == "~":
        return home
    if p.startswith("~/"):
        return home.rstrip("/") + p[1:]
    return p


def _glob_to_regex(pat: str) -> str:
    out: List[str] = []
    i, n = 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "*":
            if pat[i:i + 3] == "**/":
                out.append("(?:.*/)?")
                i += 3
                continue
            if pat[i:i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pat.find("]", i + 2)
            if j < 0:
                out.append(re.escape(c))
            else:
                body = pat[i + 1:j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


class PathPattern:
    """A gitignore-flavoured pattern anchored to absolute paths.

    * ``~/x`` and ``/x`` are absolute.
    * ``**/x`` matches anywhere.
    * A pattern with no slash (``.env``) matches that name anywhere.
    * Anything else is relative to the policy root.
    * A match on a directory also matches everything beneath it.
    """

    def __init__(self, text: str, root: str, home: str, case_insensitive: bool):
        self.text = text
        p = text.strip()
        if not p:
            raise ValueError("empty path pattern")
        p = expand_home(p, home)
        if p.startswith("/"):
            full = p
        elif p.startswith("**/"):
            full = "/" + p
        elif "/" not in p:
            full = "/**/" + p
        else:
            full = os.path.join(root, p.lstrip("./") if p.startswith("./") else p)
        full = full.rstrip("/") or "/"
        while full.endswith("/**") and len(full) > 3:
            full = full[:-3]  # "dir/**" matches dir itself and everything below it
        rx = "^" + _glob_to_regex(full) + "(?:/.*)?$"
        flags = re.IGNORECASE if case_insensitive else 0
        self._rx = re.compile(rx, flags)
        self.case_insensitive = case_insensitive

    def matches(self, abspath: str) -> bool:
        return bool(self._rx.match(abspath))


def candidates(raw: str, cwds: Iterable[str], home: str) -> List[str]:
    """Absolute lexical and symlink-resolved forms of ``raw`` for each cwd."""
    seen: List[str] = []
    p = expand_home(raw, home)
    if p.startswith("file://"):
        p = p[7:]
    for cwd in cwds:
        if "\0" in p:
            continue  # cannot name a real file
        absp = os.path.normpath(os.path.join(cwd, p))
        for form in (absp, os.path.realpath(absp)):
            if form not in seen:
                seen.append(form)
    return seen


def walk_matches(directory: str, patterns: List[PathPattern], limit: int = 50000) -> Optional[str]:
    """Return the first existing path under ``directory`` matching a pattern.

    Returns the string ``"\0limit"`` if the walk hit the entry limit.
    """
    count = 0
    for base, dirs, files in os.walk(directory, followlinks=False):
        for name in dirs + files:
            count += 1
            if count > limit:
                return "\0limit"
            full = os.path.join(base, name)
            for pat in patterns:
                if pat.matches(full):
                    return full
    return None


def is_under(path: str, root: str, case_insensitive: bool) -> bool:
    if case_insensitive:
        path, root = path.lower(), root.lower()
    root = root.rstrip("/") or "/"
    return path == root or path.startswith(root + "/") or root == "/"
