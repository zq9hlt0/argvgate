"""Command rule patterns.

A rule is a space separated list of tokens, for example ``git push --force|-f``.

* Tokens that do not start with ``-`` are matched in order against the
  command name and its leading non-flag arguments (fnmatch wildcards allowed).
* Tokens that start with ``-`` must appear somewhere among the arguments.
  ``a|b`` means either spelling. Combined short flags are split, so
  ``rm -r|-R|--recursive`` matches ``rm -fr`` and ``rm -rf``.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import List, Sequence, Set, Tuple


@dataclass
class Rule:
    text: str
    positional: List[str]
    flag_groups: List[List[str]]


def compile_rule(text: str) -> Rule:
    toks = text.split()
    if not toks:
        raise ValueError("empty command rule")
    pos: List[str] = []
    flags: List[List[str]] = []
    for t in toks:
        if t.startswith("-") and t != "-":
            alts = [a for a in t.split("|") if a]
            for a in alts:
                if not a.startswith("-"):
                    raise ValueError("flag alternatives must all start with '-': %r" % t)
            flags.append(alts)
        else:
            pos.append(t)
    if not pos:
        raise ValueError("a command rule needs a command name: %r" % text)
    return Rule(text, pos, flags)


def split_flags(args: Sequence[str]) -> Tuple[List[str], Set[str]]:
    """Return (positionals, flag set). ``--`` ends flag parsing."""
    positional: List[str] = []
    flags: Set[str] = set()
    done = False
    for a in args:
        if done:
            positional.append(a)
        elif a == "--":
            done = True
        elif a.startswith("--") and len(a) > 2:
            flags.add(a.split("=", 1)[0])
        elif a.startswith("-") and len(a) > 1:
            body = a[1:]
            flags.add(a)
            for ch in body.split("=", 1)[0]:
                flags.add("-" + ch)
        else:
            positional.append(a)
    return positional, flags


def matches(rule: Rule, name: str, args: Sequence[str]) -> bool:
    positional, flags = split_flags(args)
    seq = [name] + positional
    if len(seq) < len(rule.positional):
        return False
    for tok, got in zip(rule.positional, seq):
        if not fnmatch.fnmatchcase(got, tok):
            return False
    for group in rule.flag_groups:
        if not any(g in flags or any(f.startswith(g + "=") for f in flags) for g in group):
            return False
    return True
