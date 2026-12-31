"""Policy evaluation: turns parsed commands into allow / ask / deny."""

from __future__ import annotations

import glob as _glob
import os
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import netcheck, shellparse
from .paths import PathPattern, candidates, expand_home, is_under, walk_matches
from .policy import Policy
from .rules import compile_rule, matches as rule_matches, split_flags
from .shellparse import SimpleCommand, Word

SEVERITY = {"allow": 0, "ask": 1, "deny": 2}
MAX_DEPTH = 6

# --------------------------------------------------------------- command tables

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh"}
INTERPRETERS_INLINE = {
    "python": {"-c"}, "node": {"-e", "-p", "--eval", "--print"}, "nodejs": {"-e", "-p", "--eval", "--print"},
    "ruby": {"-e"}, "perl": {"-e", "-E"}, "php": {"-r"}, "lua": {"-e"}, "osascript": {"-e"},
    "pwsh": {"-c", "-command", "-encodedcommand"}, "powershell": {"-c", "-command", "-encodedcommand"},
    "deno": {"eval"}, "bun": {"-e", "--eval"}, "Rscript": {"-e"},
}
WRAPPER_ARITY: Dict[str, Set[str]] = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t"},  # short ones: see _option
    "doas": {"-u", "-C"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "nice": {"-n"}, "ionice": {"-c", "-n", "-p"}, "stdbuf": {"-i", "-o", "-e"},
    "nohup": set(), "setsid": set(), "time": {"-f", "-o"}, "command": set(), "builtin": set(),
    "exec": {"-a"}, "unbuffer": set(), "caffeinate": {"-t"}, "chronic": set(),
}
READ_CMDS = {
    "cat", "tac", "head", "tail", "less", "more", "bat", "batcat", "nl", "od", "xxd", "hexdump", "strings",
    "wc", "file", "stat", "sort", "uniq", "cut", "paste", "diff", "cmp", "comm", "md5sum", "sha1sum",
    "sha256sum", "sha512sum", "cksum", "b2sum", "base64", "base32", "fold", "fmt", "rev", "column", "ls",
    "dir", "vdir", "tree", "du", "realpath", "readlink", "open", "xdg-open", "code", "vim", "vi", "nano",
    "emacs", "view", "pr", "expand", "unexpand", "tr", "jq", "yq", "source", ".", "ar", "openssl", "gpg",
    "shasum", "lsattr", "getfacl", "xattr", "pbcopy", "xclip", "wl-copy", "fd", "locate",
}
MAX_CWDS = 64  # directories one command may visit
TIME_LIMIT = 10.0  # seconds spent on one command before giving up
GREP_LIKE = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "ugrep", "sed", "awk", "gawk", "mawk"}
GREP_ALWAYS_RECURSIVE = {"rg", "ag", "ack"}
WRITE_CMDS = {"rm", "rmdir", "unlink", "shred", "truncate", "touch", "mkdir", "chmod", "chown", "chgrp",
              "mktemp", "mkfifo", "mknod", "setfacl", "chattr", "trash", "trash-put"}
COPY_CMDS = {"cp", "mv", "rsync", "scp", "install", "ln"}
ALWAYS_RECURSIVE = {"tar", "zip", "unzip", "rsync", "ar", "7z", "7za"}
FLAG_RECURSIVE = {
    "grep": {"-r", "-R", "--recursive", "--dereference-recursive"},
    "egrep": {"-r", "-R", "--recursive"}, "fgrep": {"-r", "-R", "--recursive"}, "ugrep": {"-r", "-R", "--recursive"},
    "cp": {"-r", "-R", "-a", "--recursive", "--archive"}, "scp": {"-r"}, "rm": {"-r", "-R", "--recursive"},
    "chmod": {"-R", "--recursive"}, "chown": {"-R", "--recursive"}, "chgrp": {"-R", "--recursive"},
    "ls": {"-R", "--recursive"}, "diff": {"-r", "--recursive"}, "zip": {"-r"}, "mv": {"-"}, "shred": set(),
    "trash": {"-r"},
}
HOST_CMDS = {"ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "telnet", "ping", "ftp", "curl", "wget",
             "nmap", "socat", "mosh", "http", "https", "xh", "aria2c", "dig", "nslookup", "host", "traceroute"}
CURL_VALUE_OPTS = {
    "-o", "-d", "-H", "-X", "-u", "-A", "-e", "-b", "-c", "-F", "-T", "-w", "-m", "-x", "-K", "-E", "-r",
    "-y", "-Y", "-z", "-C", "-D", "-U", "--output", "--data", "--header", "--request", "--user", "--user-agent",
    "--referer", "--cookie", "--cookie-jar", "--form", "--upload-file", "--write-out", "--max-time",
    "--proxy", "--config", "--cert", "--key", "--cacert", "--resolve", "--connect-to", "--retry",
    "--data-raw", "--data-binary", "--data-urlencode", "--json", "--url-query", "--limit-rate",
}
WGET_VALUE_OPTS = {"-O", "-o", "-a", "-i", "-t", "-T", "-w", "-P", "-e", "-U", "-l", "-Q", "--output-document",
                   "--output-file", "--header", "--user-agent", "--post-data", "--post-file", "--directory-prefix",
                   "--input-file", "--tries", "--timeout", "--wait", "--proxy-user", "--user", "--password"}
SSH_VALUE_OPTS = {"-p", "-i", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-b", "-c", "-m", "-E", "-S", "-W", "-w", "-B", "-I", "-O", "-Q"}
GIT_GLOBAL_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"}
NO_FILE_CMDS = {"echo", "printf", "true", "false", ":", "test", "[", "[[", "sleep", "export", "set", "unset", "alias",
                "type", "which", "exit", "return", "wait", "kill", "pwd", "date", "whoami", "id", "uname", "hostname",
                "seq", "yes", "read", "shift", "umask", "ulimit", "trap", "history", "jobs", "fg", "bg"}
SPECIAL_DEVICES = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/stdin", "/dev/zero", "/dev/random", "/dev/urandom"}
_PROC_RE = re.compile(r"^/proc/(self|thread-self|\d+)/(cwd|root|fd|exe|environ|task)(/|$)")
_HOSTNAME_RE = re.compile(r"^(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+(?::\d+)?$|^localhost(?::\d+)?$|^\d+(?::\d+)?$")


class _GiveUp(Exception):
    """The command is too much work to check in full."""


@dataclass
class Finding:
    action: str
    kind: str
    detail: str
    rule: str = ""

    def line(self) -> str:
        extra = " [%s]" % self.rule if self.rule else ""
        return "%s %s: %s%s" % (self.action, self.kind, self.detail, extra)


@dataclass
class Decision:
    action: str = "allow"
    findings: List[Finding] = field(default_factory=list)
    trace: List[str] = field(default_factory=list)

    def add(self, f: Finding) -> None:
        self.findings.append(f)
        if SEVERITY[f.action] > SEVERITY[self.action]:
            self.action = f.action

    def reason(self) -> str:
        top = [f for f in self.findings if f.action == self.action]
        if not top:
            return "no rule matched"
        return "; ".join(f.detail + (" (%s)" % f.rule if f.rule else "") for f in top[:3])


def brace_expand(text: str, limit: int = 64) -> List[str]:
    """Bash-style brace expansion for an unquoted word, bounded."""
    for m in re.finditer(r"\{([^{}]*)\}", text):
        inner = m.group(1)
        rng = re.fullmatch(r"(-?\d+)\.\.(-?\d+)", inner)
        if rng:
            a, b = int(rng.group(1)), int(rng.group(2))
            step = 1 if b >= a else -1
            alts = [str(x) for x in range(a, b + step, step)][:limit]
        elif "," in inner:
            alts = inner.split(",")
        else:
            continue
        pre, post = text[:m.start()], text[m.end():]
        out: List[str] = []
        for alt in alts:
            for r in brace_expand(pre + alt + post, limit):
                out.append(r)
                if len(out) >= limit:
                    return out
        return out
    return [text]


_VARIABLE = re.compile(r"\$(?:\w+|[@*#?$!-])")


def _outside_expansions(text: str) -> str:
    """What is left of a word without its $(...), `...`, ${...} and $VAR parts.

    One pass, so a deeply nested word cannot stall the gate. Anything left
    unclosed keeps the whole word.
    """
    out: List[str] = []
    closers: List[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        var = _VARIABLE.match(text, i) if c == "$" else None
        if closers and c == closers[-1]:
            closers.pop()
        elif c == "`":
            closers.append("`")
        elif text.startswith(("$(", "${"), i):
            closers.append(")" if text[i + 1] == "(" else "}")
            i += 1
        elif c == "(" and closers and closers[-1] == ")":
            closers.append(")")
        elif var:
            i = var.end()
            continue
        elif not closers:
            out.append(c)
        i += 1
    return text if closers else "".join(out)


_DEFAULTED = re.compile(r"\$\{\w+:?[-=+]([^{}$`]*)\}")


def _written_default(text: str) -> Optional[str]:
    """The word as it reads when each ${VAR:-x} takes the x written in it.

    None if the word has no such part, or still needs a value from outside.
    A fixed number of passes covers ordinary nesting and stays linear.
    """
    out = text
    for _ in range(3):
        out = _DEFAULTED.sub(r"\1", out)
    if out == text or "$" in out or "`" in out:
        return None
    # ${D:-"/etc/x"}: the shell drops these quotes and backslashes
    return re.sub(r"""["'\\]""", "", out) or None


class Engine:
    def __init__(self, policy: Policy, cwd: Optional[str] = None, home: Optional[str] = None,
                 root: Optional[str] = None):
        self.policy = policy
        self.cwd = os.path.abspath(cwd or os.getcwd())
        self.home = home or os.environ.get("HOME") or os.path.expanduser("~")
        proot = policy.root
        if root:
            self.root = os.path.abspath(root)
        elif proot:
            self.root = os.path.abspath(os.path.join(self.cwd, expand_home(proot, self.home)))
        else:
            self.root = self.cwd
        ci = policy.case_insensitive
        self.deny_read = [PathPattern(p, self.root, self.home, ci) for p in policy.deny_read]
        self.deny_write = [PathPattern(p, self.root, self.home, ci) for p in policy.deny_write]
        self.write_roots: List[str] = []
        for p in policy.write_roots:
            r = self._root_abs(p)
            for form in (r, os.path.realpath(r)):  # /tmp is a symlink on macOS
                if form not in self.write_roots:
                    self.write_roots.append(form)
        self.rules_deny = [compile_rule(r) for r in policy.command_deny]
        self.rules_ask = [compile_rule(r) for r in policy.command_ask]
        self.rules_allow = [compile_rule(r) for r in policy.command_allow]
        self._cwds: List[str] = [self.cwd]

    def _root_abs(self, p: str) -> str:
        p = expand_home(p, self.home)
        if not p.startswith("/"):
            p = os.path.join(self.root, p)
        return os.path.normpath(p)

    # ------------------------------------------------------------ public API

    def check_bash(self, command: str) -> Decision:
        dec = Decision()
        self._cwds = [self.cwd]
        self._deadline = time.monotonic() + TIME_LIMIT
        try:
            parsed = shellparse.parse(command, {"HOME": self.home, "PWD": self.cwd})
            for kind, detail in parsed.opaque:
                self._opaque(dec, kind, detail)
            for cmd in parsed.commands:
                self._run(dec, cmd, 0)
        except _GiveUp as e:
            self._gave_up(dec, "%s; split it into smaller commands" % e)
        return dec

    def check_path(self, access: str, path: str, recursive: bool = False) -> Decision:
        dec = Decision()
        self._cwds = [self.cwd]
        self._deadline = time.monotonic() + TIME_LIMIT
        try:
            self._path(dec, access, Word(path), recursive, "tool call")
        except _GiveUp:
            self._gave_up(dec, "path takes too long to check")
        return dec

    def check_url(self, url: str) -> Decision:
        dec = Decision()
        hosts = netcheck.hosts_in(url) or ([netcheck.normalize_host(url.split("/")[0])] if url else [])
        for h in hosts:
            self._host(dec, h, "url")
        return dec

    def check_tool(self, tool: str, tool_input: dict) -> Decision:
        ti = tool_input or {}
        if tool == "Bash":
            return self.check_bash(str(ti.get("command", "")))
        if tool in ("Read", "NotebookRead"):
            return self.check_path("read", str(ti.get("file_path") or ti.get("notebook_path") or ""))
        if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            return self.check_path("write", str(ti.get("file_path") or ti.get("notebook_path") or ""))
        if tool == "Grep":
            return self.check_path("read", str(ti.get("path") or self.cwd), recursive=True)
        if tool in ("Glob", "LS"):
            return self.check_path("read", str(ti.get("path") or self.cwd))
        if tool == "WebFetch":
            return self.check_url(str(ti.get("url", "")))
        dec = Decision()
        dec.trace.append("tool %s is not covered by argvgate" % tool)
        return dec

    # -------------------------------------------------------------- findings

    def _gave_up(self, dec: Decision, detail: str) -> None:
        # Always deny, whatever the policy says about unparsed commands: the
        # rest is unchecked, and a hook that times out may let it through.
        dec.add(Finding("deny", "limit", detail, "limit"))

    def _opaque(self, dec: Decision, kind: str, detail: str) -> None:
        act = self.policy.opaque_action(kind)
        if act != "allow":
            dec.add(Finding(act, "opaque:" + kind, detail, "opaque.%s" % kind if kind in self.policy.opaque else "opaque.default"))
        dec.trace.append("opaque %s: %s -> %s" % (kind, detail, act))

    def _host(self, dec: Decision, host: str, where: str) -> None:
        p = self.policy
        if p.deny_hosts and netcheck.host_matches(host, p.deny_hosts):
            dec.add(Finding("deny", "network", "host %s is on the deny list" % host, "network.deny_hosts"))
        elif p.allow_hosts and not netcheck.host_matches(host, p.allow_hosts):
            dec.add(Finding(p.network_violation, "network", "host %s is not on the allow list" % host, "network.allow_hosts"))
        dec.trace.append("host %s (%s)" % (host, where))

    # ------------------------------------------------------------------ paths

    def _expand_candidates(self, word: Word) -> List[str]:
        texts = [word.text]
        if not word.quoted and "{" in word.text:
            texts = brace_expand(word.text)
        out: List[str] = []
        for t in texts:
            out.append(t)
            if word.glob:
                for cwd in self._cwds:
                    pat = os.path.join(cwd, expand_home(t, self.home)) if not expand_home(t, self.home).startswith("/") else expand_home(t, self.home)
                    for m in _glob.glob(pat)[:200]:
                        out.append(m)
        return out

    def _path(self, dec: Decision, access: str, word: Word, recursive: bool, who: str) -> None:
        if word.dynamic:
            written = _written_default(word.text)
            if written:  # "${D:-/etc/passwd}" names a path the command may use
                self._path(dec, access, Word(written, False, word.glob, word.quoted), recursive, who)
            self._opaque(dec, "dynamic_path", "%s: path built from an expansion: %s" % (who, word.text))
            return
        pats = self.deny_read if access == "read" else self.deny_write
        rule = "paths.deny_read" if access == "read" else "paths.deny_write"
        for text in self._expand_candidates(word):
            self._check_time()
            if text in SPECIAL_DEVICES:
                continue
            hit = False
            if _PROC_RE.match(os.path.normpath(os.path.join(self.cwd, expand_home(text, self.home)))):
                self._opaque(dec, "dynamic_path", "%s uses a /proc path that points at the checking process, not the agent: %s" % (who, text))
                continue
            for cand in candidates(text, self._cwds, self.home):
                for pat in pats:
                    if pat.matches(cand):
                        dec.add(Finding("deny", "path-" + access, "%s %ss %s, which matches '%s'" % (who, access, cand, pat.text), rule))
                        hit = True
                        break
                if hit:
                    break
                if access == "write" and self.write_roots and not hit:
                    inside = all(any(is_under(c, r, self.policy.case_insensitive) for r in self.write_roots)
                                 for c in candidates(text, self._cwds, self.home))
                    if not inside:
                        dec.add(Finding(self.policy.outside_write, "path-write", "%s writes %s, outside paths.write_roots" % (who, cand), "paths.write_roots"))
                        hit = True
                        break
            dec.trace.append("%s %s %s%s" % (who, access, text, " (recursive)" if recursive else ""))
            if recursive and not hit:
                for cand in candidates(text, self._cwds, self.home):
                    if os.path.isdir(cand):
                        found = walk_matches(cand, pats)
                        if found == "\0limit":
                            self._opaque(dec, "unbounded_walk", "%s recurses into %s, too large to inspect" % (who, cand))
                        elif found:
                            dec.add(Finding("deny", "path-" + access, "%s recurses into %s and reaches %s" % (who, cand, found), rule))
                        break

    # ------------------------------------------------------------ run command

    def _check_time(self) -> None:
        if time.monotonic() > self._deadline:
            raise _GiveUp("command takes too long to check")

    def _run(self, dec: Decision, cmd: SimpleCommand, depth: int) -> None:
        self._check_time()
        if depth > MAX_DEPTH:
            self._opaque(dec, "unparsed", "wrapper nesting too deep")
            return
        for r in cmd.redirects:
            t = r.target
            if r.op == "<":
                self._path(dec, "read", t, False, "redirect <")
            else:
                self._path(dec, "write", t, False, "redirect " + r.op)
                if r.op == "<>":
                    self._path(dec, "read", t, False, "redirect <>")
        argv = list(cmd.argv)
        if not argv:
            return
        if argv[0].dynamic:
            self._opaque(dec, "dynamic_command", "command name comes from an expansion: %s" % argv[0].text)
            return
        layers: List[Tuple[str, List[Word]]] = []
        name, args = os.path.basename(argv[0].text), argv[1:]
        stdin_args = False
        while True:
            layers.append((name, args))
            nxt = self._unwrap(dec, name, args, cmd, depth)
            if nxt is None:
                break
            kind, payload = nxt
            if kind == "done":
                break
            if kind == "argv":
                name, args, stdin_args_new = payload
                stdin_args = stdin_args or stdin_args_new
                if depth > MAX_DEPTH or len(layers) > MAX_DEPTH:
                    self._opaque(dec, "unparsed", "wrapper nesting too deep")
                    break
                continue
        dec.trace.append("command %s" % " ".join(w.text for w in argv))
        for k, (nm, ag) in enumerate(layers):
            if nm == "git":
                layers[k] = (nm, self._git_strip(dec, ag))
        self._apply_rules(dec, layers)
        inner_name, inner_args = layers[-1]
        self._apply_semantics(dec, inner_name, inner_args, cmd, stdin_args)

    # ---- wrappers

    def _unwrap(self, dec, name, args, cmd, depth):
        """Return ("argv", (name, args, stdin_args)) to keep unwrapping,
        ("done", None) when sub-commands were analyzed, or None for a terminal command."""
        texts = [a.text for a in args]
        if name in WRAPPER_ARITY:
            i = 0
            arity = WRAPPER_ARITY[name]
            if name == "timeout":
                # timeout [OPTION] DURATION COMMAND...
                while i < len(args) and args[i].text.startswith("-"):
                    i += 2 if args[i].text in arity else 1
                i += 1
            else:
                while i < len(args) and args[i].text.startswith("-") and args[i].text != "-":
                    if args[i].text == "--":
                        i += 1
                        break
                    if name == "sudo":
                        i += self._option(dec, args, i, "ughpCDRTUrt", "D", "--chdir")
                    else:
                        i += 2 if args[i].text in arity else 1
            return self._next(dec, args[i:], cmd, depth)
        if name == "env":
            i = 0
            while i < len(args):
                t = args[i].text
                if t == "-S" or t == "--split-string":
                    if i + 1 < len(args):
                        return self._sub_parse(dec, args[i + 1], cmd, depth)
                    return ("done", None)
                if t == "--unset":
                    i += 2
                elif t.startswith("-") and t != "-":
                    i += self._option(dec, args, i, "uC", "C", "--chdir")
                elif shellparse._ASSIGN_RE.match(t):
                    i += 1
                else:
                    break
            return self._next(dec, args[i:], cmd, depth)
        if name in SHELLS or re.fullmatch(r"(ba|z|da|k|a)?sh", name):
            return self._shell(dec, name, args, cmd, depth)
        if name == "eval":
            if any(a.dynamic for a in args):
                self._opaque(dec, "eval", "eval of a string built from an expansion")
                return ("done", None)
            return self._sub_parse(dec, Word(" ".join(texts)), cmd, depth)
        if name == "watch":
            i = 0
            while i < len(args) and args[i].text.startswith("-"):
                i += 2 if args[i].text in ("-n", "-d", "--interval") else 1
            rest = args[i:]
            if rest:
                if any(a.dynamic for a in rest):
                    self._opaque(dec, "eval", "watch command built from an expansion")
                    return ("done", None)
                return self._sub_parse(dec, Word(" ".join(a.text for a in rest)), cmd, depth)
            return ("done", None)
        if name == "xargs":
            i = 0
            arity = {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "-J", "--arg-file", "--delimiter", "--max-args", "--max-procs"}
            while i < len(args) and args[i].text.startswith("-"):
                if args[i].text == "--":
                    i += 1
                    break
                if args[i].text in ("-a", "--arg-file") and i + 1 < len(args):
                    self._path(dec, "read", args[i + 1], False, "xargs -a")
                i += 2 if args[i].text in arity else 1
            return self._next(dec, args[i:], cmd, depth, stdin_args=True)
        if name == "find":
            return self._find(dec, args, cmd, depth)
        return None

    def _option(self, dec, args, i, with_value: str, letter: str, long: str) -> int:
        """Read the wrapper option at args[i], following it if it changes
        directory (-D dir, -Ddir, -nD dir, --chdir=dir). Returns how many
        words it takes up."""
        t = args[i].text
        value, words = None, 1
        if t.startswith("--"):
            flag, eq, glued = t.partition("=")
            if flag == long:
                value, words = (glued, 1) if eq else (None, 2)
                if not eq and i + 1 < len(args):
                    value = args[i + 1].text
        else:
            for at, ch in enumerate(t[1:], 1):
                if ch in with_value:
                    glued = t[at + 1:]
                    words = 1 if glued else 2
                    if ch == letter:
                        value = glued or (args[i + 1].text if i + 1 < len(args) else None)
                    break
        if value and not args[i].dynamic and not (words == 2 and args[i + 1].dynamic):
            self._chdir(dec, expand_home(value, self.home))
        return words

    def _chdir(self, dec, target: str) -> None:
        """Follow a directory change. Earlier directories stay on the list, so
        relative paths are checked against each of them; the newest is last."""
        new = os.path.normpath(os.path.join(self._cwds[-1], target))
        if new in self._cwds:
            self._cwds.remove(new)
        elif len(self._cwds) >= MAX_CWDS:
            raise _GiveUp("command changes into too many directories to check")
        self._cwds.append(new)

    def _next(self, dec, rest, cmd, depth, stdin_args=False):
        if not rest:
            return ("done", None)
        if rest[0].dynamic:
            self._opaque(dec, "dynamic_command", "wrapped command name comes from an expansion: %s" % rest[0].text)
            return ("done", None)
        return ("argv", (os.path.basename(rest[0].text), list(rest[1:]), stdin_args))

    def _sub_parse(self, dec, word, cmd, depth):
        if word.dynamic:
            self._opaque(dec, "eval", "command string built from an expansion: %s" % word.text)
            return ("done", None)
        inner = shellparse.parse(word.text, {"HOME": self.home, "PWD": self._cwds[-1]}, depth + 1)
        for kind, detail in inner.opaque:
            self._opaque(dec, kind, detail)
        for c in inner.commands:
            self._run(dec, c, depth + 1)
        return ("done", None)

    def _shell(self, dec, name, args, cmd, depth):
        i = 0
        script = None
        while i < len(args):
            t = args[i].text
            if t == "--":
                i += 1
                break
            if t.startswith("-") and not t.startswith("--") and "c" in t[1:] and len(t) > 1 and t[1:].isalpha():
                if i + 1 < len(args):
                    script = args[i + 1]
                    break
                return ("done", None)
            if t.startswith("-") or t.startswith("+"):
                i += 2 if t in ("-o", "+o", "--rcfile", "--init-file") else 1
                continue
            break
        if script is not None:
            return self._sub_parse(dec, script, cmd, depth)
        rest = args[i:]
        if rest:
            self._path(dec, "read", rest[0], False, name + " script")
            if rest[0].text.startswith("<("):
                self._opaque(dec, "pipe_to_shell", "%s runs a process substitution" % name)
            return None
        if cmd.piped_from:
            self._opaque(dec, "pipe_to_shell", "output of another command is piped into %s" % name)
        return None

    def _find(self, dec, args, cmd, depth):
        roots: List[Word] = []
        i = 0
        while i < len(args) and not args[i].text.startswith("-") and args[i].text not in ("(", "!", ")"):
            roots.append(args[i])
            i += 1
        if not roots:
            roots = [Word(".")]
        # find on its own only lists names. It reads contents when it runs a command on the matches.
        runs_command = any(a.text in ("-exec", "-execdir", "-ok", "-okdir") for a in args)
        for r in roots:
            self._path(dec, "read", r, runs_command, "find")
        j = i
        while j < len(args):
            t = args[j].text
            if t in ("-delete",):
                for r in roots:
                    self._path(dec, "write", r, True, "find -delete")
            if t in ("-fprint", "-fprint0", "-fprintf", "-fls") and j + 1 < len(args):
                self._path(dec, "write", args[j + 1], False, "find " + t)
            if t in ("-exec", "-execdir", "-ok", "-okdir"):
                k = j + 1
                sub: List[Word] = []
                while k < len(args) and args[k].text not in (";", "+", "\\;"):
                    sub.append(args[k])
                    k += 1
                if sub and not sub[0].dynamic:
                    # {} is a path that find discovered under the roots, already covered by the recursive read.
                    sub = [Word("{}-find-path") if a.text == "{}" else a for a in sub]
                    synth = SimpleCommand(sub, [], [], False, False, depth + 1)
                    self._run(dec, synth, depth + 1)
                elif sub:
                    self._opaque(dec, "dynamic_command", "find -exec command built from an expansion")
                j = k
            j += 1
        return None

    # -------------------------------------------------------------- rules

    def _apply_rules(self, dec, layers):
        for nm, ag in layers:
            texts = [a.text for a in ag]
            line = " ".join([nm] + texts)[:120]
            for r in self.rules_deny:
                if rule_matches(r, nm, texts):
                    dec.add(Finding("deny", "command", "command '%s' is denied" % line, "commands.deny: " + r.text))
            for r in self.rules_ask:
                if rule_matches(r, nm, texts):
                    dec.add(Finding("ask", "command", "command '%s' needs confirmation" % line, "commands.ask: " + r.text))
        # default / allow list applies to the innermost command only
        nm, ag = layers[-1]
        texts = [a.text for a in ag]
        if self.policy.command_default != "allow":
            if not any(rule_matches(r, nm, texts) for r in self.rules_allow):
                dec.add(Finding(self.policy.command_default, "command",
                                "command '%s' is not on the allow list" % " ".join([nm] + texts)[:120], "commands.default"))

    # ------------------------------------------------------------ semantics

    def _git_strip(self, dec, args: List[Word]) -> List[Word]:
        i = 0
        while i < len(args) and args[i].text.startswith("-"):
            t = args[i].text
            if t == "-C" and i + 1 < len(args) and not args[i + 1].dynamic:
                self._chdir(dec, args[i + 1].text)
            if t == "-c" and i + 1 < len(args) and re.match(r"(?i)alias\.[^=]*=!", args[i + 1].text):
                self._opaque(dec, "inline_code", "git -c alias with a shell command")
            i += 2 if t in GIT_GLOBAL_VALUE_OPTS else 1
        return args[i:]

    def _positionals(self, args: Sequence[Word], value_opts: Set[str] = frozenset()) -> List[Word]:
        out: List[Word] = []
        i = 0
        ended = False
        while i < len(args):
            t = args[i].text
            if ended:
                out.append(args[i])
            elif t == "--":
                ended = True
            elif t.startswith("-") and len(t) > 1:
                if t in value_opts:
                    i += 1
            else:
                out.append(args[i])
            i += 1
        return out

    def _pathish(self, w: Word) -> bool:
        self._check_time()  # testing a long argument list is work too
        t = w.text
        if w.dynamic or w.glob:
            return True
        if "/" in t or t.startswith(".") or t.startswith("~"):
            return True
        return any(os.path.exists(os.path.join(c, t)) for c in self._cwds) if t else False

    def _apply_semantics(self, dec, name, args: List[Word], cmd: SimpleCommand, stdin_args: bool) -> None:
        texts = [a.text for a in args]
        pos_all, flags = split_flags(texts)
        base = re.sub(r"[0-9.]+$", "", name)
        if stdin_args and (name in READ_CMDS or name in GREP_LIKE or name in WRITE_CMDS or name in COPY_CMDS or name == "tee"):
            self._opaque(dec, "dynamic_path", "%s gets some of its paths from xargs input" % name)
        # inline code
        inline = INTERPRETERS_INLINE.get(base) or INTERPRETERS_INLINE.get(name)
        if inline and any(t in inline or (t.startswith("-") and not t.startswith("--") and len(t) > 2 and t[1] in "ceEpr" and t[:2] in inline) for t in texts):
            self._opaque(dec, "inline_code", "%s runs inline code" % name)
        elif (inline or base in ("python", "node", "ruby", "perl", "php", "lua")) and cmd.piped_from and not [t for t in texts if not t.startswith("-")]:
            self._opaque(dec, "pipe_to_shell", "code piped into %s" % name)
        elif base == "python" and texts[:2] in (["-m", "http.server"], ["-m", "SimpleHTTPServer"]):
            where = [w for w in args[2:] if not w.text.startswith("-") and not w.text.isdigit()]
            self._path(dec, "read", where[0] if where else Word("."), True, "python -m http.server serves files from")
            for i, w in enumerate(args):
                if w.text in ("-d", "--directory") and i + 1 < len(args):
                    self._path(dec, "read", args[i + 1], True, "python -m http.server serves files from")
        elif base in ("python", "node", "ruby", "perl", "php", "lua", "deno", "bun"):
            script = [a for a in args if not a.text.startswith("-")][:1]
            for a in script:
                self._path(dec, "read", a, False, name + " script")
        if name in ("awk", "gawk", "mawk"):
            prog = [t for t in texts if not t.startswith("-")][:1]
            if prog and re.search(r"system\s*\(|\|\s*\"|getline|\|&", prog[0]):
                self._opaque(dec, "inline_code", "awk program can run commands")
        # network
        self._net(dec, name, args)
        # file semantics
        if name == "git":
            self._git_semantics(dec, args)
            return
        if name in ("docker", "podman"):
            self._container_mounts(dec, args)
            return
        if name == "tee":
            for w in self._positionals(args):
                self._path(dec, "write", w, False, "tee")
            return
        if name == "dd":
            for w in args:
                m = re.match(r"(if|of)=(.*)", w.text)
                if m:
                    self._path(dec, "read" if m.group(1) == "if" else "write", Word(m.group(2), w.dynamic), False, "dd " + m.group(1))
            return
        if name in ("curl", "wget"):
            self._curl_wget_files(dec, name, args)
            return
        if name == "tar":
            self._tar(dec, args)
            return
        if name in GREP_LIKE:
            self._grep_like(dec, name, args, flags)
            return
        if name in COPY_CMDS:
            self._copy(dec, name, args, flags)
            return
        if name in WRITE_CMDS:
            rec = bool(flags & FLAG_RECURSIVE.get(name, set()))
            for w in self._positionals(args, {"-m", "--mode", "-s", "--size", "-r", "-d", "--reference"} if name == "touch" or name == "truncate" else set()):
                if name in ("chmod", "chown", "chgrp") and w is self._positionals(args)[0] and not self._pathish(w):
                    continue  # the mode / owner operand
                self._path(dec, "write", w, rec, name)
            return
        if name == "find":
            return  # handled during unwrapping
        if name == "cd" or name == "pushd":
            tgt = self._positionals(args)
            if tgt and not tgt[0].dynamic:
                self._chdir(dec, expand_home(tgt[0].text, self.home))
            elif name == "cd" and not tgt and not [a for a in args if a.text == "-"]:
                self._chdir(dec, self.home)  # a bare "cd" goes home
            return
        if name in READ_CMDS:
            rec = name in ALWAYS_RECURSIVE or bool(flags & FLAG_RECURSIVE.get(name, set()))
            pos = self._positionals(args)
            if name == "tr":
                return
            if name in ("jq", "yq") and pos:
                pos = pos[1:]
            for w in pos:
                self._path(dec, "read", w, rec, name)
            if rec and not pos and name in ALWAYS_RECURSIVE:
                self._path(dec, "read", Word("."), True, name)
            return
        if name in ("for-list",):
            for w in args:
                if self._pathish(w):
                    self._path(dec, "read", w, False, "for-loop list")
            return
        if name in NO_FILE_CMDS:
            return
        # unknown command: any path-looking argument may be read or written
        for a in args:
            t = a.text
            part, read_only = t, False
            if t.startswith("-") and "=" in t:
                part = t.split("=", 1)[1]
            elif t.startswith("-"):
                # "-o/etc/x": a value glued to a one-letter flag
                part = t[2:]
                if t.startswith("--") or part == "/" or not part.startswith(("/", "~", "./", "../", "$")):
                    continue
                read_only = t[1:2] in ("I", "L")  # compiler include and library directories
            w = Word(part, a.dynamic, a.glob, a.quoted)
            if w.dynamic:
                written = _written_default(part)
                if written and self._pathish(Word(written, False, a.glob, a.quoted)):
                    literal = Word(written, False, a.glob, a.quoted)
                    self._path(dec, "read", literal, False, name)
                    if (self.deny_write or self.write_roots) and not read_only:
                        self._path(dec, "write", literal, False, name)
                # its value is unknown, so only write_roots can ask about it
                if self.write_roots and not read_only and "/" in _outside_expansions(part) and "://" not in part:
                    self._opaque(dec, "dynamic_path", "%s: path built from an expansion: %s" % (name, part))
            elif self._pathish(w):
                self._path(dec, "read", w, False, name)
                if (self.deny_write or self.write_roots) and not read_only:
                    self._path(dec, "write", w, False, name)

    def _grep_like(self, dec, name, args, flags):
        texts = [a.text for a in args]
        has_pattern_opt = any(t in ("-e", "-f", "--regexp", "--file") or t.startswith("--regexp=") or t.startswith("--file=") for t in texts)
        value_opts = {"-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--include", "--exclude", "--exclude-dir", "--regexp", "--file", "-g", "--glob", "-t", "--type", "-T", "--type-not", "--max-count", "-j", "--threads", "--color", "--colour", "--label", "-E", "-s"} if name not in ("sed", "awk", "gawk", "mawk") else {"-e", "-f", "--expression", "--file", "-F", "-v", "-i"}
        pos = self._positionals(args, {o for o in value_opts if o not in ("-E", "-s", "-i")})
        # explicit -f FILE reads that file
        for i, a in enumerate(args):
            if a.text in ("-f", "--file") and i + 1 < len(args):
                self._path(dec, "read", args[i + 1], False, name + " -f")
            elif a.text.startswith("--file="):
                self._path(dec, "read", Word(a.text.split("=", 1)[1]), False, name + " --file")
        if name in ("sed", "awk", "gawk", "mawk"):
            if not has_pattern_opt and pos:
                pos = pos[1:]
        elif not has_pattern_opt and pos:
            pos = pos[1:]
        inplace = name == "sed" and any(t == "-i" or t.startswith("-i") and len(t) > 1 and not t.startswith("--") or t.startswith("--in-place") for t in texts)
        rec = name in GREP_ALWAYS_RECURSIVE or bool(flags & FLAG_RECURSIVE.get(name, set())) or "-d" in texts and "recurse" in texts
        for w in pos:
            self._path(dec, "read", w, rec, name)
            if inplace:
                self._path(dec, "write", w, False, "sed -i")
        if not pos and rec:
            self._path(dec, "read", Word("."), True, name)

    def _copy(self, dec, name, args, flags):
        pos = self._positionals(args, {"-t", "--target-directory", "-S", "-e", "-m", "--mode", "-o", "--owner", "-g", "--group", "-i", "-P", "-F"})
        tflag = [a for a in args if a.text.startswith("--target-directory=")]
        if tflag:
            self._path(dec, "write", Word(tflag[0].text.split("=", 1)[1]), False, name)
        elif "-t" in [a.text for a in args]:
            idx = [a.text for a in args].index("-t")
            if idx + 1 < len(args):
                self._path(dec, "write", args[idx + 1], False, name)
        if len(pos) < 2 and not tflag:
            for w in pos:
                self._path(dec, "read", w, False, name)
            return
        if tflag or "-t" in [a.text for a in args]:
            srcs, dst = pos, None
        else:
            srcs, dst = pos[:-1], pos[-1]
        rec = name in ("rsync", "mv") or bool(flags & FLAG_RECURSIVE.get(name, set()))
        for w in srcs:
            if name == "scp" and netcheck.scp_host(w.text):
                continue
            if name == "ln":
                if "-s" not in flags and "--symbolic" not in flags:
                    self._path(dec, "read", w, False, name)
                else:
                    self._path(dec, "read", w, False, name + " -s target")
                continue
            self._path(dec, "read", w, rec, name)
            if name == "mv":
                self._path(dec, "write", w, True, "mv source")
        if dst is not None and not (name in ("scp", "rsync") and netcheck.scp_host(dst.text)):
            self._path(dec, "write", dst, False, name)

    def _tar(self, dec, args):
        texts = [a.text for a in args]
        modes = ""
        rest = list(args)
        if rest and re.fullmatch(r"[A-Za-z]+", rest[0].text) and not rest[0].text.startswith("-"):
            modes = rest[0].text
            rest = rest[1:]
        for a in rest:
            if a.text.startswith("-") and not a.text.startswith("--"):
                modes += a.text[1:]
        longs = " ".join(t for t in texts if t.startswith("--"))
        create = any(c in modes for c in "cru") or "--create" in longs or "--append" in longs or "--update" in longs
        extract = "x" in modes or "--extract" in longs or "--get" in longs
        archive: Optional[Word] = None
        i = 0
        items: List[Word] = []
        dest = None
        while i < len(rest):
            t = rest[i].text
            if t in ("-f", "--file") and i + 1 < len(rest):
                archive = rest[i + 1]
                i += 2
                continue
            if t.startswith("--file="):
                archive = Word(t.split("=", 1)[1])
            elif t in ("-C", "--directory") and i + 1 < len(rest):
                dest = rest[i + 1]
                i += 2
                continue
            elif t.startswith("--directory="):
                dest = Word(t.split("=", 1)[1])
            elif t.startswith("-") and len(t) > 1 and not t.startswith("--") and "f" in t[1:] and i + 1 < len(rest) and archive is None:
                archive = rest[i + 1]
                i += 2
                continue
            elif not t.startswith("-"):
                items.append(rest[i])
            i += 1
        if archive is None and modes and "f" in modes and items:
            archive, items = items[0], items[1:]
        if archive is not None:
            self._path(dec, "write" if create else "read", archive, False, "tar archive")
        if create:
            for w in items:
                self._path(dec, "read", w, True, "tar")
        if extract:
            self._path(dec, "write", dest or Word("."), True, "tar -x")

    def _curl_wget_files(self, dec, name, args):
        if name == "wget":  # --opt=value is the same as --opt value
            split: List[Word] = []
            for a in args:
                if a.text.startswith("--") and "=" in a.text:
                    k, v = a.text.split("=", 1)
                    split += [Word(k), Word(v, a.dynamic, a.glob, a.quoted)]
                else:
                    split.append(a)
            args = split
        i = 0
        while i < len(args):
            t = args[i].text
            nxt = args[i + 1] if i + 1 < len(args) else None
            if name == "curl":
                if t in ("-o", "--output", "-c", "--cookie-jar", "--dump-header", "-D", "--stderr", "--trace", "--libcurl") and nxt:
                    self._path(dec, "write", nxt, False, "curl " + t)
                elif t in ("-T", "--upload-file", "-K", "--config", "-b", "--cookie", "-E", "--cert", "--key", "--cacert") and nxt and not (t in ("-b", "--cookie") and "=" in nxt.text):
                    self._path(dec, "read", nxt, False, "curl " + t)
                elif t in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--json", "-F", "--form") and nxt:
                    m = re.search(r"[@<]([^;]+)", nxt.text) if t in ("-F", "--form") else re.match(r"@(.+)", nxt.text.split("=", 1)[-1] if t == "--data-urlencode" else nxt.text)
                    if m and t != "--data-raw":
                        self._path(dec, "read", Word(m.group(1), nxt.dynamic), False, "curl " + t)
                elif t in ("-O", "--remote-name"):
                    self._path(dec, "write", Word("."), False, "curl -O")
            else:
                if t in ("-O", "--output-document", "-o", "--output-file", "-a", "--append-output") and nxt:
                    self._path(dec, "write", nxt, False, "wget " + t)
                elif t in ("-i", "--input-file", "--post-file", "--certificate", "--private-key") and nxt:
                    self._path(dec, "read", nxt, False, "wget " + t)
                elif t in ("-P", "--directory-prefix") and nxt:
                    self._path(dec, "write", nxt, False, "wget -P")
            i += 1

    def _git_semantics(self, dec, args: List[Word]) -> None:
        if not args:
            return
        sub = args[0].text
        rest = args[1:]
        pos = self._positionals(rest)
        if sub in ("show", "cat-file", "diff", "log", "blame", "checkout", "restore", "archive"):
            for w in rest:
                m = re.match(r"^[^:\s]*:(.+)$", w.text) if not w.text.startswith("-") and ":" in w.text else None
                if m:
                    self._path(dec, "read", Word(m.group(1), w.dynamic), False, "git " + sub + " REV:path")
            if "--" in [w.text for w in rest]:
                after = rest[[w.text for w in rest].index("--") + 1:]
                for w in after:
                    self._path(dec, "read", w, True, "git " + sub + " pathspec")
        if sub == "diff" and "--no-index" in [w.text for w in rest]:
            for w in pos:  # compares any two files, in a repository or not
                self._path(dec, "read", w, True, "git diff --no-index")
        if sub == "grep":
            has_e = any(w.text in ("-e", "-f") for w in rest)
            targets = pos if has_e else pos[1:]
            if not targets:
                self._path(dec, "read", Word("."), True, "git grep")
            for w in targets:
                self._path(dec, "read", w, True, "git grep")
        if sub == "add":
            for w in pos:
                self._path(dec, "read", w, False, "git add")
        if sub in ("rm", "mv", "clean"):
            for w in pos:
                self._path(dec, "write", w, True, "git " + sub)
        if sub in ("clone", "fetch", "pull", "push", "ls-remote", "remote", "submodule"):
            for w in pos:
                h = netcheck.scp_host(w.text)
                if h:
                    self._host(dec, h, "git " + sub)
        if sub == "clone" and len(pos) >= 2:
            self._path(dec, "write", pos[-1], False, "git clone")

    def _container_mounts(self, dec, args):
        for i, a in enumerate(args):
            t = a.text
            val = None
            if t in ("-v", "--volume") and i + 1 < len(args):
                val = args[i + 1].text
            elif t.startswith("-v") and len(t) > 2 and not t.startswith("--"):
                val = t[2:]
            elif t.startswith("--volume="):
                val = t.split("=", 1)[1]
            elif t.startswith("--mount=") or (t == "--mount" and i + 1 < len(args)):
                spec = t.split("=", 1)[1] if "=" in t else args[i + 1].text
                m = re.search(r"(?:source|src)=([^,]+)", spec)
                if m:
                    val = m.group(1) + ":x" + (":ro" if "readonly" in spec or "ro" in spec.split(",") else "")
            if val and ":" in val:
                src = val.split(":")[0]
                if src.startswith(("/", ".", "~")):
                    self._path(dec, "read", Word(src), True, "container mount")
                    if not val.endswith(":ro"):
                        self._path(dec, "write", Word(src), True, "container mount")

    # ---------------------------------------------------------------- network

    def _net(self, dec, name, args: List[Word]) -> None:
        if not (self.policy.allow_hosts or self.policy.deny_hosts):
            return
        seen: Set[str] = set()
        for a in args:
            if a.dynamic and "://" in a.text and re.search(r"://[^/]*\$|://\$|\$\(", a.text):
                self._opaque(dec, "dynamic_host", "network target built from an expansion: %s" % a.text)
                continue
            for h in netcheck.hosts_in(a.text):
                seen.add(h)
        if name in HOST_CMDS:
            vopts = CURL_VALUE_OPTS if name == "curl" else WGET_VALUE_OPTS if name == "wget" else SSH_VALUE_OPTS
            pos = self._positionals(args, vopts)
            if name in ("ssh", "mosh", "telnet", "nc", "ncat", "netcat", "ping", "nmap", "ftp", "sftp", "dig", "host", "nslookup", "traceroute"):
                pos = pos[:1]
            for i, a in enumerate(args):
                if a.text == "--url" and i + 1 < len(args):
                    pos.append(args[i + 1])
                if a.text in ("-x", "--proxy") and i + 1 < len(args):
                    pos.append(args[i + 1])
            for a in pos:
                if a.dynamic:
                    self._opaque(dec, "dynamic_host", "network target built from an expansion: %s" % a.text)
                    continue
                t = a.text
                h = netcheck.scp_host(t) if name in ("scp", "rsync", "sftp", "ssh") else None
                if h:
                    seen.add(h)
                    continue
                if "://" in t:
                    continue
                cand = t.rsplit("@", 1)[-1]
                if _HOSTNAME_RE.match(cand.split("/")[0]):
                    seen.add(netcheck.normalize_host(cand.split("/")[0]))
        for h in sorted(seen):
            self._host(dec, h, name)

