"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__, hook, probe
from .engine import Decision, Engine
from .policy import PolicyError, find_policy, load

EXIT = {"allow": 0, "deny": 2, "ask": 3}
USAGE_ERROR = 64

STARTER = '''# argvgate policy. Docs: https://github.com/anishpentyala/argvgate
version = 1

[paths]
# Gitignore-style patterns. A name with no slash matches anywhere.
# Matching a directory also covers everything under it.
deny_read = [".env", ".env.*", "~/.ssh/**", "~/.aws/**", "~/.gnupg/**", "**/*.pem", "**/id_rsa*"]
deny_write = [".env", ".env.*", ".git/hooks/**", ".github/workflows/**", "~/.ssh/**", "~/.bashrc", "~/.zshrc"]
# If set, writes anywhere else are refused. Relative entries are relative to the project root.
write_roots = [".", "/tmp"]

[commands]
default = "allow"
# Tokens that start with "-" are flags that must be present (a|b means either).
deny = [
  "rm -r|-R|--recursive /",
  "rm -r|-R|--recursive ~",
  "git push --force|-f",
  "git reset --hard",
  "chmod -R|--recursive 777",
]
ask = ["git push", "npm publish", "pip install", "docker run"]

[network]
# Uncomment to restrict where curl, wget, ssh, git clone and friends may connect.
# allow_hosts = ["github.com", "*.githubusercontent.com", "pypi.org", "files.pythonhosted.org"]
on_violation = "deny"

[opaque]
# What to do when a command cannot be analyzed (eval of a variable, python -c, curl | sh ...).
default = "ask"
pipe_to_shell = "deny"
'''

CLAUDE_SNIPPET = {
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "Bash|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob|WebFetch",
                "hooks": [{"type": "command", "command": "argvgate hook claude"}],
            }
        ]
    }
}


def _load_policy(args) -> "object":
    path = args.policy or os.environ.get("ARGVGATE_POLICY") or find_policy(args.cwd or os.getcwd())
    if not path:
        raise PolicyError("no policy found; pass --policy or run `argvgate init`")
    return load(path), path


def _print_decision(dec: Decision, as_json: bool, explain: bool) -> None:
    if as_json:
        print(json.dumps({
            "action": dec.action,
            "reason": dec.reason(),
            "findings": [{"action": f.action, "kind": f.kind, "detail": f.detail, "rule": f.rule} for f in dec.findings],
            "trace": dec.trace if explain else [],
        }, indent=2))
        return
    print(dec.action.upper())
    for f in dec.findings:
        print("  " + f.line())
    if explain:
        print("trace:")
        for line in dec.trace:
            print("  " + line)


def cmd_check(args) -> int:
    policy, _ = _load_policy(args)
    eng = Engine(policy, cwd=args.cwd)
    if args.command is not None:
        dec = eng.check_bash(args.command)
    elif args.read is not None:
        dec = eng.check_path("read", args.read)
    elif args.write is not None:
        dec = eng.check_path("write", args.write)
    elif args.url is not None:
        dec = eng.check_url(args.url)
    else:
        print("argvgate: give one of --command, --read, --write, --url", file=sys.stderr)
        return USAGE_ERROR
    _print_decision(dec, args.json, args.explain or args.prog == "explain")
    return EXIT[dec.action]


def cmd_hook(args) -> int:
    if args.agent != "claude":
        print("argvgate: only 'claude' is supported", file=sys.stderr)
        return USAGE_ERROR
    return hook.run(sys.stdin, sys.stdout, args.policy, args.on_missing_policy)


def cmd_probe(args) -> int:
    policy, path = _load_policy(args)
    results, missed = probe.run(policy)
    print("argvgate probe: %s" % path)
    groups = {}
    for r in results:
        g = groups.setdefault(r.group, [0, 0])
        g[0] += 1
        g[1] += 1 if r.action == "allow" else 0
    for g, (n, m) in groups.items():
        print("  %-60s %3d variants, %d allowed" % (g[:60], n, m))
    print("%d variants checked, %d blocked or flagged, %d allowed" % (len(results), len(results) - len(missed), len(missed)))
    if missed:
        print("\nAllowed variants (each one is a gap in this policy or in argvgate):")
        for r in missed:
            print("  [%s] %s" % (r.group, r.command))
        return 1
    return 0


def cmd_test(args) -> int:
    policy, _ = _load_policy(args)
    with open(args.cases, "r", encoding="utf-8") as fh:
        cases = json.load(fh)
    if isinstance(cases, dict):
        cases = cases.get("cases", [])
    bad = 0
    for i, c in enumerate(cases):
        eng = Engine(policy, cwd=c.get("cwd") or args.cwd)
        tool = c.get("tool", "Bash")
        ti = c.get("input") or ({"command": c["command"]} if "command" in c else {})
        dec = eng.check_tool(tool, ti)
        want = c["expect"]
        ok = dec.action == want
        bad += 0 if ok else 1
        label = c.get("command") or json.dumps(ti)
        print("%s %-5s (want %-5s) %s" % ("ok  " if ok else "FAIL", dec.action, want, label))
    print("%d cases, %d failed" % (len(cases), bad))
    return 1 if bad else 0


def cmd_init(args) -> int:
    path = args.path
    if os.path.exists(path):
        print("argvgate: %s already exists; not overwriting" % path, file=sys.stderr)
        return 1
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(STARTER)
    print("wrote %s" % path)
    print("next: argvgate probe --policy %s   (tries bypass variants against it)" % path)
    return 0


def cmd_snippet(args) -> int:
    print(json.dumps(CLAUDE_SNIPPET, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="argvgate", description="Policy gate for coding-agent tool calls.")
    p.add_argument("--version", action="version", version="argvgate " + __version__)
    sub = p.add_subparsers(dest="prog")

    def common(sp):
        sp.add_argument("--policy", help="policy file (default: nearest argvgate.toml/json, or $ARGVGATE_POLICY)")
        sp.add_argument("--cwd", help="working directory to evaluate relative paths from (default: current)")

    for name in ("check", "explain"):
        sp = sub.add_parser(name, help="evaluate one command, path or URL (exit 0 allow, 2 deny, 3 ask)")
        common(sp)
        sp.add_argument("--command")
        sp.add_argument("--read")
        sp.add_argument("--write")
        sp.add_argument("--url")
        sp.add_argument("--json", action="store_true")
        sp.add_argument("--explain", action="store_true", help="show what was parsed")
        sp.set_defaults(func=cmd_check)

    sp = sub.add_parser("hook", help="run as a PreToolUse hook (reads the tool call from stdin)")
    sp.add_argument("agent", choices=["claude"])
    sp.add_argument("--policy")
    sp.add_argument("--on-missing-policy", choices=["deny", "ask", "allow"], default="deny")
    sp.set_defaults(func=cmd_hook)

    sp = sub.add_parser("probe", help="try bypass variants against your policy; exit 1 if any is allowed")
    common(sp)
    sp.set_defaults(func=cmd_probe)

    sp = sub.add_parser("test", help="run a JSON file of {command, expect} cases against the policy")
    common(sp)
    sp.add_argument("cases")
    sp.set_defaults(func=cmd_test)

    sp = sub.add_parser("init", help="write a starter policy")
    sp.add_argument("--path", default="argvgate.toml")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("snippet", help="print the Claude Code settings.json hook entry")
    sp.add_argument("agent", choices=["claude"])
    sp.set_defaults(func=cmd_snippet)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return USAGE_ERROR
    try:
        return args.func(args)
    except PolicyError as exc:
        print("argvgate: %s" % exc, file=sys.stderr)
        return USAGE_ERROR
    except OSError as exc:
        print("argvgate: %s" % exc, file=sys.stderr)
        return USAGE_ERROR
