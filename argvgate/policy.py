"""Policy loading and validation."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .paths import DEFAULT_CASE_INSENSITIVE, PathPattern

ACTIONS = ("allow", "ask", "deny")
OPAQUE_KINDS = (
    "unparsed",        # syntax we could not parse
    "eval",            # eval of a dynamic string
    "dynamic_command", # command word comes from an expansion
    "dynamic_path",    # path argument of a file command comes from an expansion
    "dynamic_host",    # network target comes from an expansion
    "inline_code",     # python -c, node -e and similar
    "pipe_to_shell",   # something | sh
    "unbounded_walk",  # recursive command over a tree too large to inspect
)

_TOP = {"version", "root", "case_insensitive", "paths", "commands", "network", "opaque"}
_PATHS = {"deny_read", "deny_write", "write_roots", "outside_write"}
_COMMANDS = {"default", "deny", "ask", "allow"}
_NETWORK = {"allow_hosts", "deny_hosts", "on_violation"}


class PolicyError(ValueError):
    pass


@dataclass
class Policy:
    root: Optional[str] = None
    case_insensitive: bool = DEFAULT_CASE_INSENSITIVE
    deny_read: List[str] = field(default_factory=list)
    deny_write: List[str] = field(default_factory=list)
    write_roots: List[str] = field(default_factory=list)
    outside_write: str = "deny"
    command_default: str = "allow"
    command_deny: List[str] = field(default_factory=list)
    command_ask: List[str] = field(default_factory=list)
    command_allow: List[str] = field(default_factory=list)
    allow_hosts: List[str] = field(default_factory=list)
    deny_hosts: List[str] = field(default_factory=list)
    network_violation: str = "deny"
    opaque_default: str = "ask"
    opaque: Dict[str, str] = field(default_factory=dict)

    def opaque_action(self, kind: str) -> str:
        return self.opaque.get(kind, self.opaque_default)

    def compile_paths(self, patterns: List[str], root: str, home: str) -> List[PathPattern]:
        return [PathPattern(p, root, home, self.case_insensitive) for p in patterns]


def _check_keys(section: str, got: dict, allowed: set) -> None:
    extra = sorted(set(got) - allowed)
    if extra:
        raise PolicyError("unknown key(s) in %s: %s (allowed: %s)" % (section, ", ".join(extra), ", ".join(sorted(allowed))))


def _str_list(section: str, key: str, value: Any) -> List[str]:
    if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
        raise PolicyError("%s.%s must be a list of non-empty strings" % (section, key))
    return list(value)


def _action(section: str, key: str, value: Any) -> str:
    if value not in ACTIONS:
        raise PolicyError("%s.%s must be one of %s, got %r" % (section, key, "/".join(ACTIONS), value))
    return value


def from_dict(data: Dict[str, Any]) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a table/object")
    _check_keys("policy", data, _TOP)
    if data.get("version", 1) != 1:
        raise PolicyError("unsupported policy version %r (this build reads version 1)" % data.get("version"))
    pol = Policy()
    if "root" in data:
        if not isinstance(data["root"], str):
            raise PolicyError("root must be a string")
        pol.root = data["root"]
    if "case_insensitive" in data:
        if not isinstance(data["case_insensitive"], bool):
            raise PolicyError("case_insensitive must be true or false")
        pol.case_insensitive = data["case_insensitive"]
    paths = data.get("paths", {})
    _check_keys("paths", paths, _PATHS)
    for key in ("deny_read", "deny_write", "write_roots"):
        if key in paths:
            setattr(pol, key, _str_list("paths", key, paths[key]))
    if "outside_write" in paths:
        pol.outside_write = _action("paths", "outside_write", paths["outside_write"])
    cmds = data.get("commands", {})
    _check_keys("commands", cmds, _COMMANDS)
    if "default" in cmds:
        pol.command_default = _action("commands", "default", cmds["default"])
    for key, attr in (("deny", "command_deny"), ("ask", "command_ask"), ("allow", "command_allow")):
        if key in cmds:
            setattr(pol, attr, _str_list("commands", key, cmds[key]))
    net = data.get("network", {})
    _check_keys("network", net, _NETWORK)
    for key in ("allow_hosts", "deny_hosts"):
        if key in net:
            setattr(pol, key, _str_list("network", key, net[key]))
    if "on_violation" in net:
        pol.network_violation = _action("network", "on_violation", net["on_violation"])
    op = dict(data.get("opaque", {}))
    if "default" in op:
        pol.opaque_default = _action("opaque", "default", op.pop("default"))
    for k, v in op.items():
        if k not in OPAQUE_KINDS:
            raise PolicyError("unknown opaque kind %r (known: %s)" % (k, ", ".join(OPAQUE_KINDS)))
        pol.opaque[k] = _action("opaque", k, v)
    # compile once to surface bad patterns early
    pol.compile_paths(pol.deny_read + pol.deny_write + pol.write_roots, "/", "/")
    from .rules import compile_rule
    for r in pol.command_deny + pol.command_ask + pol.command_allow:
        compile_rule(r)
    return pol


def load(path: str) -> Policy:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise PolicyError("cannot read policy %s: %s" % (path, exc.strerror))
    if path.endswith(".json"):
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise PolicyError("invalid JSON in %s: %s" % (path, exc))
    else:
        try:
            import tomllib  # type: ignore
        except ImportError:
            try:
                import tomli as tomllib  # type: ignore
            except ImportError:
                raise PolicyError("TOML policies need Python 3.11+ (or the tomli package); use a .json policy on this Python")
        try:
            data = tomllib.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise PolicyError("invalid TOML in %s: %s" % (path, exc))
    return from_dict(data)


def find_policy(start: str) -> Optional[str]:
    """Look for argvgate.toml / argvgate.json / .argvgate.toml from start upwards."""
    cur = os.path.abspath(start)
    while True:
        for name in ("argvgate.toml", ".argvgate.toml", "argvgate.json", ".argvgate.json"):
            cand = os.path.join(cur, name)
            if os.path.isfile(cand):
                return cand
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent
