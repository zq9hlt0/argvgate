"""Claude Code PreToolUse hook adapter.

Claude Code sends the pending tool call as JSON on stdin. We answer with a
``permissionDecision`` of ``deny`` or ``ask``. For an allowed call we print
nothing and exit 0, so Claude Code's own permission rules still apply: argvgate
can only make a call stricter, never bypass your other settings.
"""

from __future__ import annotations

import json
import os
from typing import IO, Optional

from .engine import Engine
from .policy import PolicyError, find_policy, load


def _reply(action: str, reason: str) -> str:
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": action,
        "permissionDecisionReason": "argvgate: " + reason,
    }})


def run(stdin: IO[str], stdout: IO[str], policy_path: Optional[str] = None, on_missing: str = "deny") -> int:
    try:
        payload = json.loads(stdin.read() or "{}")
        if not isinstance(payload, dict):
            raise ValueError("hook input is not an object")
    except ValueError as exc:
        stdout.write(_reply("deny", "could not read hook input (%s)" % exc) + "\n")
        return 0
    cwd = payload.get("cwd") or os.getcwd()
    path = policy_path or os.environ.get("ARGVGATE_POLICY") or find_policy(cwd)
    if not path:
        if on_missing == "allow":
            return 0
        stdout.write(_reply(on_missing, "no policy found (looked for argvgate.toml / argvgate.json above %s). Run `argvgate init`." % cwd) + "\n")
        return 0
    try:
        policy = load(path)
        engine = Engine(policy, cwd=cwd)
        decision = engine.check_tool(str(payload.get("tool_name", "")), payload.get("tool_input") or {})
    except PolicyError as exc:
        stdout.write(_reply("deny", "policy error: %s" % exc) + "\n")
        return 0
    except Exception as exc:  # fail closed: a gate that crashes must not wave things through
        stdout.write(_reply("deny", "internal error while checking this call (%s: %s)" % (type(exc).__name__, exc)) + "\n")
        return 0
    if decision.action != "allow":
        stdout.write(_reply(decision.action, decision.reason()) + "\n")
    return 0
