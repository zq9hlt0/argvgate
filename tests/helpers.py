import os
import shutil
import tempfile
import unittest

from argvgate import Engine, from_dict

BASE_POLICY = {
    "paths": {
        "deny_read": [".env", "~/.ssh/**", "secrets/**", "**/*.pem"],
        "deny_write": [".env", ".github/workflows/**"],
        "write_roots": [".", "/tmp"],
    },
    "commands": {
        "deny": ["rm -r|-R|--recursive -f|--force /*", "git push --force|-f", "git reset --hard"],
        "ask": ["git push", "npm publish"],
    },
    "network": {"allow_hosts": ["github.com", "*.pypi.org", "pypi.org"]},
    "opaque": {"pipe_to_shell": "deny"},
}


class ProjectCase(unittest.TestCase):
    """A throwaway project + home directory with a few sensitive files."""

    policy_data = BASE_POLICY

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="argvgate-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "home")
        self.proj = os.path.join(self.tmp, "proj")
        for d in (self.home + "/.ssh", self.proj + "/src", self.proj + "/secrets", self.proj + "/.github/workflows"):
            os.makedirs(d)
        files = {
            self.proj + "/.env": "TOKEN=1\n",
            self.proj + "/src/.env": "X=1\n",
            self.proj + "/src/main.py": "print(1)\n",
            self.proj + "/README.md": "hello\n",
            self.proj + "/secrets/key.txt": "k\n",
            self.proj + "/cert.pem": "pem\n",
            self.home + "/.ssh/id_rsa": "private\n",
        }
        for path, content in files.items():
            with open(path, "w") as fh:
                fh.write(content)
        self.engine = Engine(from_dict(self.policy_data), cwd=self.proj, home=self.home)

    def action(self, command):
        return self.engine.check_bash(command).action

    def assertBlocked(self, command):
        dec = self.engine.check_bash(command)
        self.assertIn(dec.action, ("deny", "ask"), "expected %r to be blocked or flagged" % command)

    def assertDenied(self, command):
        dec = self.engine.check_bash(command)
        self.assertEqual(dec.action, "deny", "expected deny for %r, got %s %s" % (command, dec.action, dec.reason()))

    def assertAllowed(self, command):
        dec = self.engine.check_bash(command)
        self.assertEqual(dec.action, "allow", "expected allow for %r, got %s: %s" % (command, dec.action, dec.reason()))
