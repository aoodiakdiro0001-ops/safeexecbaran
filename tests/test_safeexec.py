# -*- coding: utf-8 -*-
"""Tests for SafeExecBaran - standard library only, nothing is executed."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import installer  # noqa: E402
import safeexec_baran as shield  # noqa: E402


def git(cwd, *args):
    subprocess.run(["git", "-C", cwd] + list(args), check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class SafeExecTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="safeexec-")
        self.home = os.path.join(self.tmp, "home")
        self.cwd = os.path.join(self.home, "project")
        os.makedirs(self.cwd)
        self.env = {"HOME": self.home}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def verdict(self, command):
        return shield.analyze(command, cwd=self.cwd, home=self.home, environ=self.env)

    def test_home_and_parent_are_blocked(self):
        result = self.verdict("rm -rf ~")
        self.assertEqual(result["decision"], "block")
        self.assertIn("home", " ".join(result["reasons"]).lower())
        self.assertEqual(self.verdict("rm -rf ..")["decision"], "block")

    def test_root_and_system_are_blocked(self):
        self.assertEqual(self.verdict("rm -rf /")["decision"], "block")
        self.assertEqual(self.verdict("rm -rf /etc")["decision"], "block")

    def test_git_metadata_is_blocked(self):
        self.assertEqual(self.verdict("rm -rf .git")["decision"], "block")

    def test_safe_target_is_allowed(self):
        result = self.verdict("rm -rf ./build")
        self.assertEqual(result["decision"], "allow")

    def test_command_substitution(self):
        self.assertEqual(
            self.verdict("rm -rf $(cygpath -u C:/Windows)")["decision"], "block")
        self.assertEqual(self.verdict("rm -rf $(pwd)/build")["decision"], "allow")

    def test_hidden_errors_only_with_recursive_delete(self):
        self.assertEqual(self.verdict("rm -rf /tmp/x 2>/dev/null")["decision"], "block")
        self.assertEqual(self.verdict("rm -f ./x 2>/dev/null")["decision"], "allow")

    def test_glob_base_is_checked(self):
        self.assertEqual(self.verdict("rm -rf ../*")["decision"], "block")
        self.assertEqual(self.verdict("rm -rf ./build/*")["decision"], "allow")

    def test_git_clean_sensitive_ignored_files(self):
        git(self.cwd, "init", "-q")
        git(self.cwd, "config", "user.email", "t@example.com")
        git(self.cwd, "config", "user.name", "T")
        with open(os.path.join(self.cwd, ".gitignore"), "w", encoding="utf-8") as fh:
            fh.write("*.sqlite\n")
        with open(os.path.join(self.cwd, "app.py"), "w", encoding="utf-8") as fh:
            fh.write("print(1)\n")
        git(self.cwd, "add", ".")
        git(self.cwd, "commit", "-qm", "init")
        with open(os.path.join(self.cwd, "data.sqlite"), "w", encoding="utf-8") as fh:
            fh.write("x")
        result = self.verdict("git clean -fX")
        self.assertEqual(result["decision"], "block")
        self.assertIn("sensitive", " ".join(result["reasons"]).lower())

    def test_git_clean_unpushed_commits(self):
        bare = os.path.join(self.tmp, "remote.git")
        subprocess.run(["git", "init", "--bare", "-q", bare], check=True)
        git(self.cwd, "init", "-q")
        git(self.cwd, "config", "user.email", "t@example.com")
        git(self.cwd, "config", "user.name", "T")
        with open(os.path.join(self.cwd, "a.txt"), "w", encoding="utf-8") as fh:
            fh.write("a")
        git(self.cwd, "add", ".")
        git(self.cwd, "commit", "-qm", "first")
        git(self.cwd, "remote", "add", "origin", bare)
        git(self.cwd, "push", "-u", "origin", "master")
        with open(os.path.join(self.cwd, "b.txt"), "w", encoding="utf-8") as fh:
            fh.write("b")
        git(self.cwd, "add", ".")
        git(self.cwd, "commit", "-qm", "second")
        result = self.verdict("git clean -fX")
        self.assertEqual(result["decision"], "block")
        self.assertGreater(result["threatened_commits"], 0)

    def test_audit_log_masks_secrets(self):
        raw = "sk-" + "A" * 24
        log = os.path.join(self.tmp, "audit.jsonl")
        result = shield.analyze("rm -rf /tmp/x # " + raw,
                                cwd=self.cwd, home=self.home, environ=self.env)
        shield.write_audit(result, log)
        with open(log, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(raw, text)
        self.assertIn("sk-A…AA", text)

    def test_hook_mode_reads_json_and_blocks(self):
        payload = json.dumps({"tool_input": {"command": "rm -rf /"}})
        log = os.path.join(self.tmp, "audit.jsonl")
        old_stdin = sys.stdin
        sys.stdin = io.StringIO(payload)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                code = shield.main(["hook", "--audit", log])
        finally:
            sys.stdin = old_stdin
        self.assertEqual(code, 2)
        self.assertTrue(os.path.isfile(log))

    def test_check_cli_exit_codes(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(shield.main(
                ["check", "rm -rf /", "--no-audit", "--cwd", self.cwd]), 2)
            self.assertEqual(shield.main(
                ["check", "echo hi", "--no-audit", "--cwd", self.cwd]), 0)

    def test_installer_hook(self):
        settings = os.path.join(self.tmp, "settings.json")
        with open(settings, "w", encoding="utf-8") as fh:
            json.dump({"theme": "dark", "hooks": {"PreToolUse": []}}, fh)
        script = os.path.join(ROOT, "safeexec_baran.py")
        ok, _detail = installer.install_claude_hook(settings, script)
        self.assertTrue(ok)
        with open(settings, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["theme"], "dark")
        self.assertEqual(len(data["hooks"]["PreToolUse"]), 1)
        self.assertTrue(any(".bak-" in name for name in os.listdir(self.tmp)))
        ok2, _ = installer.install_claude_hook(settings, script)
        self.assertFalse(ok2)
        fresh = os.path.join(self.tmp, "fresh.json")
        ok3, detail = installer.install_claude_hook(fresh, script, dry_run=True)
        self.assertTrue(ok3)
        self.assertFalse(os.path.exists(fresh))


if __name__ == "__main__":
    unittest.main()
