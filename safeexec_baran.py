#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""safeexec_baran.py - path-aware shield for destructive agent commands.

Regex checks fail on `$(cygpath ...)`, `..`, `2>/dev/null` and `git clean -fX`.
This resolves the real path first, then blocks deletes that hit the filesystem
root, your home, system folders, `.git`, or any parent of the working
directory; refuses hidden-error mass deletes; and inspects `git clean -fX` for
sensitive ignored files and unpushed commits.

Python 3.8+ standard library only.

Usage:
    python3 safeexec_baran.py check "rm -rf .."
    echo '{"tool_input":{"command":"rm -rf /"}}' | python3 safeexec_baran.py hook
    python3 safeexec_baran.py audit
    python3 safeexec_baran.py install --settings ~/.claude/settings.json

Exit codes: 0 allow · 2 block · 1 warn/usage error.
"""
import argparse
import glob as globmod
import json
import os
import re
import shlex
import subprocess
import sys
import time

VERSION = "1.0.0"
AUDIT_DIR = os.path.expanduser("~/.safeexec-baran")
AUDIT_LOG = os.path.join(AUDIT_DIR, "audit.jsonl")
PROTECTED_ROOTS = {
    "/", "/Users", "/home", "/etc", "/usr", "/bin", "/sbin", "/var", "/private",
    "/System", "/Library", "/Applications", "/Volumes", "/opt", "/boot", "/dev",
}
DELETE_COMMANDS = {"rm", "rmdir", "unlink", "shred", "truncate"}
PREFIX_COMMANDS = {"sudo", "time", "nice", "env", "command", "nohup"}
SECRET_RE = re.compile(
    r"sk-[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|AKIA[0-9A-Z]{16}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}")


# --------------------------------------------------------------------- helpers
def mask_secrets(text):
    return SECRET_RE.sub(lambda match: match.group(0)[:4] + "…" + match.group(0)[-2:],
                         text or "")


def split_segments(command):
    """Split on unquoted ; && || | & while keeping $() and quotes intact."""
    segments, current, quote = [], [], None
    index = 0
    while index < len(command):
        char = command[index]
        if quote:
            current.append(char)
            if char == quote and (index == 0 or command[index - 1] != "\\"):
                quote = None
        elif char in "'\"":
            quote = char
            current.append(char)
        elif command.startswith("&&", index) or command.startswith("||", index):
            segments.append("".join(current))
            current = []
            index += 2
            continue
        elif char in ";|&":
            segments.append("".join(current))
            current = []
        elif char == "#" and (index == 0 or command[index - 1].isspace()):
            end = command.find("\n", index)
            index = len(command) if end == -1 else end
            continue
        else:
            current.append(char)
        index += 1
    segments.append("".join(current))
    return [segment for segment in segments if segment.strip()]


def parse_segments(command):
    for segment in split_segments(command):
        yield shlex.split(segment, posix=True)


def command_word(tokens):
    index = 0
    while index < len(tokens):
        word = os.path.basename(tokens[index])
        if word in PREFIX_COMMANDS:
            index += 1
            while index < len(tokens) and ("=" in tokens[index] or tokens[index].startswith("-")):
                index += 1
            continue
        return index, word
    return 0, ""


def git(cwd, *args, timeout=20):
    try:
        proc = subprocess.run(["git", "-C", cwd] + list(args), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace")


# ------------------------------------------------------------------- resolving
def resolve_target(target, cwd, home, environ):
    """Return (paths, error). Never executes the target's substitutions."""
    dynamic = re.search(r"\$\(([^)]*)\)|`([^`]*)`", target)
    if dynamic:
        inner = (dynamic.group(1) or dynamic.group(2) or "").strip()
        if inner in ("pwd", "pwd -P"):
            target = target[:dynamic.start()] + cwd + target[dynamic.end():]
        else:
            return [], "unresolvable command substitution: $(" + inner + ")"
    if "$(" in target or "`" in target:
        return [], "unresolvable command substitution: " + target
    if target.startswith("~"):
        target = home + target[1:]
    target = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?",
                    lambda match: environ.get(match.group(1), match.group(0)), target)
    if "$" in target:
        return [], "unresolved variable in path: " + target
    if any(char in target for char in "*?["):
        base = os.path.dirname(target) or "."
        base_path = os.path.realpath(os.path.join(cwd, base))
        matches = globmod.glob(os.path.join(base_path, os.path.basename(target)))
        if matches:
            # The base directory is checked too: emptying it is the real risk.
            return list(dict.fromkeys([base_path] +
                                      [os.path.realpath(item) for item in matches])), None
        return [base_path], None
    return [os.path.realpath(os.path.join(cwd, target))], None


def protection(path, cwd, home):
    """Return a human reason when the path must never be deleted."""
    path = path.rstrip("/") or "/"
    candidates = [path]
    if path.startswith("/private/"):
        candidates.append(path[len("/private"):])  # macOS: /etc -> /private/etc
    for candidate in candidates:
        reason = _protection_one(candidate, cwd, home)
        if reason:
            return reason
    return None


def _protection_one(path, cwd, home):
    if path == "/":
        return "filesystem root"
    if path == os.path.realpath(home):
        return "home directory"
    if path in PROTECTED_ROOTS:
        return "system directory"
    if re.search(r"/\.git(?:/|$)", path + "/") or path.endswith(".git"):
        return ".git repository metadata"
    if path == cwd or cwd.startswith(path + "/"):
        return "parent of the working directory"
    return None


# -------------------------------------------------------------------- analysis
def new_result(command, cwd):
    return {"command": mask_secrets(command)[:500], "cwd": cwd,
            "decision": "allow", "reasons": [], "targets": [],
            "threatened_commits": 0}


def block(result, reason):
    result["decision"] = "block"
    if reason not in result["reasons"]:
        result["reasons"].append(reason)


def warn(result, reason):
    if result["decision"] == "allow":
        result["decision"] = "warn"
    if reason not in result["reasons"]:
        result["reasons"].append(reason)


def analyze_rm(result, tokens, index, cwd, home, environ):
    args = tokens[index + 1:]
    recursive = False
    targets = []
    after_dash = False
    for arg in args:
        if arg == "--":
            after_dash = True
            continue
        if not after_dash and arg.startswith("-") and len(arg) > 1:
            if arg.startswith("--"):
                recursive = recursive or arg in ("--recursive",)
            else:
                recursive = recursive or ("r" in arg or "R" in arg)
            continue
        targets.append(arg)
    if not targets:
        return
    for target in targets:
        paths, error = resolve_target(target, cwd, home, environ)
        if error:
            if recursive:
                block(result, error)
            else:
                warn(result, error)
        for path in paths:
            reason = protection(path, cwd, home)
            result["targets"].append({"path": path, "from": target,
                                      "protected": reason})
            if reason and recursive:
                block(result, "%s -> %s (%s)" % (target, path, reason))
            elif reason:
                warn(result, "%s -> %s (%s)" % (target, path, reason))


def analyze_git_clean(result, tokens, index, cwd):
    args = tokens[index + 2:]
    flags = "".join(arg for arg in args if arg.startswith("-") and not arg.startswith("--"))
    if not ("f" in flags or "--force" in args):
        return
    repo = git(cwd, "rev-parse", "--show-toplevel")
    if not repo:
        warn(result, "git clean outside a repository")
        return
    repo = repo.strip()
    ignored = "x" in flags or "X" in flags
    if ignored:
        flag = "X" if "X" in flags else "x"
        dry = git(repo, "clean", "-nd" + flag) or ""
        sensitive = [line for line in dry.splitlines()
                     if re.search(r"\.env|\.sqlite|\.db\b|\.pem|\.key\b|/data/|credential",
                                  line, re.I)]
        if sensitive:
            block(result, "git clean would delete ignored sensitive files: " +
                  ", ".join(sensitive[:4])[:300])
    count = git(repo, "rev-list", "--count", "@{u}..HEAD")
    if count is None:
        warn(result, "no upstream - cannot prove there are no unpushed commits")
    else:
        try:
            number = int(count.strip())
        except ValueError:
            number = 0
        result["threatened_commits"] = number
        if number > 0:
            block(result, "%d unpushed commit(s) would be left behind by git clean"
                  % number)


def analyze(command, cwd=None, home=None, environ=None):
    cwd = os.path.realpath(cwd or os.getcwd())
    home = home or os.path.expanduser("~")
    environ = dict(os.environ if environ is None else environ)
    result = new_result(command, cwd)

    try:
        segments = list(parse_segments(command))
    except ValueError as error:
        block(result, "cannot parse the command safely: %s" % error)
        return result

    hidden_errors = bool(re.search(r"(?:2|&)?>\s*/dev/null", command))
    saw_recursive_delete = False

    for tokens in segments:
        index, word = command_word(tokens)
        if word in DELETE_COMMANDS:
            analyze_rm(result, tokens, index, cwd, home, environ)
            args = tokens[index + 1:]
            if any((arg.startswith("-") and ("r" in arg or "R" in arg)) or
                   arg == "--recursive" for arg in args):
                saw_recursive_delete = True
        elif word == "git" and len(tokens) > index + 1 and tokens[index + 1] == "clean":
            analyze_git_clean(result, tokens, index, cwd)
        elif word == "find" and "-delete" in tokens:
            base = next((arg for arg in tokens[index + 1:] if not arg.startswith("-")), ".")
            paths, _error = resolve_target(base, cwd, home, environ)
            for path in paths:
                reason = protection(path, cwd, home)
                result["targets"].append({"path": path, "from": base,
                                          "protected": reason})
                if reason:
                    block(result, "find -delete -> %s (%s)" % (path, reason))

    if hidden_errors and saw_recursive_delete:
        block(result, "2>/dev/null hides errors of a recursive delete")
    return result


# ----------------------------------------------------------------------- audit
def _mask_record(value):
    if isinstance(value, str):
        return mask_secrets(value)
    if isinstance(value, list):
        return [_mask_record(item) for item in value]
    if isinstance(value, dict):
        return {key: _mask_record(item) for key, item in value.items()}
    return value


def write_audit(record, path=AUDIT_LOG):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    entry = _mask_record(dict(record))
    entry["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def read_audit(path=AUDIT_LOG, limit=20):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()[-limit:]
    except OSError:
        return []
    records = []
    for line in lines:
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return records


# ----------------------------------------------------------------------- output
def render(result):
    lines = ["SafeExecBaran %s - path-aware delete shield" % VERSION, "=" * 60,
             "command: " + result["command"],
             "decision: " + result["decision"].upper()]
    for reason in result["reasons"]:
        lines.append("reason: " + reason)
    for target in result["targets"][:8]:
        lines.append("  %s  <- %s%s" % (
            target["path"], target["from"],
            "   [PROTECTED: %s]" % target["protected"] if target["protected"] else ""))
    if result["threatened_commits"]:
        lines.append("unpushed commits at risk: %d" % result["threatened_commits"])
    if result["decision"] == "block":
        lines.append("BLOCKED - nothing was executed.")
    return "\n".join(lines)


# ------------------------------------------------------------------------ CLI
def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="safeexec_baran.py",
        description="Block destructive agent commands after resolving the real path.")
    parser.add_argument("--version", action="version", version="SafeExecBaran " + VERSION)
    sub = parser.add_subparsers(dest="command")

    check = sub.add_parser("check", help="inspect one command string")
    check.add_argument("shell_command")
    check.add_argument("--cwd", default=None)
    check.add_argument("--audit", default=AUDIT_LOG)
    check.add_argument("--json", action="store_true")
    check.add_argument("--no-audit", action="store_true")

    hook = sub.add_parser("hook", help="read the Claude PreToolUse JSON from stdin")
    hook.add_argument("--audit", default=AUDIT_LOG)

    audit = sub.add_parser("audit", help="show the local audit log")
    audit.add_argument("--audit", default=AUDIT_LOG)
    audit.add_argument("--limit", type=int, default=20)

    install = sub.add_parser("install", help="install the Claude Code PreToolUse hook")
    install.add_argument("--settings", default=os.path.expanduser("~/.claude/settings.json"))
    install.add_argument("--dry-run", action="store_true")
    install.add_argument("--force", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "check":
        result = analyze(args.shell_command, cwd=args.cwd)
        if not args.no_audit:
            write_audit(result, args.audit)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(render(result))
        return 2 if result["decision"] == "block" else 0

    if args.command == "hook":
        raw = sys.stdin.read()
        try:
            data = json.loads(raw) if raw.strip() else {}
        except ValueError:
            data = {}
        command = ((data.get("tool_input") or {}).get("command")
                   or data.get("command") or "")
        if not command:
            return 0
        result = analyze(command)
        write_audit(result, args.audit)
        if result["decision"] == "block":
            print(render(result), file=sys.stderr)
            return 2
        return 0

    if args.command == "audit":
        records = read_audit(args.audit, args.limit)
        if not records:
            print("no audit entries")
            return 0
        for record in records:
            print("%s  %-5s  %s  %s" % (
                record.get("ts"), record.get("decision"), record.get("cwd"),
                (record.get("reasons") or [""])[0][:90]))
        return 0

    if args.command == "install":
        import installer
        ok, detail = installer.install_claude_hook(
            args.settings, os.path.abspath(__file__), dry_run=args.dry_run)
        print(detail if ok else "error: " + detail)
        return 0 if ok else 2

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
