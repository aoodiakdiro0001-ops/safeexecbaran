#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""installer.py - install SafeExecBaran as a Claude Code PreToolUse hook.

It edits the JSON settings file only when you run it, keeps a timestamped
backup, preserves every other setting, and is idempotent.
"""
import json
import os
import shlex
import shutil
import time


def hook_command(script_path):
    return "python3 %s hook" % shlex.quote(script_path)


def install_claude_hook(settings_path, script_path, dry_run=False):
    settings = {}
    if os.path.isfile(settings_path):
        try:
            with open(settings_path, "r", encoding="utf-8") as fh:
                settings = json.load(fh)
        except ValueError as exc:
            return False, "settings file is not valid JSON: %s" % exc
        if not isinstance(settings, dict):
            return False, "settings file must contain a JSON object"

    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        return False, "existing 'hooks' value is not an object"
    pre_tool = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre_tool, list):
        return False, "existing 'hooks.PreToolUse' value is not a list"

    desired = hook_command(script_path)
    for entry in pre_tool:
        if not isinstance(entry, dict):
            continue
        for item in entry.get("hooks", []) or []:
            if isinstance(item, dict) and "safeexec" in str(item.get("command", "")).lower():
                return False, "already installed: " + str(item.get("command"))

    pre_tool.append({
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": desired}],
    })

    if dry_run:
        return True, "DRY RUN would add to %s: %s" % (settings_path, desired)

    folder = os.path.dirname(os.path.abspath(settings_path))
    os.makedirs(folder, exist_ok=True)
    if os.path.isfile(settings_path):
        backup = settings_path + ".bak-" + time.strftime("%Y%m%d%H%M%S")
        shutil.copy2(settings_path, backup)
    with open(settings_path, "w", encoding="utf-8") as fh:
        json.dump(settings, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return True, "installed in %s: %s" % (settings_path, desired)
