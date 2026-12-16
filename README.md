# SafeExecBaran - the path-aware shield for destructive agent commands

**Regex checks fail on `$(cygpath ...)`, `..`, `2>/dev/null` and `git clean -fX`. This resolves the real path first, then blocks a delete that hits the filesystem root, your home, a system folder, `.git`, or any parent of the working directory.**

```bash
python3 safeexec_baran.py check "rm -rf .."
python3 safeexec_baran.py check "rm -rf ./build"
echo '{"tool_input":{"command":"rm -rf /"}}' | python3 safeexec_baran.py hook
python3 safeexec_baran.py install --settings ~/.claude/settings.json
python3 safeexec_baran.py audit
```

Python 3.8+ standard library only. It never executes the command it inspects.

## The problem it solves

An agent deletes 600 GB, or the `.git` folder, because the guard matched text instead of a path. `..` escapes the project; `$(cygpath ...)` hides the target; `2>/dev/null` hides the error; `git clean -fX` silently removes the ignored database. SafeExec resolves what the path really is, then decides.

## What it does

- **Real path resolution** - `~`, `$HOME`, `$VAR`, `$(pwd)` and `..` are expanded, then `os.path.realpath` resolves symlinks. Any other `$(...)` or backtick substitution in a destructive command is **unresolvable and blocked**.
- **Protected targets** - `/`, home, system roots (`/etc`, `/usr`, `/System`, `/Library`, `/Volumes`, ...), `.git` metadata, and any parent of the working directory. macOS `/private/etc` is recognised as `/etc`.
- **Globs are checked at their base** - `rm -rf ../*` is blocked because the base is home, even when the matches themselves look harmless.
- **Hidden errors refused** - `2>/dev/null` combined with a recursive delete is blocked.
- **`git clean` guard** - for `-fX`/`-fx` it runs the dry run (`git clean -ndX`), blocks when ignored sensitive files (`.env`, `*.sqlite`, `*.db`, `data/`, keys) would be removed, and blocks when there are unpushed commits (`git rev-list @{u}..HEAD --count`). No upstream is a warning, not a silent pass.
- **Hook mode** - reads the Claude Code `PreToolUse` JSON from stdin and exits **2** to block.
- **Installer** - `install` merges the hook into `~/.claude/settings.json`, keeps a timestamped backup and is idempotent.
- **Audit log** - `~/.safeexec-baran/audit.jsonl`, every string masked, no full secret ever written.

## Proof from this build

```
$ python3 safeexec_baran.py check 'rm -rf ..' --no-audit
decision: BLOCK
reason: .. -> /Users/.../المشروع الافتراضي (parent of the working directory)

$ python3 safeexec_baran.py check 'rm -rf $(cygpath -u C:/Windows)' --no-audit
decision: BLOCK
reason: unresolvable command substitution: $(cygpath

$ python3 safeexec_baran.py check 'rm -rf ./build' --no-audit
decision: ALLOW
  /Users/.../safeexecBaran/build  <- ./build
```

**13/13 unit tests pass** (`python3 -m unittest discover -s tests -v`): home and parent, root and system paths, `.git`, a safe target, command substitution (`$(pwd)` allowed, `$(cygpath)` blocked), hidden errors only with recursive deletes, glob base protection, sensitive ignored files, unpushed commits, audit masking, hook JSON exit code, CLI exit codes and the installer (backup, idempotency, dry run).

## What's in the ZIP

`safeexec_baran.py`, `installer.py`, the 13-test suite, README and MIT LICENSE.

## Requirements

Python 3.8+ standard library only. `git` for the `git clean` checks. Claude Code only if you install the hook.

## Honest scope

- It is a guard, not a sandbox: it inspects `rm`/`rmdir`/`unlink`/`shred`/`truncate`, `find -delete` and `git clean` in the command string.
- Aliases, functions and scripts that delete internally are not introspected.
- Command substitution inside a destructive command is blocked rather than executed - that is the point.
- The audit log stores masked commands and resolved paths, not file contents.

---

# العربية - SafeExecBaran

**درع فحص المسارات الحقيقية لأوامر الوكلاء المدمّرة: يحل `~` و`$VAR` و`$(pwd)` و`..` والروابط الرمزية إلى المسار الحقيقي قبل الحكم، ثم يمنع الحذف إذا صادف جذر القرص أو مجلد المنزل أو مجلداً نظامياً أو `.git` أو أي أب للمجلد الحالي.**

- **استبدال الأوامر:** أي `$(...)` أو backtick غير معروف في أمر حذف = **حظر** (لا يُنفَّذ).
- **`2>/dev/null` مع حذف متكرر = حظر** لأن الأخطاء مخفية.
- **`git clean -fX`:** يشغّل التجربة الجافة، ويحظر إذا كان سيحذف ملفات تجاهل حساسة (`.env` · `*.sqlite` · `data/`) أو إذا وُجدت كوميتات غير مرفوعة.
- **وضع Hook:** يقرأ JSON من stdin ويخرج بـ**2** للمنع · **مثبّت** يدمج الخطاف في `~/.claude/settings.json` مع نسخة احتياطية · **سجل تدقيق** مقنّع في `~/.safeexec-baran/audit.jsonl`.
- **13/13 اختباراً ناجحاً** · Python 3.8+ والمكتبة المعيارية فقط · لا ينفّذ الأمر الذي يفحصه أبداً.
- **النطاق بصدق:** حارس لا صندوق عزل؛ لا يحلل الدوال والأسكربتات التي تحذف بداخلها؛ ويحظر استبدال الأوامر بدل تنفيذه عمداً.

---

**Support:** bug fixes free for one year - 📧 baranavisat@gmail.com · ☎️ / WhatsApp +90 531 326 37 22 · wa.me/905313263722
BTC: bc1q8dhtdrndxsl70e97t8grydfe6pjue37zrhzf6c · USDT-TRC20: TLWdTjqqogkXNEXGiPWsGdjFP6ioycxeWW

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.

**Tags:** ai-agents, security, sandbox, pre-tool-use, hook, claude-code, path-traversal, rm-rf, git-clean, python, cli, devsecops
