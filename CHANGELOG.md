# Changelog

## 0.6.0
- New answer "Yes, allow <rung> for this session" (pt: "Sim, liberar <degrau> nesta sessão"). It unlocks that rung and every lower one for the rest of the session: no 10-min limit and not used up. A new session, or `/clear`, asks again. Subagents of the session are covered too.
- Session approvals are kept in `~/.claude/state/chrome-focus-guard-sessions.txt` (session id + rung), so a long session does not lose the answer when it drops out of the transcript tail. Writes to that file are denied like the other guard state.
- The suggested question no longer says "once"/"1 vez"; the one-use option keeps it.
- System Events on the main Chrome's process (`tell process "Google Chrome"`, JXA `processes["Google Chrome"]`) is now access to the main Chrome: reading its windows needs the "main Chrome" rung, clicking or typing in it needs "main Chrome with focus". Before, it passed with no approval and could click the Chrome's own buttons.

## 0.5.2
- The denial now shows the reason of the NEWEST answer for the rung. Before, an older stale answer overwrote it, so a fresh "Yes" with a bad question was reported as "older than 10 min".
- When the question lacks "tried:" + "VPS" (and "Beta" for the main Chrome rungs), the denial says exactly what is missing and prints a ready question that passes the check.

## 0.5.1
- Texts follow the installer's language, English by default: `language` in `~/.config/chrome-focus-guard/config.json`, or `CHROME_FOCUS_LANG`, or the system language (pt, else English). Portuguese stays available with `pt`.
- No personal name in the denial texts. The detected-command descriptions and the `chrome-normal-scan` output are now in English.
- The answer check accepts both languages: `tried`/`tentei`, `Yes`/`Sim`, `with focus`/`com foco`, `main Chrome`/`Chrome normal`. Existing Portuguese questions keep working.

## 0.5.0
- VPS first. Browser automation on this computer is denied by default; the denial points to the server (`ssh <server> ...`, or web-unlock's `CHROME_REAL_REMOTE=1 chrome-real.sh start` tunnel). Server name and notes come from `~/.config/chrome-focus-guard/vps.txt`.
- Commands inside `ssh <host> <command>` (quoted, unquoted, heredoc) are never checked. A local CDP port held by `ssh` (checked with `lsof`) is the server's Chrome, so it passes.
- New ladder of approvals, one rung at a time: Chrome Beta in the background -> Chrome Beta with focus -> main Chrome -> main Chrome with focus. Each command needs an answer for its own rung; the question must say "tentei: VPS (...)" (and the Beta, for the main Chrome).
- Newly denied: `agent-browser --cdp <local>` (subcommands that bring the window forward, such as `tab new`, `tab <n>`, `open`, `click`, need the "com foco" rung), `agent-browser --auto-connect` and `--headed`, `chrome-real.sh start/login` without `CHROME_REAL_REMOTE=1`, any script or inline code with CDP to localhost (`connectOverCDP`, `connect_over_cdp`, `puppeteer.connect`, ...), `/json/new` and `/json/close`, `bh`, `open -g -a "Google Chrome Beta"`, AppleScript on Chrome Beta, `channel: 'chrome-beta'`, `headless: false`, `playwright open/codegen/--headed`, and any AppleScript/JXA or port 9222 access to the main Chrome (read-only too).
- Still allowed: read-only DevTools listing (`/json`, `/json/list`, `/json/version`), agent-browser and Playwright with their own headless browser, CDP to another machine.
- web-unlock scripts are no longer exempt when they run (they drive this computer's Chrome Beta); editing them is still free.
- The `libera-foco-*` file no longer unlocks anything: all approvals are your AskUserQuestion answer.
- A local CDP port held by the main Chrome (`lsof` says `Google Chrome`) is treated as the main Chrome, whatever its number: on 05/12 the main Chrome was listening on 9223. Its read-only `/json/list` is denied too.
- One command that needs focus and the main Chrome needs the "Chrome normal com foco" rung.
- Heredoc bodies fed to `cat`/`tee`/`gh`/`git`/`pbcopy`/`wc`/`jq` (PR and commit bodies) are not checked, unless the line also has a pipe, `ssh` or an interpreter.
- `ssh localhost` (or this computer's own name) is checked like a local command, and a tunnel counts as the server's Chrome only when its ssh goes to another machine.
- Shell globs (`/tmp/*`) no longer hide commands from the check; wrapper options (`sudo -u x`, `nice -n 5`, `env -i`) and `eval '...'` are looked through; agent-browser options the guard does not know no longer hide the subcommand; `--cdp localhost:9222` is read; `export CHROME_REAL_REMOTE=1; chrome-real.sh start` passes.
- Words in `grep`/`git`/`echo`... arguments are not taken as DevTools endpoints or AppleScript that runs (unless the command also runs osascript, curl, an interpreter or `-exec`). `#` inside quotes is text, not a comment. Scripts run through `sudo -u`, `nice -n`... are read. `ssh localhost <cmd>` is checked as `<cmd>` by every rule.
- The denial tells subagents to stop and return the question to the main session; robots (`claude -p`) can never unlock.

## 0.4.0
- `opencli` is denied: it drives the main Chrome through its Browser Bridge extension (no `open -a`, no port 9222), so nothing else caught it. Every subcommand is denied except `--help`, `--version`, `-h`, and the ones that never touch a browser (`list`, `doctor`, `profile`, `daemon`, `plugin`, `adapter`, `skills`, `completion`, `validate`, `external`, `help`). Applies to Bash (also through `timeout`, `op-env`, `bash -c`, `$(...)`), to scripts the command runs, and to Write/Edit of scripts. The denial points to Beta 9223, agent-browser `--cdp 9223`, Scrapling or web-unlock. Same one-use "Chrome normal" approval and `allow.txt` as before.
- `bin/chrome-normal-scan` lists scripts that call `opencli` (shell functions and exec/subprocess calls included).

## 0.3.1
- Any browser opened in the front is denied: `open -a/-na <browser>` without `-g` (seen 27/11 with a second Chrome Beta profile), or a browser binary run directly without `--headless`. Fix shown: `open -g -na ... --args`. Unlock with the `libera-foco-*` file.
- `bin/chrome-normal-scan` is now a bash shim for `lib/scan.mjs`: node refused the extensionless ES module when run from the plugin cache.
- The scan uses ripgrep with 2 threads when present (grep timed out on a loaded machine), timeout 240 s.

## 0.3.0
- Main Chrome rules moved to `lib/detect.mjs`, shared with the new `bin/chrome-normal-scan`.
- Bash: read-only `osascript` on the main Chrome is denied while it is closed (it would launch and restore all tabs); `webbrowser.open` / `python -m webbrowser`; launching it with port 9222; `BU_CDP_URL=...:9222`; scripts the command runs are checked.
- Write/Edit/MultiEdit of scripts: Playwright `channel: 'chrome'`, `Google Chrome.app` paths, `open -a "Google Chrome"` and `open <url>` inside exec/subprocess, AppleScript/JXA `activate`, `webbrowser.open(`, port 9222, the main profile's `DevToolsActivePort`. Comments and docs are ignored.
- Exceptions file `~/.config/chrome-focus-guard/allow.txt`.
- Main Chrome approval: only the user's own AskUserQuestion answer in the transcript (last 10 min, names "Chrome normal" and what was tried, answer "Sim"), one run per answer. The `libera-foco-*` file no longer unlocks the main Chrome (it still does for the automation Chrome focus rules).
- Writes to session transcripts and to the guard's state are denied.
- The denial lists what to try first: Beta in the background, other tools, then ask.
- `bin/chrome-normal-scan`: finds the same patterns in scripts run outside Claude (folders + loaded LaunchAgents), `--notify` for new findings.

## 0.2.0
- Also guards the main Chrome (not Beta) in Bash commands: `open -a "Google Chrome"`, `open <url>` with no app (the default browser is the main Chrome), `tell application "Google Chrome" ... activate`, `Application('Google Chrome').activate()` and browser-harness `activate_tab(`. Same one-use approval file.

## 0.1.0
- First version: PreToolUse guard for Bash, Write and Edit; one-use approval file.
