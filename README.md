# chrome-focus-guard

[![plugin score](https://img.shields.io/badge/plugin%20score-98.8%20A-brightgreen)](https://github.com/NVIDIA/SkillEvaluator)

A Claude Code hook that keeps browser automation off your computer: robots and agents use the browser on your
server first, and every step back to this computer's browsers needs your own answer.

## VPS first

Default path for any browser automation is your server. Name it in `~/.config/chrome-focus-guard/vps.txt`:
first line = its ssh name, other lines = notes the denial shows (where its browser listens, which container has
Playwright). `CHROME_FOCUS_VPS` overrides the name.

- run it there: `ssh <server> '...'` (an `ssh` to this computer itself, such as `ssh localhost`, is checked like a local command). Anything inside an `ssh <host> <command>` (quoted, unquoted or a heredoc) runs
  on the server, so the hook never blocks it;
- or from here through an ssh tunnel: web-unlock's `CHROME_REAL_REMOTE=1 chrome-real.sh start <url>` starts the
  server's Chrome and forwards it to `127.0.0.1:9223`. When the hook sees that the local port is held by `ssh`
  (checked with `lsof`), the browser behind it is on the server and `agent-browser --cdp 9223`, `cdp.mjs`,
  `connectOverCDP('http://127.0.0.1:9223')` pass.

## The ladder on this computer

Denied unless you approved it, from strictest to least strict:

1. **Anything that comes to the front** (any browser): `open -a <browser>` without `-g`, a browser binary run
   directly without `--headless`, `agent-browser --headed`, `playwright open/codegen/--headed/--ui`,
   `headless: false`, `/json/activate` and `/json/new`, and on a local CDP browser: `newPage(`, `bringToFront`, `.keyboard.`,
   `pressSequentially`, `activateTarget`, `bh` `activate_tab`, and the agent-browser subcommands that bring the
   window forward (`tab new`, `tab <n>`, `open`/`goto`/`navigate`, `click`, `dblclick`, `focus`, `window`, `connect`).
2. **Any access to the main Chrome** (not Beta): see below, plus read-only AppleScript/JXA on it, port 9222
   (also `/json/list`), `agent-browser --auto-connect` (it may attach the main Chrome; give the port with `--cdp`).
3. **Any automation of the Chrome Beta here**: `agent-browser --cdp <local port or URL>`, `chrome-real.sh start`
   (unless `CHROME_REAL_REMOTE=1`, in the command or in `~/.config/web-unlock/env`), `cdp.mjs` and any script
   that talks CDP to `localhost`/`127.0.0.1` (`connectOverCDP`, `connect_over_cdp`, `puppeteer.connect`,
   `browserURL`, `debuggerAddress`, `Target.createTarget`...), `/json/new` and `/json/close`, `ws://127.0.0.1:<port>/devtools`,
   `bh` (browser-harness on 9223), `open -g -a "Google Chrome Beta"`, AppleScript on Chrome Beta, Playwright
   `channel: 'chrome-beta'` or a `Google Chrome Beta.app` path.

A local CDP port counts by who holds it right now (`lsof`): `ssh` = the server's Chrome (passes), the main Chrome
(`Google Chrome`) = rung c or d even on 9223 (then the read-only listing is denied too), anything else = the Beta.
One command that needs both focus and the main Chrome needs rung d.

Still allowed: read-only DevTools listing (`/json`, `/json/list`, `/json/version`, `/json/protocol`: it reads
nothing from the pages and is how you check whether a Chrome or the tunnel is up); agent-browser and Playwright
with their own headless browser (no `--cdp`, no `--headed`); CDP to another machine (`ws://10.0.0.5:9223`);
`chrome-real.sh status/stop`; `ssh -L` tunnels; reading or grepping any of these files.

The hook reads the script a command runs (`node x.mjs`, `python3 x.py`, `bash x.sh`, `./x`) and inline code
(`node -e`, heredocs), not only the command text. Comments are ignored. Writing a script is not running it:
Write/Edit only checks main-Chrome code and focus stealers on a local CDP Chrome (a script for the server, with
a remote CDP address, can be written freely). Files under a `web-unlock/` folder can be edited; running them goes
through the ladder like anything else. This repo's own files are never blocked. Heredoc bodies that only feed
`cat`, `tee`, `gh`, `git`, `pbcopy`, `wc` or `jq` (a PR or commit body) are not checked, unless the same line also
has a pipe, `ssh` or an interpreter.

### Asking for a rung

When the server cannot do it (a login that exists only on this computer, the Keychain, a local file), the denial
tells Claude to ask you for **one rung at a time**, in this order:

a) Chrome Beta in the background, b) Chrome Beta with focus, c) main Chrome, d) main Chrome with focus.

The hook reads the session transcript (`transcript_path`, and `agent_transcript_path` in subagents) and needs
**your answer** to an AskUserQuestion from the last 10 minutes where

- the question names the rung before the word "tried" (`Chrome Beta`, `Chrome Beta with focus`, `main Chrome`,
  `main Chrome with focus`; any other browser in the front counts as "with focus");
- "tried" lists the server (`VPS (<error>)`), and for the main Chrome also the Beta;
- the answer starts with "Yes".

Example: `Allow Chrome Beta with focus once for <x>? tried: VPS (<error>), Chrome Beta in the background (<error>)`,
options `Yes, allow Chrome Beta with focus once` and `No`.

**Language.** The denial and the suggested question are in English by default. Set `{"language": "pt"}` in
`~/.config/chrome-focus-guard/config.json` (or `CHROME_FOCUS_LANG=pt`) for Portuguese; without a setting the
system language is used (pt, else English). Reading your answer accepts both languages (`tried`/`tentei`,
`Yes`/`Sim`, `with focus`/`com foco`, `main Chrome`/`Chrome normal`). The one-line description of what was
detected (for example `open -a "Google Chrome" (the main Chrome)`) is always in English.

The answer must be for the exact rung the command needs. Each answer unlocks one Bash run (Write/Edit of the
script do not use it up).

**For the whole session.** The denial also offers `Yes, allow <rung> for this session` (pt: `Sim, liberar <degrau>
nesta sessão`). Any "Yes" answer that says "session"/"sessão" unlocks that rung and every lower one until the session
ends or `/clear` starts a new one, with no 10-min limit and without being used up. It is kept by session id in
`~/.claude/state/chrome-focus-guard-sessions.txt` (protected like the other state). Used answers are kept in `~/.claude/state/chrome-focus-guard-used.txt`. The hook denies
writes to `~/.claude/projects/**/*.jsonl` and to that file (redirects, `tee`, `sed -i`, `cp`/`mv`/`rm`, scripts
that `writeFile`/`open(..., 'a')`), so an answer cannot be faked. Limit: a write through a path held in a
variable is not seen. The old `~/.claude/state/libera-foco-*` file no longer unlocks anything.

**Subagents** have no AskUserQuestion: the denial tells them to stop and return the ready question to the main
session. Your answer in the main session's chat is in `transcript_path`, so it also unlocks the subagent's run.
**Robots** (`claude -p`) have nobody to answer, so they can never unlock: they must use the server.

## The main Chrome

**Bash:** `open -a "Google Chrome"` (with `-g`: rung c; without: rung d), `open <url>` with no app (the default
browser, here the main Chrome), `tell application "Google Chrome" ... activate`, `Application('Google Chrome').activate()`,
`python -c "...webbrowser.open..."` / `python -m webbrowser`, System Events on its process
(`tell process "Google Chrome"`, JXA `processes["Google Chrome"]`: reading = rung c, `click`/`keystroke`/`frontmost` = rung d), launching the main Chrome with
`--remote-debugging-port=9222`, `BU_CDP_URL=...:9222`, any AppleScript/JXA on it.

**Write/Edit/MultiEdit of a script** (`.mjs .cjs .js .ts .py .sh .zsh .bash .applescript`, or no extension with a
shebang): Playwright/puppeteer `channel: 'chrome'`, a path to `Google Chrome.app`, `open -a "Google Chrome"`
and `open <url>` inside exec/subprocess, AppleScript/JXA on Google Chrome with `activate`, `webbrowser.open(`,
port 9222 (`--remote-debugging-port=9222`, `localhost:9222`), the main profile's `Google/Chrome/DevToolsActivePort`.
Comments are ignored; docs (`.md` and other non-code files) are never checked.

**opencli:** `opencli` drives the main Chrome through its Browser Bridge extension, without `open -a` or port 9222. Any subcommand is denied (Bash, scripts the command runs, Write/Edit of scripts) except `--help`/`--version` and the ones that never touch a browser (`list`, `doctor`, `profile`, `daemon`, `plugin`, `adapter`, `skills`, `completion`, `validate`, `external`). The scan below lists scripts that call it.

**Exceptions:** `~/.config/chrome-focus-guard/allow.txt`, one path prefix per line (`~` ok, `#` comments).
Scripts under those paths are not blocked (hook) and are listed apart (scanner).

## Scripts outside Claude: `bin/chrome-normal-scan`

The hook only sees what Claude runs. `bin/chrome-normal-scan` looks for the same patterns in the folders listed in
`~/.config/chrome-focus-guard/roots.txt` (default `~/.local/share/*` and `~/.local/bin`; a trailing `/*` means each
subfolder) and in the commands and scripts of loaded LaunchAgents, and prints `file:line: reason`. It uses ripgrep (2 threads) or grep as a
prefilter with a timeout (`CHROME_SCAN_TIMEOUT_MS`, default 240 s) and skips `node_modules`, venvs, `.git` and caches.

```sh
chrome-normal-scan                    # print; exit 1 if something is outside the exceptions
chrome-normal-scan --record           # also remember the current findings
chrome-normal-scan --notify <cmd>     # run `<cmd> "<text>"` (one argument) for findings not seen before
```

Seen findings live in `~/.local/state/chrome-focus-guard/seen.txt`. Run it daily with launchd (`StartCalendarInterval`).

## Settings via env

`CHROME_FOCUS_PORT` (default 9223), `CHROME_FOCUS_NORMAL_PORT` (default 9222), `CHROME_FOCUS_TTL_MS`,
`CHROME_FOCUS_STATE_DIR`, `CHROME_FOCUS_ALLOW_FILE`, `CHROME_FOCUS_VPS` (server name in the message; default: first line of `vps.txt`), `CHROME_FOCUS_VPS_FILE` (default `~/.config/chrome-focus-guard/vps.txt`),
`CHROME_FOCUS_WU_ENV` (web-unlock env file, default `~/.config/web-unlock/env`). For tests: `CHROME_FOCUS_CHROME_RUNNING`
(`1`/`0`, skips `pgrep`), `CHROME_FOCUS_PORT_OWNER` (`ssh`, or `9223=ssh,9231=Google Chrome`; `ssh@localhost` = a tunnel back to this computer; skips `lsof`).

## Test

`node tests/run.mjs`
