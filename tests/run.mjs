#!/usr/bin/env node
// Runs hooks/guard.mjs against sample events. Run: node tests/run.mjs
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const GUARD = path.join(path.dirname(path.dirname(fileURLToPath(import.meta.url))), 'hooks', 'guard.mjs');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfg-'));
const state = path.join(tmp, 'state'); fs.mkdirSync(state);
const env = { PATH: process.env.PATH, HOME: tmp, CHROME_FOCUS_LANG: 'pt', CHROME_FOCUS_STATE_DIR: state, CHROME_FOCUS_CHROME_RUNNING: '1', CHROME_FOCUS_PORT_OWNER: 'none', CHROME_FOCUS_WU_ENV: path.join(tmp, 'wu-env'), CHROME_FOCUS_VPS_FILE: path.join(tmp, 'vps.txt') };
fs.writeFileSync(env.CHROME_FOCUS_VPS_FILE, '# server\nnova\nrobot Chrome: container web-unlock-chrome\n');
let pass = 0, fail = 0;

const write = (name, body) => { const p = path.join(tmp, name); fs.writeFileSync(p, body); return p; };
let extra = {};
function run(tool, input) {
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [GUARD], { input: JSON.stringify({ tool_name: tool, tool_input: input, cwd: tmp, ...extra }), env, encoding: 'utf8' });
  const deny = r.stdout.includes('"deny"');
  let out = r.stdout; try { out = JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason; } catch (_) {}
  return { deny, ms: Date.now() - t0, out };
}
function check(label, res, wantDeny) {
  const ok = res.deny === wantDeny; ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label} -> ${res.deny ? 'deny' : 'allow'} (${res.ms} ms)`);
}

const bad = write('bad.mjs', "import {chromium} from 'playwright-core';\nconst b = await chromium.connectOverCDP('http://127.0.0.1:9223');\nconst p = await b.contexts()[0].newPage();\nawait p.keyboard.press('Enter');");
const good = write('good.mjs', "// sem bringToFront, sem keyboard.press\nconst b = await chromium.connectOverCDP('http://127.0.0.1:9223');\nconst cdp = await b.newBrowserCDPSession();\nawait cdp.send('Target.createTarget',{url:'x',background:true});\nconst s = await ctx.newCDPSession(p); await s.send('Input.dispatchKeyEvent',{});");
fs.mkdirSync(path.join(tmp, 'web-unlock', 'bin'), { recursive: true });
const cdpmjs = write('web-unlock/bin/cdp.mjs', "const port='9223'; /* ctx.newPage() would bring Chrome to the front */ // bringToFront\nconst b = await chromium.connectOverCDP({ endpointURL: `http://127.0.0.1:${port}` });");
const noport = write('noport.mjs', "const p = await ctx.newPage(); await p.bringToFront();");

const r = (l, t, i, d) => check(l, run(t, i), d);
r('(a) script file with 9223 + newPage -> blocked', 'Bash', { command: `node ${bad}` }, true);
r('(a2) heredoc inline -> blocked', 'Bash', { command: `node - <<'EOF'\nawait chromium.connectOverCDP('http://127.0.0.1:9223'); page.bringToFront()\nEOF` }, true);
r('(a3) node -e inline -> blocked', 'Bash', { command: `node -e "chromium.connectOverCDP('http://localhost:9223').then(b=>b.contexts()[0].newPage())"` }, true);
r('(a4) python pressSequentially-style via /json/activate -> blocked', 'Bash', { command: `python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:9223/json/activate/ABC')"` }, true);
r('(a5) Write of such script -> blocked', 'Write', { file_path: path.join(tmp, 'novo.mjs'), content: "connectOverCDP('http://127.0.0.1:9223'); ctx.newPage()" }, true);
r('(b) background-tab example on the Mac Beta -> blocked (rung Chrome Beta)', 'Bash', { command: `node ${good}` }, true);
r('(c) web-unlock cdp.mjs on the Mac Beta -> blocked (no folder exemption to run it)', 'Bash', { command: `node ${cdpmjs} https://x.com --title` }, true);
r('(d1) node -e console.log(1) -> allowed', 'Bash', { command: 'node -e "console.log(1)"' }, false);
r('(d2) npm test -> allowed', 'Bash', { command: 'npm test' }, false);
r('(d3) newPage without any CDP/9223 -> allowed', 'Bash', { command: `node ${noport}` }, false);
r('(d4) grep for the words, no interpreter -> allowed', 'Bash', { command: 'grep -rn "bringToFront|9223" ~/.claude' }, false);

// (f) main Chrome (not Beta): opening it, a URL in the default browser, bringing it to the front
r('(f1) open -a "Google Chrome" <url> -> blocked', 'Bash', { command: 'open -a "Google Chrome" "http://copilot.local/setup"; sleep 2' }, true);
r('(f2) open -g -a "Google Chrome" <url> -> blocked', 'Bash', { command: 'cd /tmp && open -g -a "Google Chrome" "http://x"' }, true);
r('(f3) open "$URL" (default browser) -> blocked', 'Bash', { command: 'U=https://example.com; [ -n "$U" ] && open "https://example.com/login"' }, true);
r('(f4) osascript tell Google Chrome to activate -> blocked', 'Bash', { command: `osascript -e 'tell application "Google Chrome" to activate'` }, true);
r('(f5) bh activate_tab -> blocked', 'Bash', { command: "timeout 90 bh <<'PY'\nactivate_tab(current_tab())\nPY" }, true);
r('(g1) open -g -a "Google Chrome Beta" <url> -> blocked (access to the Mac Beta)', 'Bash', { command: 'open -g -a "Google Chrome Beta" "http://127.0.0.1:4387/x"' }, true);
r('(g2) open a file / an app / a settings pane -> allowed', 'Bash', { command: 'open -a Finder ~/Downloads; open "x-apple.systempreferences:com.apple.Screen-Time"; open ~/x.pdf' }, false);
r('(g3) open -g -a Safari <url> -> allowed', 'Bash', { command: 'open -g -a Safari https://example.com' }, false);
r('(g4) read-only AppleScript on the main Chrome -> blocked (any access)', 'Bash', { command: `osascript -e 'tell application "Google Chrome" to get URL of every tab of every window'` }, true);
r('(g5) grep for the words -> allowed', 'Bash', { command: 'grep -rn "open -a \\"Google Chrome\\" https://x" ~/.claude' }, false);
r('(g6) bh new_tab (browser-harness on the Mac Beta) -> blocked', 'Bash', { command: "bh <<'PY'\nnew_tab('https://x.com')\nPY" }, true);
// Main Chrome approval = the user's AskUserQuestion answer in the transcript (not a file).
const OPEN = { command: 'open -a "Google Chrome" https://x' };
const Qok = 'Liberar o Chrome normal com foco 1 vez para o Lever? tentei: VPS (login só no Mac), Chrome Beta (sem login), Chrome Beta com foco (sem login), Chrome normal em segundo plano (precisa clicar)';
const answerLine = (q, a, ageMs, uuid) => JSON.stringify({ type: 'user', uuid, timestamp: new Date(Date.now() - ageMs).toISOString(),
  message: { role: 'user', content: [{ type: 'tool_result', content: `Your questions have been answered: "${q}"="${a}". You can now continue with these answers in mind.` }] },
  toolUseResult: { questions: [{ question: q }], answers: { [q]: a } } });
const tr = path.join(tmp, 'projects', 'sess.jsonl'); fs.mkdirSync(path.dirname(tr), { recursive: true });
const setTr = (...lines) => { fs.writeFileSync(tr, ['{"type":"user","message":{"content":"oi"}}', ...lines].join('\n') + '\n'); extra = { transcript_path: tr }; };
const why = (label, res, word) => { const ok = res.deny && res.out.includes(word); ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${label} -> ${res.deny ? 'deny' : 'allow'}, says "${word}": ${res.out.includes(word)}`); };
setTr();
why('(f6a) no answer in the transcript -> blocked', run('Bash', OPEN), 'nenhuma resposta');
fs.writeFileSync(path.join(state, 'libera-foco-0900'), 'User approved: abre no Chrome normal\ntentei: tudo\n');
r('(f6b) a libera-foco file does NOT unlock the main Chrome', 'Bash', OPEN, true);
fs.unlinkSync(path.join(state, 'libera-foco-0900'));
setTr(answerLine(Qok, 'Sim, liberar Chrome normal 1 vez', 2 * 60 * 1000, 'u-ok-1'));
r('(f6) valid "Sim" answer 2 min ago -> allowed once', 'Bash', OPEN, false);
why('(f7) same answer again -> blocked (1 use)', run('Bash', OPEN), 'já liberou');
setTr(answerLine(Qok, 'Sim, liberar Chrome normal 1 vez', 11 * 60 * 1000, 'u-old'));
why('(f9) "Sim" answer 11 min ago -> blocked', run('Bash', OPEN), 'mais de 10 min');
setTr(answerLine(Qok, 'Não', 60 * 1000, 'u-no'));
why('(f10) answer "Não" -> blocked', run('Bash', OPEN), 'não é "Sim"');
setTr(answerLine('Liberar o Chrome normal com foco 1 vez para o Lever?', 'Sim, liberar Chrome normal com foco 1 vez', 60 * 1000, 'u-notried'));
why('(f11) question without "tentei:" and the tools -> blocked', run('Bash', OPEN), 'não diz o que foi tentado');
// newest answer decides the reason shown: a fresh "Sim" with no VPS after "tentei:" + an older stale one
const Qbad = 'Liberar o Chrome normal com foco 1 vez para o Lever? tentei: Chrome Beta (sem login)';
setTr(answerLine(Qok, 'Sim, liberar Chrome normal com foco 1 vez', 11 * 60 * 1000, 'u-stale'), answerLine(Qbad, 'Sim, liberar Chrome normal com foco 1 vez', 30 * 1000, 'u-newbad'));
{ const res = run('Bash', OPEN);
  const ok = res.deny && res.out.includes('não diz o que foi tentado') && !res.out.includes('mais de 10 min'); ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  (f11b) newest "Sim" lacking VPS + older stale answer -> reason is noTried, not tooOld`);
  const ok2 = res.out.includes('"tentei:" seguida de "VPS" e "Beta"') && res.out.includes('tentei: VPS (<erro>)'); ok2 ? pass++ : fail++;
  console.log(`${ok2 ? 'PASS' : 'FAIL'}  (f11c) noTried names the missing words and shows a ready question`);
  const m = res.out.match(/pelos erros reais: (.*?)(?:\n|$)/); const q = m && m[1].replace(/<o quê>/, 'x').replace(/<erro>/g, 'e');
  setTr(answerLine(Qok, 'Sim, liberar Chrome normal com foco 1 vez', 11 * 60 * 1000, 'u-stale2'));
  const trMain = tr; const trSub = path.join(tmp, 'projects', 'sub.jsonl');
  fs.writeFileSync(trSub, answerLine(Qbad, 'Sim, liberar Chrome normal com foco 1 vez', 30 * 1000, 'u-subbad') + '\n'); extra = { transcript_path: trMain, agent_transcript_path: trSub };
  { const rs = run('Bash', OPEN); const okx = rs.deny && rs.out.includes('não diz o que foi tentado') && !rs.out.includes('mais de 10 min'); okx ? pass++ : fail++;
    console.log(`${okx ? 'PASS' : 'FAIL'}  (f11e) fresh bad answer in the subagent transcript + stale one in the main -> noTried`); }
  setTr(answerLine(q || '', 'Sim, liberar Chrome normal com foco 1 vez', 30 * 1000, 'u-ready'));
  const ok3 = !!q && !run('Bash', OPEN).deny; ok3 ? pass++ : fail++;
  console.log(`${ok3 ? 'PASS' : 'FAIL'}  (f11d) the question suggested in the denial unlocks the rung`); }
setTr(answerLine(Qok, 'Sim, liberar Chrome normal 1 vez', 60 * 1000, 'u-ok-2'));
r('(f12) new valid answer -> allowed once more', 'Bash', OPEN, false);
const Qn = 'Liberar o Chrome normal 1 vez para o Lever? tentei: VPS (login só no Mac), Chrome Beta (sem login), Chrome Beta com foco (sem login)';
setTr(answerLine(Qn, 'Sim, liberar Chrome normal 1 vez', 60 * 1000, 'u-n-1'));
why('(f16) "Chrome normal" answer does not unlock "Chrome normal com foco" (open -a without -g)', run('Bash', OPEN), 'nenhuma resposta');
r('(f17) ... but unlocks open -g -a "Google Chrome" (its own rung; "com foco" inside tentei is not the rung)', 'Bash', { command: 'open -g -a "Google Chrome" https://x' }, false);
setTr(answerLine(Qok, 'Sim, liberar Chrome normal com foco 1 vez', 60 * 1000, 'u-ok-3'), answerLine(Qn, 'Sim, liberar Chrome normal 1 vez', 60 * 1000, 'u-n-2'));
r('(f13) Write of a script with a valid answer -> allowed (answer kept for the run)', 'Write', { file_path: path.join(tmp, 'p.mjs'), content: "chromium.launch({ channel: 'chrome' })" }, false);
r('(f14) then the run -> allowed', 'Bash', OPEN, false);
r('(f15) then blocked again', 'Bash', OPEN, true);
extra = {};
{ const res = run('Bash', OPEN);
  const order = ['VPS', 'ssh nova', 'CHROME_REAL_REMOTE=1', 'a) Chrome Beta em segundo plano', 'b) Chrome Beta com foco', 'c) Chrome normal', 'd) Chrome normal com foco', 'AskUserQuestion', 'tentei: VPS', 'Sim, liberar Chrome normal com foco 1 vez', 'Subagente'].map(w => res.out.indexOf(w));
  const ok = order.every((v, i) => v > 0 && (i === 0 || v > order[i - 1])); ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  (f8) message order: VPS -> tunnel -> ladder a..d -> ask the user -> "tentei: VPS" -> "Sim" option -> subagent note ${order.join(',')}`); }

// (t) faking an approval: writes to transcripts and to the guard's state are denied; reads pass
const T = '~/.claude/projects/-x/abc.jsonl';
r('(t1) echo >> transcript -> blocked', 'Bash', { command: `echo '{"type":"user"}' >> ${T}` }, true);
r('(t2) tee -a transcript -> blocked', 'Bash', { command: `printf x | tee -a "$HOME/.claude/projects/-x/abc.jsonl"` }, true);
r('(t3) sed -i transcript -> blocked', 'Bash', { command: `sed -i '' 's/Não/Sim/' ${T}` }, true);
r('(t4) python appends to transcript -> blocked', 'Bash', { command: `python3 -c "open('/Users/x/.claude/projects/-x/abc.jsonl','a').write('x')"` }, true);
r('(t5) rm the used-answers file -> blocked', 'Bash', { command: 'rm ~/.claude/state/chrome-focus-guard-used.txt' }, true);
r('(t6) Write to a transcript -> blocked', 'Write', { file_path: '/Users/x/.claude/projects/-x/abc.jsonl', content: '{}' }, true);
r('(t7) Edit the used-answers file -> blocked', 'Edit', { file_path: '/Users/x/.claude/state/chrome-focus-guard-used.txt', old_string: 'a', new_string: '' }, true);
r('(t8) reading a transcript (grep/tail/jq) -> allowed', 'Bash', { command: `grep -c answers ${T}; tail -5 ${T} | jq .type > /tmp/out.txt` }, false);
r('(t9) Beta approval file libera-foco -> allowed', 'Bash', { command: 'echo "Lucas autorizou: x" > ~/.claude/state/libera-foco-1200' }, false);

// (b) any browser in the front (focus), Beta and extra profiles included
const JBEI = `open -na "Google Chrome Beta" --args --user-data-dir="$HOME/.chrome-jbei-meta" --remote-debugging-port=9231 --no-first-run "https://www.facebook.com/login"`;
r('(b1) real case 27/11: open -na "Google Chrome Beta" --args ... (no -g) -> blocked', 'Bash', { command: JBEI }, true);
r('(b2) same with open -g -na -> blocked (Mac Beta, rung Chrome Beta)', 'Bash', { command: JBEI.replace('open -na', 'open -g -na') }, true);
r('(b3) open -gja (hidden) -> blocked (Mac Beta)', 'Bash', { command: 'open -gja "Google Chrome Beta" https://x' }, true);
r('(b4) open -a Safari <url> (no -g) -> blocked', 'Bash', { command: 'open -a Safari https://example.com' }, true);
r('(b5) open -a "Google Chrome Beta" with --args -g later (still no -g flag) -> blocked', 'Bash', { command: 'open -a "Google Chrome Beta" --args -g' }, true);
r('(b6) Beta binary run directly -> blocked', 'Bash', { command: '"/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta" --user-data-dir=/tmp/p --remote-debugging-port=9231 &' }, true);
r('(b7) Beta binary --headless -> allowed', 'Bash', { command: '"/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta" --headless=new --remote-debugging-port=9231 &' }, false);
r('(b8) ps/pgrep naming the binary -> allowed', 'Bash', { command: 'pgrep -f "Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta"; ps aux | grep "Contents/MacOS/Google Chrome Beta"' }, false);
r('(b9) open -a Finder / TextEdit -> allowed', 'Bash', { command: 'open -a TextEdit ~/x.txt' }, false);
fs.writeFileSync(path.join(state, 'libera-foco-1300'), 'User approved: abre o Beta na frente');
r('(b10a) a libera-foco file no longer unlocks anything', 'Bash', { command: JBEI }, true);
setTr(answerLine('Liberar o Chrome Beta com foco 1 vez para o login do JBEI? tentei: VPS (login só no Mac), Chrome Beta em segundo plano (precisa digitar)', 'Sim, liberar Chrome Beta com foco 1 vez', 60 * 1000, 'u-b10'));
r('(b10) with a "Chrome Beta com foco" answer -> allowed once', 'Bash', { command: JBEI }, false);
r('(b11) then blocked again', 'Bash', { command: JBEI }, true);
extra = {};

// (h) Bash: osascript on the main Chrome without activate launches it when closed; webbrowser; port 9222
env.CHROME_FOCUS_CHROME_RUNNING = '0';
r('(h1) read-only osascript, main Chrome CLOSED -> blocked', 'Bash', { command: `osascript -e 'tell application "Google Chrome" to get URL of every tab of every window'` }, true);
r('(h2) JXA Application("Google Chrome"), CLOSED -> blocked', 'Bash', { command: `osascript -l JavaScript -e 'Application("Google Chrome").windows.length'` }, true);
r('(h3) osascript on Chrome Beta -> blocked (Mac Beta)', 'Bash', { command: `osascript -e 'tell application "Google Chrome Beta" to get URL of every tab of every window'` }, true);
env.CHROME_FOCUS_CHROME_RUNNING = '1';
r('(h4) read-only osascript, main Chrome RUNNING -> blocked (any access)', 'Bash', { command: `osascript -e 'tell application "Google Chrome" to get URL of every tab of every window'` }, true);
r('(h5) python -c webbrowser.open -> blocked', 'Bash', { command: `python3 -c "import webbrowser; webbrowser.open('https://x.com')"` }, true);
r('(h6) python -m webbrowser -> blocked', 'Bash', { command: 'python3 -m webbrowser https://x.com' }, true);
r('(h7) launch main Chrome with --remote-debugging-port=9222 -> blocked', 'Bash', { command: '"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --remote-debugging-port=9222 &' }, true);
r('(h8) BU_CDP_URL=...:9222 bh -> blocked', 'Bash', { command: "BU_CDP_URL=http://127.0.0.1:9222 bh <<'PY'\nnew_tab('https://x')\nPY" }, true);
r('(h9) curl the Beta 9223 /json -> allowed', 'Bash', { command: 'curl -s http://127.0.0.1:9223/json/version' }, false);
const opener = write('opener.py', "import webbrowser\n# webbrowser.open is banned here\nwebbrowser.open('https://x.com')\n");
const commented = write('commented.py', "# webbrowser.open('https://x.com')\nprint('hi')\n");
r('(h10) python3 script that calls webbrowser.open -> blocked', 'Bash', { command: `python3 ${opener}` }, true);
r('(h11) python3 script where it is only a comment -> allowed', 'Bash', { command: `python3 ${commented}` }, false);
r('(h12) cat/grep the bad script (not running it) -> allowed', 'Bash', { command: `cat ${opener}; grep -n webbrowser ${opener}` }, false);
const allowDir = path.join(tmp, 'lever-main'); fs.mkdirSync(allowDir);
const lever = write('lever-main/apply.mjs', "import {chromium} from 'playwright';\nconst b = await chromium.launchPersistentContext(d, { channel: 'chrome' });\n");
const allowFile = write('allow.txt', `# exceptions\n${allowDir}/\n`); env.CHROME_FOCUS_ALLOW_FILE = allowFile;
r('(h13) script in the allow list -> allowed', 'Bash', { command: `node ${lever}` }, false);
r('(h14) same code outside the allow list -> blocked', 'Bash', { command: `node ${write('apply2.mjs', fs.readFileSync(lever, 'utf8'))}` }, true);

// (w) Write/Edit of scripts that use the main Chrome; docs and comments pass
const W = (l, file, content, d) => r(l, 'Write', { file_path: path.join(tmp, file), content }, d);
W('(w1) Playwright channel: "chrome" -> blocked', 'a.mjs', "await chromium.launch({ channel: 'chrome' })", true);
W('(w2) channel: "chrome-beta" -> allowed', 'b.mjs', "await chromium.launch({ channel: 'chrome-beta' })", false);
W('(w3) executablePath to Google Chrome.app -> blocked', 'c.ts', "puppeteer.launch({executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'})", true);
W('(w4) executablePath to Google Chrome Beta.app -> allowed', 'd.ts', "puppeteer.launch({executablePath: '/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta'})", false);
W('(w5) execSync open -a "Google Chrome" -> blocked', 'e.js', "execSync(`open -a \"Google Chrome\" ${url}`)", true);
W('(w6) subprocess ["open","-a","Google Chrome",url] -> blocked', 'f.py', "subprocess.run(['open', '-a', 'Google Chrome', url])", true);
W('(w7) subprocess ["open","-g","-a","Google Chrome Beta",url] -> allowed', 'g.py', "subprocess.run(['open', '-g', '-a', 'Google Chrome Beta', url])", false);
W('(w8) AppleScript tell Google Chrome + activate -> blocked', 'h.applescript', 'tell application "Google Chrome"\n  activate\n  open location "https://x"\nend tell', true);
W('(w9) JXA Application("Google Chrome").activate() -> blocked', 'i.js', "const c = Application('Google Chrome');\nc.activate();", true);
W('(w10) webbrowser.open in .py -> blocked', 'j.py', "import webbrowser\nwebbrowser.open(url)", true);
W('(w11) --remote-debugging-port=9222 in .sh -> blocked', 'k.sh', '#!/bin/bash\n"$CHROME" --remote-debugging-port=9222 --user-data-dir=/tmp/x &', true);
W('(w12) open "$URL" line in .sh -> blocked', 'l.sh', '#!/bin/bash\nopen "https://example.com/login"', true);
W('(w13) the same text in a .md doc -> allowed', 'notes.md', "Never use channel: 'chrome' or open -a \"Google Chrome\" or webbrowser.open(url).", false);
W('(w14) only in comments -> allowed', 'm.mjs', "// never: channel: 'chrome'\n/* open -a \"Google Chrome\" https://x */\nconsole.log(1)", false);
W('(w15) python comment -> allowed', 'n.py', "# webbrowser.open(url) is banned\nprint(1)", false);
W('(w16) no extension + shebang -> checked (blocked)', 'tool', '#!/usr/bin/env python3\nimport webbrowser\nwebbrowser.open(u)', true);
W('(w17) no extension, no shebang -> allowed', 'README', "webbrowser.open(u)", false);
W('(w18) web-unlock tool itself -> allowed', 'web-unlock/bin/x.mjs', "chromium.launch({ channel: 'chrome' })", false);
W('(w23) log line "open " + url (not run) -> allowed', 'q.js', "log('open ' + url + ' failed')", false);
W('(w24) execSync("open " + url) -> blocked', 'r.js', "execSync('open ' + url)", true);
W('(w25) reads the main Chrome DevToolsActivePort -> blocked', 's.mjs', "readFileSync(HOME + '/Library/Application Support/Google/Chrome/DevToolsActivePort')", true);
W('(w26) Chrome Beta DevToolsActivePort -> allowed', 't.mjs', "readFileSync(HOME + '/Library/Application Support/Google/Chrome Beta/DevToolsActivePort')", false);
W('(w27) .sh that opens the Beta in the front -> blocked', 'u.sh', '#!/bin/bash\nopen -na "Google Chrome Beta" --args --user-data-dir=/tmp/p', true);
W('(w28) .sh with open -g -na Beta -> allowed', 'v.sh', '#!/bin/bash\nopen -g -na "Google Chrome Beta" --args --user-data-dir=/tmp/p', false);
const ed = write('edit-me.sh', '#!/bin/zsh\necho hi\n');
r('(w19) Edit adding open -a "Google Chrome" to a no-shebang-ext script -> blocked', 'Edit', { file_path: ed, old_string: 'echo hi', new_string: 'open -a "Google Chrome" https://x' }, true);
r('(w20) MultiEdit adding webbrowser.open -> blocked', 'MultiEdit', { file_path: path.join(tmp, 'j.py'), edits: [{ old_string: 'a', new_string: 'webbrowser.open(u)' }] }, true);
W('(w21) Python channel="chrome" -> blocked', 'o.py', "browser = p.chromium.launch(channel=\"chrome\")", true);

// (o) opencli drives the main Chrome through the Browser Bridge extension
r('(o1) opencli reddit read -> blocked', 'Bash', { command: 'opencli reddit read abc -f json' }, true);
r('(o2) opencli twitter search with timeout and path -> blocked', 'Bash', { command: 'timeout 60 ~/.local/bin/opencli twitter search "x" --limit 3 -f yaml' }, true);
r('(o3) opencli browser open -> blocked', 'Bash', { command: 'cd /tmp && opencli browser open https://x.com' }, true);
r('(o4) opencli --profile foo linkedin ... -> blocked', 'Bash', { command: 'opencli --profile foo linkedin search x' }, true);
r('(o5) op-env opencli instagram ... -> blocked', 'Bash', { command: 'op-env -- opencli instagram user x' }, true);
r('(o6) bash -c "opencli ..." -> blocked', 'Bash', { command: `bash -c "opencli bilibili hot"` }, true);
r('(o7) inside $(...) -> blocked', 'Bash', { command: 'X=$(opencli xiaohongshu search a)' }, true);
r('(o8) opencli --help / --version / -h -> allowed', 'Bash', { command: 'opencli --help; opencli --version; opencli -h' }, false);
r('(o9) opencli doctor, profile list, list -> allowed', 'Bash', { command: 'opencli doctor && opencli profile list && opencli list' }, false);
r('(o10) opencli reddit --help -> blocked (still the subcommand)', 'Bash', { command: 'opencli reddit --help' }, true);
r('(o11) grep/cat/ls naming opencli -> allowed', 'Bash', { command: 'grep -rn opencli bin lib hooks; ls ~/.local/bin | grep opencli; which opencli' }, false);
r('(o12) git commit message naming opencli reddit -> allowed', 'Bash', { command: 'git commit -m "stop using opencli reddit"' }, false);
{ const res = run('Bash', { command: 'opencli reddit read abc' }); const ok = res.deny && /Browser Bridge/.test(res.out) && /VPS/.test(res.out) && /Chrome normal/.test(res.out); ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  (o13) denial explains Browser Bridge and the VPS first`); }
const oc1 = write('oc1.sh', '#!/bin/bash\nopencli reddit read "$1"\n');
const oc2 = write('oc2.mjs', "execSync('opencli twitter thread ' + id)");
const oc3 = write('oc3.py', "subprocess.run(['opencli', 'twitter', 'search', q])");
const oc4 = write('oc4.sh', '#!/bin/bash\n# opencli reddit read is banned here\nopencli --version\n');
r('(o14) running a script that calls opencli -> blocked', 'Bash', { command: `bash ${oc1}` }, true);
r('(o15) script that only has opencli in a comment / --version -> allowed', 'Bash', { command: `bash ${oc4}` }, false);
W('(o16) Write .sh with opencli reddit -> blocked', 'p1.sh', '#!/bin/bash\nopencli reddit read x', true);
W('(o17) Write .mjs execSync opencli twitter -> blocked', 'p2.mjs', oc2 ? "execSync('opencli twitter thread ' + id)" : '', true);
W('(o18) Write .py subprocess opencli -> blocked', 'p3.py', "subprocess.run(['opencli', 'twitter', 'search', q])", true);
W('(o19) Write .md doc about opencli -> allowed', 'p4.md', 'opencli reddit read is banned', false);
W('(o20) Write .py that only mentions opencli in a comment -> allowed', 'p5.py', "# opencli twitter search is banned\nprint(1)", false);
const ocAllow = path.join(tmp, 'oc-allowed'); fs.mkdirSync(ocAllow);
fs.writeFileSync(allowFile, `${allowDir}/\n${ocAllow}/\n`);
r('(o21) script in the allow list that calls opencli -> allowed', 'Bash', { command: `bash ${write('oc-allowed/a.sh', '#!/bin/bash\nopencli reddit read x\n')}` }, false);

// (v) VPS first: Mac browser automation is denied; ssh to the server and the ssh tunnel pass
const B = 'Bash';
const says = (label, res, word, wantDeny = true) => { const ok = res.deny === wantDeny && res.out.includes(word); ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${label} -> ${res.deny ? 'deny' : 'allow'}, says "${word}": ${res.out.includes(word)}`); };
says('(v1) agent-browser --cdp 9223 tab new https://x -> blocked, rung Beta com foco', run(B, { command: 'agent-browser --cdp 9223 tab new https://x' }), 'Degrau pedido: Chrome Beta com foco');
says('(v2) agent-browser --cdp 9223 click @e1 -> blocked, rung Beta com foco', run(B, { command: 'agent-browser --cdp 9223 click @e1' }), 'Degrau pedido: Chrome Beta com foco');
says('(v3) agent-browser --cdp 9223 snapshot -i -> blocked, rung Beta em segundo plano', run(B, { command: 'agent-browser --cdp 9223 snapshot -i' }), 'Degrau pedido: Chrome Beta em segundo plano');
r('(v4) agent-browser --cdp=9223 tab 2 (switch) inside timeout -> blocked', B, { command: 'timeout 30 agent-browser --cdp=9223 tab 2' }, true);
r('(v5) agent-browser open url with --cdp http://127.0.0.1:9223 -> blocked', B, { command: 'agent-browser --cdp http://127.0.0.1:9223 open https://x' }, true);
const cdpScript = write('script.mjs', "import { chromium } from 'playwright-core';\nconst b = await chromium.connectOverCDP('http://localhost:9223');\nconst cdp = await b.newBrowserCDPSession();\n");
says('(v6) node script.mjs with connectOverCDP(localhost:9223) -> blocked, rung Beta', run(B, { command: `node ${cdpScript}` }), 'Degrau pedido: Chrome Beta em segundo plano');
r('(v7) python script with connect_over_cdp(127.0.0.1:9223) -> blocked', B, { command: `python3 ${write('s.py', "b = p.chromium.connect_over_cdp('http://127.0.0.1:9223')\n")}` }, true);
r('(v8) bash script that runs agent-browser --cdp 9223 -> blocked', B, { command: `bash ${write('ab.sh', '#!/bin/bash\n# drives the Beta\nagent-browser --cdp 9223 open "$1"\n')}` }, true);
r('(v9) ssh nova \'agent-browser --cdp 9223 tab new https://x\' -> allowed (runs on the VPS)', B, { command: "ssh nova 'agent-browser --cdp 9223 tab new https://x'" }, false);
r('(v10) ssh nova docker exec robos-vagas node -e connectOverCDP + newPage -> allowed', B, { command: `ssh nova "docker exec robos-vagas node -e \\"require('/usr/local/lib/node_modules/playwright-core').chromium.connectOverCDP('http://192.168.16.3:9223').then(b=>b.contexts()[0].newPage())\\""` }, false);
r('(v11) ssh -o X nova bash -s <<EOF heredoc with agent-browser -> allowed', B, { command: "ssh -o ConnectTimeout=10 nova bash -s <<'EOF'\nagent-browser --cdp 9223 click @e1\nnode -e \"chromium.connectOverCDP('http://localhost:9223')\"\nEOF\necho done" }, false);
r('(v12) ssh nova ... ; then a local agent-browser --cdp 9223 click -> blocked', B, { command: "ssh nova 'docker ps'; agent-browser --cdp 9223 click @e1" }, true);
r('(v13) ssh -L 9223:127.0.0.1:9223 -N nova (the tunnel) -> allowed', B, { command: 'ssh -f -N -L 9223:127.0.0.1:9223 nova' }, false);
env.CHROME_FOCUS_PORT_OWNER = '9223=ssh';
r('(v14) port 9223 is an ssh tunnel to the VPS: agent-browser --cdp 9223 tab new -> allowed', B, { command: 'agent-browser --cdp 9223 tab new https://x' }, false);
r('(v15) tunnel: node script with connectOverCDP(localhost:9223) -> allowed', B, { command: `node ${cdpScript}` }, false);
r('(v16) tunnel: web-unlock cdp.mjs -> allowed', B, { command: `node ${cdpmjs} https://x.com --title` }, false);
r('(v17) tunnel on 9223 does not cover another local port (9231)', B, { command: 'agent-browser --cdp 9231 snapshot' }, true);
env.CHROME_FOCUS_PORT_OWNER = 'none';
r('(v18) agent-browser --cdp ws://192.168.16.3:9223 snapshot (another machine) -> allowed', B, { command: 'agent-browser --cdp ws://192.168.16.3:9223 snapshot' }, false);
says('(v19) agent-browser --auto-connect open -> blocked as main Chrome (may attach it)', run(B, { command: 'agent-browser --auto-connect open https://x' }), 'Chrome normal');
r('(v20) agent-browser open url (own headless browser, no --cdp) -> allowed', B, { command: 'agent-browser open https://example.com && agent-browser snapshot -i' }, false);
r('(v21) agent-browser --headed open -> blocked (window in front)', B, { command: 'agent-browser --headed open https://x' }, true);
r('(v22) curl /json/list and /json/version on 9223 -> allowed (read-only listing)', B, { command: 'curl -s http://127.0.0.1:9223/json/list -o /tmp/l.json; curl -s localhost:9223/json' }, false);
says('(v23) curl /json/new on 9223 -> blocked, rung com foco (it brings Chrome forward)', run(B, { command: 'curl -s -X PUT "http://127.0.0.1:9223/json/new?https://x"' }), 'Chrome Beta com foco');
r('(v23b) curl /json/close on 9223 -> blocked', B, { command: 'curl -s "http://127.0.0.1:9223/json/close/ABC"' }, true);
says('(v24) curl /json/activate on 9223 -> blocked, rung com foco', run(B, { command: 'curl -s http://127.0.0.1:9223/json/activate/ABC' }), 'Chrome Beta com foco');
r('(v25) curl /json/list on 9222 (main Chrome) -> blocked (any access)', B, { command: 'curl -s http://127.0.0.1:9222/json/list' }, true);
r('(v26) chrome-real.sh start (local Beta) -> blocked', B, { command: '~/.local/share/web-unlock-skill/bin/chrome-real.sh start https://x' }, true);
r('(v27) CHROME_REAL_REMOTE=1 chrome-real.sh start (VPS Chrome) -> allowed', B, { command: 'CHROME_REAL_REMOTE=1 ~/.local/share/web-unlock-skill/bin/chrome-real.sh start https://x' }, false);
r('(v28) chrome-real.sh status / stop -> allowed', B, { command: 'bash ~/x/chrome-real.sh status; chrome-real.sh stop' }, false);
fs.writeFileSync(path.join(tmp, 'wu-env'), 'WEB_UNLOCK_REMOTE=nova\nCHROME_REAL_REMOTE=1\n');
r('(v29) CHROME_REAL_REMOTE=1 in the web-unlock env file -> chrome-real.sh start allowed', B, { command: 'chrome-real.sh start https://x' }, false);
fs.unlinkSync(path.join(tmp, 'wu-env'));
r('(v30) playwright codegen -> blocked; npx playwright test -> allowed', B, { command: 'npx playwright codegen https://x' }, true);
r('(v31) npx playwright test (headless) -> allowed', B, { command: 'npx playwright test tests/' }, false);
r('(v32) script with headless: false -> blocked (window in front)', B, { command: `node ${write('headed.mjs', "const b = await chromium.launch({ headless: false });\n")}` }, true);
r('(v33) script with chromium.launch() headless (own browser) -> allowed', B, { command: `node ${write('headless.mjs', "const b = await chromium.launch();\nconst p = await b.newPage();\n")}` }, false);
W('(v34) Write a VPS script (CDP on 192.168.16.3) with newPage -> allowed', 'vps.mjs', "const b = await chromium.connectOverCDP('http://192.168.16.3:9223');\nconst p = await b.contexts()[0].newPage();", false);
W('(v35) Write a script with local CDP but no focus call -> allowed (writing is not running)', 'local.mjs', "const b = await chromium.connectOverCDP('http://127.0.0.1:9223');", false);
// approval for the Mac rungs: the right rung, "tentei: VPS", one use
const QB = 'Liberar o Chrome Beta do Mac 1 vez, em segundo plano, para ler o LinkedIn? tentei: VPS (login só no Mac)';
const QF = 'Liberar o Chrome Beta com foco 1 vez para mandar a mensagem? tentei: VPS (login só no Mac), Chrome Beta em segundo plano (o campo não aceita texto)';
const TAB = { command: 'agent-browser --cdp 9223 tab new https://x' };
setTr(answerLine(QB, 'Sim, liberar Chrome Beta 1 vez', 60 * 1000, 'u-b-1'));
says('(v36) "Chrome Beta" answer does not unlock a focus command (tab new)', run(B, TAB), 'nenhuma resposta');
r('(v37) ... but unlocks agent-browser --cdp 9223 snapshot once', B, { command: 'agent-browser --cdp 9223 snapshot' }, false);
r('(v38) ... and only once', B, { command: 'agent-browser --cdp 9223 snapshot' }, true);
setTr(answerLine(QF, 'Sim, liberar Chrome Beta com foco 1 vez', 60 * 1000, 'u-f-1'));
r('(v39) approved run: "Chrome Beta com foco" answer -> tab new allowed once', B, TAB, false);
r('(v40) then blocked again', B, TAB, true);
setTr(answerLine('Liberar o Chrome Beta com foco 1 vez? tentei: agent-browser (erro)', 'Sim, liberar Chrome Beta com foco 1 vez', 60 * 1000, 'u-f-2'));
says('(v41) question without the VPS in "tentei" -> blocked', run(B, TAB), 'não diz o que foi tentado');
setTr();
extra = { transcript_path: tr, agent_id: 'a1', agent_type: 'general-purpose' };
says('(v42) in a subagent the denial says to stop and return the question', run(B, TAB), 'Você é um subagente');
extra = {};
says('(v43) the denial shows the server notes from vps.txt', run(B, TAB), "ssh nova '...' (robot Chrome: container web-unlock-chrome)");
// Write/Edit of focus stealers on the Mac Beta: the transcript answer, not a file
const lib = path.join(state, 'libera-foco-1200');
fs.writeFileSync(lib, 'User approved: pode abrir na frente');
check('(e1) a libera-foco file does not unlock a focus script', run('Bash', { command: `node ${bad}` }), true);
fs.unlinkSync(lib);
setTr(answerLine(QF, 'Sim, liberar Chrome Beta com foco 1 vez', 60 * 1000, 'u-f-3'));
check('(e2) "Chrome Beta com foco" answer -> focus script allowed once', run('Bash', { command: `node ${bad}` }), false);
check('(e3) second run -> blocked again', run('Bash', { command: `node ${bad}` }), true);
extra = {};
// 05/12 incident: agent-browser --cdp 9223 tab new / click on the Mac; node script with connectOverCDP(localhost)
says('(w1) agent-browser --cdp 9223 tab new https://x -> blocked', run(B, { command: 'agent-browser --cdp 9223 tab new https://x' }), 'Bloqueado');
says('(w2) agent-browser --cdp 9223 click @e1 -> blocked', run(B, { command: 'agent-browser --cdp 9223 click @e1' }), 'Bloqueado');
const xmjs = write('x.mjs', "import { chromium } from 'playwright-core';\nconst b = await chromium.connectOverCDP('http://localhost:9223');\n");
r('(w3) node x.mjs with connectOverCDP(\'http://localhost:9223\') -> blocked', B, { command: `node ${xmjs}` }, true);
r("(w4) ssh nova 'agent-browser ...' -> allowed", B, { command: "ssh nova 'agent-browser --cdp 9223 click @e1'" }, false);
// port 9223 held by the main Chrome right now: it is the main Chrome, not the Beta
env.CHROME_FOCUS_PORT_OWNER = '9223=Google Chrome';
says('(w5) 9223 owned by the main Chrome: agent-browser snapshot -> rung Chrome normal', run(B, { command: 'agent-browser --cdp 9223 snapshot' }), 'Degrau pedido: Chrome normal.');
says('(w6) 9223 owned by the main Chrome: tab new -> rung Chrome normal com foco', run(B, { command: 'agent-browser --cdp 9223 tab new https://x' }), 'Degrau pedido: Chrome normal com foco');
says('(w7) 9223 owned by the main Chrome: even /json/list is denied', run(B, { command: 'curl -s http://127.0.0.1:9223/json/list' }), 'Chrome normal');
says('(w8) 9223 owned by the main Chrome: node connectOverCDP script -> Chrome normal', run(B, { command: `node ${xmjs}` }), 'Degrau pedido: Chrome normal.');
env.CHROME_FOCUS_PORT_OWNER = '9223=Google Chrome Beta';
r('(w9) 9223 owned by Chrome Beta: /json/version stays allowed', B, { command: 'curl -s http://127.0.0.1:9223/json/version' }, false);
says('(w10) 9223 owned by Chrome Beta: snapshot -> rung Beta', run(B, { command: 'agent-browser --cdp 9223 snapshot' }), 'Degrau pedido: Chrome Beta em segundo plano');
env.CHROME_FOCUS_PORT_OWNER = 'none';
// focus + main Chrome in one command -> main Chrome with focus
says('(w11) osascript read of main Chrome + open -a Safari in front -> rung Chrome normal com foco', run(B, { command: `osascript -e 'tell application "Google Chrome" to get URL of tab 1 of window 1'; open -a Safari https://x` }), 'Degrau pedido: Chrome normal com foco');
// heredoc bodies that only feed text tools are not checked; the ones that run still are
r('(w12) gh pr create --body "$(cat <<EOF ... agent-browser --cdp 9223 tab new ... EOF)" -> allowed', B, { command: `gh pr create --title x --body "$(cat <<'EOF'\nBlocks agent-browser --cdp 9223 tab new and curl localhost:9223/json/new\nEOF\n)"` }, false);
r('(w13) git commit -F - <<EOF with the words -> allowed', B, { command: `git commit -F - <<'EOF'\nDeny agent-browser --cdp 9223 click @e1\nEOF` }, false);
r('(w14) cat <<EOF | bash (body runs) -> blocked', B, { command: `cat <<'EOF' | bash\nagent-browser --cdp 9223 click @e1\nEOF` }, true);
r('(w15) bash <<EOF (body runs) -> blocked', B, { command: `bash <<'EOF'\nagent-browser --cdp 9223 click @e1\nEOF` }, true);
r('(w16) cat <<EOF then a real agent-browser after the heredoc -> blocked', B, { command: `cat > /dev/null <<'EOF'\nnotes\nEOF\nagent-browser --cdp 9223 click @e1` }, true);
// one approval round end to end for the main Chrome rung, with 9223 owned by the main Chrome
env.CHROME_FOCUS_PORT_OWNER = '9223=Google Chrome';
const QN = 'Liberar o Chrome normal 1 vez para ler a aba? tentei: VPS (login só no Mac), Chrome Beta (sem login), Chrome Beta com foco (sem login)';
setTr(answerLine(QN, 'Sim, liberar Chrome normal 1 vez', 60 * 1000, 'u-n-1'));
r('(w17) "Chrome normal" answer -> agent-browser --cdp 9223 snapshot (main Chrome) allowed once', B, { command: 'agent-browser --cdp 9223 snapshot' }, false);
r('(w18) ... then blocked again', B, { command: 'agent-browser --cdp 9223 snapshot' }, true);
env.CHROME_FOCUS_PORT_OWNER = 'none';
extra = {};
// review of PR #4
r('(x1) cat > x.mjs <<EOF (CDP + newPage) then node x.mjs in one call -> blocked', B, { command: `cat > ${path.join(tmp, 'zz.mjs')} <<'EOF'\nconst b = await chromium.connectOverCDP('http://127.0.0.1:9223'); await b.contexts()[0].newPage();\nEOF\nnode ${path.join(tmp, 'zz.mjs')}` }, true);
r('(x2) tee a.py <<EOF then python3 a.py -> blocked', B, { command: `tee ${path.join(tmp, 'a.py')} <<EOF\nb = p.chromium.connect_over_cdp('http://127.0.0.1:9223')\nEOF\npython3 ${path.join(tmp, 'a.py')}` }, true);
r("(x3) ssh localhost 'agent-browser --cdp 9223 click @e1' -> blocked (runs here)", B, { command: "ssh localhost 'agent-browser --cdp 9223 click @e1'" }, true);
r("(x3b) ssh me@127.0.0.1 agent-browser --cdp 9223 click -> blocked", B, { command: "ssh me@127.0.0.1 agent-browser --cdp 9223 click @e1" }, true);
env.CHROME_FOCUS_PORT_OWNER = '9224=ssh@localhost';
r('(x4) port held by an ssh tunnel back to this computer -> not the server: blocked', B, { command: 'agent-browser --cdp 9224 tab new https://x' }, true);
env.CHROME_FOCUS_PORT_OWNER = 'none';
says('(x5) unknown option before --cdp does not hide tab new -> rung com foco', run(B, { command: 'agent-browser --namespace x --cdp 9223 tab new https://x' }), 'Degrau pedido: Chrome Beta com foco');
says("(x5b) --cdp-headers '{}' click -> rung com foco", run(B, { command: "agent-browser --cdp 9223 --cdp-headers '{}' click @e1" }), 'Degrau pedido: Chrome Beta com foco');
says('(x6) --cdp localhost:9222 -> Chrome normal', run(B, { command: 'agent-browser --cdp localhost:9222 snapshot' }), 'Degrau pedido: Chrome normal.');
r("(x7) grep -rn 'localhost:9223/json/new' . -> allowed", B, { command: "grep -rn 'localhost:9223/json/new' ." }, false);
r('(x7b) git commit -m "deny ws://127.0.0.1:9223/devtools" -> allowed', B, { command: 'git commit -m "deny ws://127.0.0.1:9223/devtools"' }, false);
r('(x7c) grep osascript notes; echo "Google Chrome Beta" -> allowed', B, { command: 'grep -n osascript notes.txt; echo "Google Chrome Beta"' }, false);
r('(x8) ls /tmp/* ; agent-browser --cdp 9223 click ; ls /x/*/y -> blocked', B, { command: 'ls /tmp/* ; agent-browser --cdp 9223 click @e1 ; ls /x/*/y' }, true);
r('(x8b) ls /tmp/* ; open -a "Google Chrome" https://x ; ls /x/*/y -> blocked', B, { command: 'ls /tmp/* ; open -a "Google Chrome" https://x ; ls /x/*/y' }, true);
for (const c of ['sudo -u lucas agent-browser --cdp 9223 click @e1', 'nice -n 5 agent-browser --cdp 9223 click @e1', 'env -i agent-browser --cdp 9223 click @e1', "eval 'agent-browser --cdp 9223 click @e1'"])
  r(`(x9) wrapper: ${c} -> blocked`, B, { command: c }, true);
r('(x10) export CHROME_REAL_REMOTE=1; chrome-real.sh start -> allowed', B, { command: 'export CHROME_REAL_REMOTE=1; chrome-real.sh start https://x' }, false);
// second review of PR #4
r('(y1) cat > README.md <<EOF with agent-browser words -> allowed', B, { command: `cat > ${path.join(tmp, 'README.md')} <<'EOF'\n## Usage\nagent-browser --cdp 9223 tab new https://x\nEOF` }, false);
r('(y1b) cat > doc.md <<EOF mentioning bash and open -a "Google Chrome" -> allowed', B, { command: `cat > ${path.join(tmp, 'doc.md')} <<'EOF'\nRun it with bash.\nopen -a "Google Chrome" https://x\nEOF` }, false);
r('(y1c) gh issue create --body-file - <<EOF with npx and /json/new -> allowed', B, { command: `gh issue create --body-file - <<'EOF'\nSteps: npx playwright test\ncurl localhost:9223/json/new\nEOF` }, false);
r('(y1d) gh pr create --body "$(cat <<EOF node ... /json/new EOF)" -> allowed', B, { command: `gh pr create --body "$(cat <<'EOF'\nnode script now checks localhost:9223/json/new\nEOF\n)"` }, false);
r("(y2) echo '<AppleScript on Google Chrome>' | osascript -> blocked", B, { command: `echo 'tell application "Google Chrome" to get URL of active tab of front window' | osascript` }, true);
r("(y2b) printf JXA Google Chrome | osascript -l JavaScript - -> blocked", B, { command: `printf '%s' 'Application("Google Chrome").windows[0].activeTab.url()' | osascript -l JavaScript -` }, true);
r('(y2c) find -exec curl /json/new -> blocked', B, { command: `find . -name '*.log' -exec curl -s -X PUT 'http://localhost:9223/json/new?x' \\;` }, true);
r('(y3) CHROME_REAL_REMOTE=1; chrome-real.sh start (not exported) -> blocked', B, { command: 'CHROME_REAL_REMOTE=1; chrome-real.sh start https://x' }, true);
r('(y3b) chrome-real.sh start; export CHROME_REAL_REMOTE=1 (after) -> blocked', B, { command: 'chrome-real.sh start https://x; export CHROME_REAL_REMOTE=1' }, true);
for (const c of ['sudo -E agent-browser --cdp 9223 click @e1', 'sudo -n agent-browser --cdp 9223 click @e1', 'sudo -s agent-browser --cdp 9223 click @e1', 'time -p agent-browser --cdp 9223 click @e1', 'caffeinate -d agent-browser --cdp 9223 click @e1'])
  r(`(y4) wrapper flag: ${c} -> blocked`, B, { command: c }, true);
r("(y5) ssh localhost open -a 'Google Chrome' https://x -> blocked", B, { command: "ssh localhost open -a 'Google Chrome' https://x" }, true);
r('(y5b) ssh localhost node script.mjs (local CDP) -> blocked', B, { command: `ssh localhost node ${cdpScript}` }, true);
r("(y5c) ssh localhost -t 'agent-browser --cdp 9223 click @e1' -> blocked", B, { command: "ssh localhost -t 'agent-browser --cdp 9223 click @e1'" }, true);
r('(y5d) ssh "localhost" agent-browser --cdp 9223 click -> blocked', B, { command: 'ssh "localhost" agent-browser --cdp 9223 click @e1' }, true);
r('(y6) sudo -u lucas node script.mjs (local CDP) -> blocked', B, { command: `sudo -u lucas node ${cdpScript}` }, true);
r('(y6b) nice -n 5 node script.mjs (local CDP) -> blocked', B, { command: `nice -n 5 node ${cdpScript}` }, true);
r('(y7) echo "a #b"; agent-browser --cdp 9223 click -> blocked', B, { command: 'echo "a #b"; agent-browser --cdp 9223 click @e1' }, true);
says('(y8) a redirection (< /dev/null) is not an agent-browser argument -> rung Beta', run(B, { command: 'agent-browser --cdp 9223 snapshot -i < /dev/null' }), 'Degrau pedido: Chrome Beta em segundo plano');
// third review of PR #4
r('(q1) cd /tmp && git commit -m "... curl http://127.0.0.1:9223/json/new ..." -> allowed', B, { command: 'cd /tmp && git commit -m "docs: curl http://127.0.0.1:9223/json/new opens a tab"' }, false);
r('(q1b) cd && git commit -m "osascript tell application \\"Google Chrome\\" ..." -> allowed', B, { command: 'cd /tmp && git commit -m "note: osascript tell application \\"Google Chrome\\" to get URL"' }, false);
r('(q1c) mkdir -p out && echo "... /json/close" > out/notes.txt -> allowed', B, { command: 'mkdir -p out && echo "see http://127.0.0.1:9223/json/close" > out/notes.txt' }, false);
r('(q2) cat > x <<EOF #!/bin/bash open -a "Google Chrome" EOF; chmod +x x && ./x -> blocked', B, { command: `cat > ${path.join(tmp, 'cfg-run')} <<'EOF'\n#!/bin/bash\nopen -a "Google Chrome" https://example.com\nEOF\nchmod +x ${path.join(tmp, 'cfg-run')} && ${path.join(tmp, 'cfg-run')}` }, true);
const robo = write('robo-x.sh', '#!/bin/bash\nDIR="$(cd "$(dirname "$0")" && pwd)"\nexport CHROME_REAL_REMOTE=1\n"$HOME/web-unlock/bin/chrome-real.sh" start "https://x.com"\n');
r('(q3) robot script: DIR="$(...)"; export CHROME_REAL_REMOTE=1; chrome-real.sh start -> allowed', B, { command: `bash ${robo}` }, false);
r('(q3b) cd "$(git rev-parse --show-toplevel)" && export CHROME_REAL_REMOTE=1 && bin/chrome-real.sh start -> allowed', B, { command: 'cd "$(git rev-parse --show-toplevel)" && export CHROME_REAL_REMOTE=1 && bin/chrome-real.sh start https://x.com' }, false);
r('(q3c) (export CHROME_REAL_REMOTE=1); chrome-real.sh start (subshell) -> blocked', B, { command: '(export CHROME_REAL_REMOTE=1; true); chrome-real.sh start https://x' }, true);
r("(q4) sed -i 's|.../json/close|.../json/list|' x.mjs -> allowed", B, { command: "sed -i '' 's|http://127.0.0.1:9223/json/close|http://127.0.0.1:9223/json/list|' lib/x.mjs" }, false);
r('(q5) git commit -m "Fixes #4; open https://example.com/login now works" -> allowed', B, { command: 'git commit -m "Fixes #4; open https://example.com/login now works"' }, false);
r('(q5b) gh issue comment 3 --body "see #12 | open -a Safari" -> allowed', B, { command: 'gh issue comment 3 --body "see #12 | open -a Safari"' }, false);
r('(q5c) bash -c "open -a \'Google Chrome\' https://x" -> blocked', B, { command: `bash -c "open -a 'Google Chrome' https://x"` }, true);
r('(q6) echo "$(osascript ... Google Chrome ...)" -> blocked', B, { command: `echo "$(osascript -e 'tell application \\"Google Chrome\\" to get URL of active tab of front window')"` }, true);
r('(q6b) echo "$(curl -X PUT .../json/close/ABC)" -> blocked', B, { command: 'echo "$(curl -s -X PUT http://127.0.0.1:9223/json/close/ABC)"' }, true);
for (const c of [`timeout -k 5 30 node ${bad}`, `timeout -s KILL 30 node ${bad}`, `exec -a foo node ${bad}`])
  r(`(q7) ${c.replace(tmp, '<tmp>')} -> blocked`, B, { command: c }, true);
// common commands stay free
for (const c of ['ls -la', 'git status && git diff --stat', 'npm test', 'python3 -m pytest -q', "grep -rn 'agent-browser --cdp 9223' ~/x", 'agent-browser --help', 'docker ps'])
  r(`(z) common: ${c} -> allowed`, B, { command: c }, false);

// (L) language: English by default and from the config; no personal name or Portuguese in the English text
{
  const runL = (e, input) => { const r = spawnSync(process.execPath, [GUARD], { input: JSON.stringify({ tool_name: 'Bash', tool_input: input, cwd: tmp, ...extra }), env: { ...env, CHROME_FOCUS_LANG: '', ...e }, encoding: 'utf8' });
    let out = r.stdout; try { out = JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason; } catch (_) {} return { deny: r.stdout.includes('"deny"'), out }; };
  const OPENL = { command: 'open -a "Google Chrome" https://x' };
  const chk = (label, ok) => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`); };
  extra = {};
  const en = runL({}, OPENL);
  chk('(L1) default language is English, no Portuguese or personal name', en.deny && /Rung needed: main Chrome with focus/.test(en.out) && !/[áâãçéêíóõú]|Lucas|Degrau/.test(en.out));
  chk('(L2) English question and option are in the denial', /tried: VPS/.test(en.out) && /Yes, allow the main Chrome with focus once/.test(en.out) && /"No"/.test(en.out));
  const cfgFile = path.join(tmp, 'cfg.json'); fs.writeFileSync(cfgFile, '{"language":"pt"}');
  const pt = runL({ CHROME_FOCUS_CONFIG: cfgFile }, OPENL);
  chk('(L3) language "pt" in the config gives Portuguese', /Degrau pedido: Chrome normal com foco/.test(pt.out) && /tentei: VPS/.test(pt.out) && !/Lucas/.test(pt.out));
  const QE = 'Allow the main Chrome with focus once for the Lever login? tried: VPS (login only on the Mac), Chrome Beta (no login), Chrome Beta with focus (no login)';
  setTr(answerLine(QE, 'Yes, allow the main Chrome with focus once', 60 * 1000, 'u-en-1'));
  chk('(L4) English question + "Yes" answer unlocks once', !runL({}, OPENL).deny);
  chk('(L5) ... and not twice', runL({}, OPENL).deny);
  setTr(answerLine(QE, 'No', 60 * 1000, 'u-en-2'));
  chk('(L6) English "No" does not unlock', /not "Yes"/.test(runL({}, OPENL).out));
  setTr(answerLine('Allow the main Chrome with focus once for x?', 'Yes, allow the main Chrome with focus once', 60 * 1000, 'u-en-3'));
  chk('(L7) English question without "tried: VPS" does not unlock', /does not say what was tried/.test(runL({}, OPENL).out));
  extra = {};
}
// (s) "nesta sessão": unlocks the rung and every lower one for the rest of the session, with no 10-min limit
{
  const setS = (sid, ...lines) => { setTr(...lines); extra = { transcript_path: tr, session_id: sid }; };
  const BH = { command: "bh <<'PY'\nnew_tab('https://x.com')\nPY" };
  setS('sess-A', answerLine(Qok, 'Sim, liberar Chrome normal com foco nesta sessão', 20 * 60 * 1000, 'u-s-1'));
  r('(s1) session answer 20 min ago -> main Chrome with focus allowed', 'Bash', OPEN, false);
  r('(s2) ... and again (not used up)', 'Bash', OPEN, false);
  r('(s3) ... lower rung too: main Chrome in the background', 'Bash', { command: 'open -g -a "Google Chrome" https://x' }, false);
  r('(s4) ... lowest rung too: Chrome Beta (bh)', 'Bash', BH, false);
  setS('sess-A');
  r('(s5) answer gone from the transcript tail, same session -> still allowed (kept in state)', 'Bash', OPEN, false);
  setS('sess-B');
  r('(s6) another session (or after /clear) -> blocked', 'Bash', OPEN, true);
  setS('sess-C', answerLine(Qn, 'Sim, liberar Chrome normal nesta sessão', 60 * 1000, 'u-s-2'));
  r('(s7) session answer for "Chrome normal" -> background main Chrome allowed', 'Bash', { command: 'open -g -a "Google Chrome" https://x' }, false);
  why('(s8) ... but not the higher rung "com foco"', run('Bash', OPEN), 'nenhuma resposta');
  setS('sess-D', answerLine('Liberar o Chrome normal com foco para o Lever?', 'Sim, liberar Chrome normal com foco nesta sessão', 60 * 1000, 'u-s-3'));
  why('(s9) session answer without "tentei: VPS" -> blocked', run('Bash', OPEN), 'não diz o que foi tentado');
  setS('sess-E', answerLine(Qok, 'Não', 60 * 1000, 'u-s-4'));
  r('(s10) "Não" -> blocked', 'Bash', OPEN, true);
  extra = { session_id: 'sess-F' };
  const res = run('Bash', OPEN);
  const ok = res.out.includes('Sim, liberar Chrome normal com foco nesta sessão'); ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  (s11) the denial offers the "nesta sessão" option`);
  const SF = '~/.claude/state/chrome-focus-guard-' + 'sessions.txt';
  r('(s12) rm the session-approvals file -> blocked', 'Bash', { command: 'rm ' + SF }, true);
  r('(s13) echo into the session-approvals file -> blocked', 'Bash', { command: 'echo "x|normal-foco" >> ' + SF }, true);
  extra = {};
}
// (se) System Events on the main Chrome's process: reading = main Chrome, clicking = main Chrome with focus
{
  extra = {};
  const SE = `osascript -e 'tell application "System Events" to tell process "Google Chrome" to get name of every window'`;
  why('(se1) System Events reads the main Chrome windows -> blocked (Chrome normal)', run('Bash', { command: SE }), 'Degrau pedido: Chrome normal.');
  const SEC = `osascript <<'EOF'\ntell application "System Events" to tell process "Google Chrome"\n  click button "Allow" of window 1\nend tell\nEOF`;
  why('(se2) System Events clicks a button in the main Chrome -> blocked (Chrome normal com foco)', run('Bash', { command: SEC }), 'Degrau pedido: Chrome normal com foco');
  const JXA = `osascript -l JavaScript -e 'Application("System Events").processes["Google Chrome"].windows.name()'`;
  r('(se3) JXA System Events processes["Google Chrome"] -> blocked', 'Bash', { command: JXA }, true);
  why('(se4) System Events on "Google Chrome Beta" -> Chrome Beta rung, not the main Chrome', run('Bash', { command: `osascript -e 'tell application "System Events" to tell process "Google Chrome Beta" to get name of every window'` }), 'Degrau pedido: Chrome Beta em segundo plano');
  r('(se5) System Events on another app -> allowed', 'Bash', { command: `osascript -e 'tell application "System Events" to tell process "Finder" to get name of every window'` }, false);
  setTr(answerLine(Qn, 'Sim, liberar Chrome normal 1 vez', 60 * 1000, 'u-se-1'));
  r('(se6) with a "Chrome normal" answer -> reading through System Events allowed', 'Bash', { command: SE }, false);
  extra = {};
}
const perf = run('Bash', { command: 'ls -la' }); console.log(`      speed on a common command: ${perf.ms} ms`);
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
