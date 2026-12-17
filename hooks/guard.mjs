#!/usr/bin/env node
// chrome-focus-guard: PreToolUse hook. VPS first: browser automation runs on the server (ssh <server> ...,
// or this computer's port 9223 when it is an ssh tunnel to the server's Chrome). On this computer each rung
// of the ladder needs the user's own approval, from strictest to least strict:
//   1. anything that comes to the front (any browser)         rungs beta-foco / normal-foco
//   2. any access to the main Chrome (not Beta)                rung normal
//   3. any automation of the Chrome Beta here (CDP 9223 etc.)  rung beta
// When the VPS cannot do it, Claude asks for the next rung in this order: Chrome Beta in the background ->
// Chrome Beta with focus -> main Chrome -> main Chrome with focus. Approval = the user's answer to an
// AskUserQuestion in the session transcript (last 10 min, names the rung and "tried: VPS (...)", answer
// starts with "Yes"/"Sim"); one run per answer, or the whole session (and every lower rung) when the answer
// says "session"/"sessão". Robots (claude -p) have nobody to answer.
// Also denies writes to session transcripts and to this guard's state (so approvals cannot be faked).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { bashBrowserFront, bashNormalChrome, codeNormalChrome, isCodeFile, langOf, stripCode, stripShell, loadAllow, isAllowed, chromeRunning, rungOf } from '../lib/detect.mjs';
import { tr, NO, optionSession as OPTION_SESSION } from '../lib/i18n.mjs';
import { PORT, LABEL, QUESTION, OPTION, RUNGS, rank, rungOfQuestion, triedOk, segments, words, lead, base, isTunnel, isMainChrome, remoteChromeReal, stripRemote, bashMacBrowser, codeMacBrowser, stealIn } from '../lib/ladder.mjs';

const TTL_MS = Number(process.env.CHROME_FOCUS_TTL_MS || 10 * 60 * 1000);
const STATE = process.env.CHROME_FOCUS_STATE_DIR || path.join(os.homedir(), '.claude', 'state');
// The server: ~/.config/chrome-focus-guard/vps.txt, first line = its ssh name, other lines = notes shown in the denial
// (where its browser is, how to reach it). CHROME_FOCUS_VPS overrides the name.
function vpsConfig() {
  let lines = [];
  try { lines = fs.readFileSync(process.env.CHROME_FOCUS_VPS_FILE || path.join(os.homedir(), '.config', 'chrome-focus-guard', 'vps.txt'), 'utf8').split('\n').map(l => l.replace(/#.*/, '').trim()).filter(Boolean); } catch (_) {}
  return { host: process.env.CHROME_FOCUS_VPS || lines[0] || tr().server, notes: lines.slice(1) };
}

const RUNNER = /(^|[;&|(\n]\s*|\b(?:xargs|env|exec|time|nohup)\s+)(?:[\w.\/-]*\/)?(node|nodejs|python3?|npx|tsx|ts-node|bun|deno)\b/;
const INTERP = /^(?:node|nodejs|python[\d.]*|npx|tsx|ts-node|bun|deno)$/; // RUNNER through any wrapper (sudo -u x node ...)
const SCRIPT_EXT = /\.(mjs|cjs|js|ts|py)$/;
const RUN_OK = /[\\/]chrome-focus-guard[\\/]/;            // this repo (its tests name every banned call)
const EDIT_OK = /[\\/](web-unlock|chrome-focus-guard)[\\/]/; // editing these tools' source is not running it

// Shell comments only: a glob such as /tmp/* ... /x/*/y is not a JS comment.
const stripShellComments = stripShell;
function stripComments(t) {
  return t.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[\s;{}()])\/\/[^\n]*/g, '$1').replace(/(^|\s)#[^\n]*/g, '$1');
}

function expand(p, cwd) {
  if (p.startsWith('~/')) p = path.join(os.homedir(), p.slice(2));
  return path.resolve(cwd || process.cwd(), p);
}
const isFile = p => { try { const st = fs.statSync(p); return st.isFile() && st.size < 2_000_000; } catch (_) { return false; } };

function referencedScripts(command, cwd) {
  const out = [];
  for (const tok of command.split(/[\s'"=<>|;&()]+/)) if (SCRIPT_EXT.test(tok)) { const p = expand(tok, cwd); if (isFile(p)) out.push(p); }
  return out;
}

// Scripts the command RUNS (not just names): `node x.mjs`, `python3 x.py`, `bash x.sh`, `./x.sh`, `~/bin/x`.
const RUN_WORD = /^(?:[\w.\/-]*\/)?(node|nodejs|python[\d.]*|bash|sh|zsh|tsx|ts-node|bun|deno|osascript)$/;
function executedScripts(cmd, cwd) {
  const out = [];
  for (const seg of segments(stripShellComments(cmd))) {
    const w = words(seg, process.platform === 'win32');
    const i = lead(w);
    if (i >= w.length) continue;
    let cand = null;
    if (RUN_WORD.test(w[i])) { for (let j = i + 1; j < w.length; j++) { if (w[j] === '-c' || w[j] === '-e' || w[j] === '-m') break; if (!w[j].startsWith('-')) { cand = w[j]; break; } } }
    else if (w[i].includes('/')) cand = w[i];
    if (!cand) continue;
    const p = expand(cand, cwd);
    if (isFile(p)) out.push(p);
  }
  return out;
}

const CTX = { tunnel: isTunnel, mainChrome: isMainChrome, remoteChromeReal };

// What a script file does, when the command runs it.
function scriptHits(p, allow) {
  if (RUN_OK.test(p) || isAllowed(p, allow)) return [];
  let txt; try { txt = fs.readFileSync(p, 'utf8'); } catch (_) { return []; }
  const first = txt.slice(0, 200).split('\n')[0];
  if (!isCodeFile(p, first)) return [];
  const hits = codeNormalChrome(txt, p).slice(0, 1).map(h => ({ rung: rungOf(h.reason), reason: `${h.reason}${tr().inScript(p + ':' + h.line)}` }));
  const lang = langOf(p, first);
  const code = stripCode(txt, lang);
  const mac = lang === 'sh' ? (/^chrome-real(?:\.sh)?$/.test(path.basename(p)) ? [] : bashMacBrowser(stripRemote(code), CTX))
    : (lang === 'js' || lang === 'py') ? codeMacBrowser(code, CTX) : [];
  for (const h of mac) hits.push({ ...h, reason: `${h.reason}${tr().inScript(p)}` });
  return hits;
}

// The user's answer to an AskUserQuestion for this rung, read from the transcript Claude Code writes.
const USED = path.join(STATE, 'chrome-focus-guard-used.txt');
function readTail(file, bytes = 3_000_000) {
  try {
    const fd = fs.openSync(file, 'r'); const size = fs.fstatSync(fd).size;
    const start = Math.max(0, size - bytes); const b = Buffer.alloc(size - start);
    fs.readSync(fd, b, 0, b.length, start); fs.closeSync(fd);
    return b.toString('utf8');
  } catch (_) { return ''; }
}
// Session approvals: "sessionId|rung" lines. An answer that says "session"/"sessão" unlocks that rung and every
// lower one for the rest of the session (until it ends or /clear starts a new one). Kept in a file because the
// transcript is read only from its tail, so an old answer would otherwise drop out of sight in a long session.
const SESSIONS = path.join(STATE, 'chrome-focus-guard-sessions.txt');
const SESSION_ANSWER = /^\s*(?:Yes|Sim)\b.*\b(?:session|sess[ãa]o)\b/i;
function sessionRank(sid) {
  if (!sid) return -1;
  let best = -1;
  try {
    for (const l of fs.readFileSync(SESSIONS, 'utf8').split('\n')) {
      const [s, r] = l.split('|');
      if (s === sid) best = Math.max(best, rank(r));
    }
  } catch (_) {}
  return best;
}
// Returns {id} of a valid unused answer for the rung ({session: questionRung} when it covers the session),
// or {why} explaining what is missing.
function answerApproval(ev, rung) {
  if (sessionRank(ev.session_id) >= rank(rung)) return { id: 'session' };
  const files = [ev.transcript_path, ev.agent_transcript_path].filter(Boolean);
  let used = new Set();
  try { used = new Set(fs.readFileSync(USED, 'utf8').split('\n').filter(Boolean)); } catch (_) {}
  let why = tr().noAnswer(LABEL(rung));
  let set = false; // newest answer first: the first rejection is the reason shown, older answers never overwrite it
  const rej = w => { if (!set) { why = w; set = true; } };
  // Answers from every transcript, newest first (the main and the subagent transcript are merged by timestamp).
  const items = [];
  for (const f of files) {
    const lines = readTail(f).split('\n').filter(l => l.includes('"answers"'));
    for (const l of lines.reverse()) {
      let o; try { o = JSON.parse(l); } catch (_) { continue; }
      const ans = o && o.type === 'user' && o.toolUseResult && o.toolUseResult.answers;
      if (!ans || typeof ans !== 'object') continue;
      items.push({ o, ans, ts: Date.parse(o.timestamp || '') });
    }
  }
  items.sort((x, y) => (isNaN(y.ts) ? -Infinity : y.ts) - (isNaN(x.ts) ? -Infinity : x.ts));
  {
    for (const { o, ans } of items) {
      const age = Date.now() - Date.parse(o.timestamp || '');
      for (const [q, a] of Object.entries(ans)) {
        const qr = rungOfQuestion(q);
        const forSession = SESSION_ANSWER.test(String(a));
        // A session answer for a higher rung covers this one too; a one-use answer only its own rung.
        if (qr !== rung && !(forSession && qr && rank(qr) > rank(rung))) continue;
        if (!/^\s*(?:Yes|Sim)\b/i.test(String(a))) { rej(tr().notYes(String(a).slice(0, 60))); continue; }
        if (forSession) { // the transcript is this session: no 10-min limit, not used up
          if (!triedOk(q, qr)) { rej(tr().noTried(qr.startsWith('normal'), QUESTION(qr))); continue; }
          return { id: 'session', session: qr };
        }
        if (!(age >= -60_000 && age <= TTL_MS)) { rej(tr().tooOld); continue; }
        if (!triedOk(q, rung)) { rej(tr().noTried(rung.startsWith('normal'), QUESTION(rung))); continue; }
        const id = String(o.uuid || JSON.stringify(ans)) + '|' + q.slice(0, 80);
        if (used.has(id)) { rej(tr().used); continue; }
        return { id };
      }
    }
  }
  return { why };
}

function deny(hit, why, ev) {
  const r = hit.rung;
  const T = tr();
  const sub = ev.agent_id || ev.agent_type;
  const { host: vps, notes } = vpsConfig();
  const reason = T.deny({
    reason: hit.reason, rung: LABEL(r), opencli: /opencli/.test(hit.reason) ? T.opencli : '', vps,
    extra: notes.length ? ` (${notes.join('; ')})` : '', port: PORT,
    ladder: RUNGS.map((x, i) => `${'abcd'[i]}) ${LABEL(x)}`).join('  '),
    question: QUESTION(r), option: OPTION(r), optionSession: OPTION_SESSION(r), no: NO(), steal: hit.steal ? T.steal : '',
    sub: sub ? T.subYes : T.subNo, refused: why,
  });
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecisionReason: reason, permissionDecision: 'deny' } }));
}

// Pass once with a valid answer for the rung, else deny. Bash consumes the answer; Write/Edit keep it for the run.
function gate(hit, ev, consume) {
  const a = answerApproval(ev, hit.rung);
  if (a.session && ev.session_id) { try { fs.mkdirSync(STATE, { recursive: true }); fs.appendFileSync(SESSIONS, `${ev.session_id}|${a.session}\n`); } catch (_) {} }
  if (a.id) {
    if (consume && a.id !== 'session') { try { fs.mkdirSync(STATE, { recursive: true }); fs.appendFileSync(USED, a.id + '\n'); } catch (_) {} }
    return;
  }
  deny(hit, a.why, ev);
}
// The rung one command needs: its least strict hit; focus plus the main Chrome in one command = main Chrome with focus.
function top(hits) {
  const t = hits.reduce((a, b) => (rank(b.rung) > rank(a.rung) ? b : a));
  if (t.rung === 'normal' && hits.some(h => h.rung.endsWith('-foco'))) {
    const f = hits.find(h => h.rung.endsWith('-foco'));
    return { ...t, rung: 'normal-foco', reason: `${t.reason}; ${f.reason}`, steal: t.steal || f.steal };
  }
  return t;
}

// Heredoc bodies that only feed text tools (a PR or commit body, a file written with cat > x) never run, so their
// words are not checked. Kept when the same line has an interpreter, a pipe or ssh (the body may run).
const TEXT_SINK = /^(?:cat|tee|gh|git|pbcopy|wc|jq)$/;
const RUNS_BODY = /\b(?:node|nodejs|python[\d.]*|bash|sh|zsh|osascript|bh|deno|bun|tsx|ruby|perl|ssh|autossh|eval|source|xargs|agent-browser|curl|playwright|npx)\b|\|/;
const RUNS_ANY = /\b(?:node|nodejs|python[\d.]*|bash|sh|zsh|osascript|bh|deno|bun|tsx|ruby|perl|ssh|autossh|eval|source|xargs|agent-browser|curl|wget|playwright|npx|chrome-real(?:\.sh)?)\b|(?:^|[\s;&|(])\.{0,2}\/[\w.\/-]+\.(?:sh|mjs|cjs|js|ts|py)\b/;
function quietHeredocs(t) {
  const outside = heredocBodies(t, () => true);
  if (RUNS_ANY.test(outside)) return t; // the command also runs something: a script written here may run right after
  if (segments(outside).some(sg => { const w = words(sg); return String(w[lead(w)] || '').includes('/'); })) return t; // runs a path (./x, /tmp/x)
  if (/<<-?[ \t]*(['"]?)[A-Za-z_]\w*\1[^\n]*\n[ \t]*#!/.test(t)) return t; // a body with a shebang is a script
  return heredocBodies(t, (line, at) => {
    const before = line.slice(0, at).split(/[;&(`]|\$\(/).pop().trim().split(/\s+/).filter(w => !/^[A-Za-z_]\w*=/.test(w));
    return TEXT_SINK.test(String(before[0] || '').split('/').pop()) && !RUNS_BODY.test(line);
  });
}
// Blanks the body of each heredoc whose opening line passes quiet(line).
function heredocBodies(t, quiet) {
  const re = /<<-?[ \t]*(['"]?)([A-Za-z_]\w*)\1/g;
  let m;
  while ((m = re.exec(t))) {
    const ls = t.lastIndexOf('\n', m.index) + 1;
    let le = t.indexOf('\n', m.index); if (le < 0) break;
    const line = t.slice(ls, le);
    const end = new RegExp(`\\n[ \\t]*${m[2]}[ \\t]*(?=\\n|$)`, 'g'); end.lastIndex = le;
    const e = end.exec(t);
    if (!e) break;
    if (quiet(line, m.index - ls)) {
      t = t.slice(0, le) + t.slice(le, e.index).replace(/[^\n]/g, ' ') + t.slice(e.index);
    }
    re.lastIndex = e.index + 1;
  }
  return t;
}

// Writes to transcripts or to this guard's state would fake an approval.
const PROTECT = /\.claude[\\/]projects[\\/][^\s"'`]*\.jsonl|\.claude[\\/]state[\\/]chrome-focus-guard[\w.-]*/;
function tamper(tool, inp) {
  if (tool === 'Write' || tool === 'Edit' || tool === 'MultiEdit') return PROTECT.test(String(inp.file_path || '')) ? String(inp.file_path) : null;
  if (tool !== 'Bash') return null;
  const c = String(inp.command || '');
  const T = `["']?[^\\s"'\`;|&]*(?:\\.claude/projects/[^\\s"'\`;|&]*\\.jsonl|\\.claude/state/chrome-focus-guard[\\w.-]*)`;
  const res = [
    new RegExp(`>>?\\|?\\s*${T}`),                                   // > or >> redirect
    new RegExp(`\\btee\\b[^|;&]*${T}`),                              // tee [-a]
    new RegExp(`\\b(?:sed|perl|ruby)\\b[^|;&]*\\s-[a-zA-Z]*i[^|;&]*${T}`), // in-place edit
    new RegExp(`\\b(?:cp|mv|ln|dd|truncate|rm|install|rsync)\\b[^|;&]*${T}\\s*(?:$|[;&|)])`), // as last argument
  ];
  if (res.some(r => r.test(c))) return tr().tamperName;
  if (/\.claude[\\/](?:projects[\\/][\s\S]*\.jsonl|state[\\/]chrome-focus-guard)/.test(c) &&
      /\b(?:writeFile|appendFile|createWriteStream|open\s*\([^)]*["'][wa+]|write_text|\.write\s*\()/.test(c)) return tr().tamperName;
  return null;
}

let raw = '';
process.stdin.on('data', d => (raw += d));
process.stdin.on('end', () => {
  let ev; try { ev = JSON.parse(raw); } catch (_) { return; }
  const tool = ev.tool_name, inp = ev.tool_input || {}, cwd = ev.cwd;
  const t = tamper(tool, inp);
  if (t) return process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: tr().tamper(t) } }));
  if (tool === 'Bash') {
    const cmd = quietHeredocs(stripRemote(String(inp.command || ''))); // what runs on the server is not this Mac's browser
    const hits = [];
    const normal = bashNormalChrome(cmd, { chromeRunning });
    if (normal) hits.push({ rung: rungOf(normal), reason: normal });
    const front = bashBrowserFront(cmd);
    if (front) hits.push({ rung: rungOf(front), reason: front });
    hits.push(...bashMacBrowser(stripShellComments(cmd), CTX));
    const runs = RUNNER.test(cmd) || segments(cmd).some(sg => { const w = words(sg); return INTERP.test(base(w[lead(w)])); });
    if (runs) hits.push(...codeMacBrowser(stripShellComments(cmd), CTX).map(h => ({ ...h, reason: `${h.reason}${tr().inCmd}` })));
    const allow = loadAllow();
    const scripts = new Set([...executedScripts(cmd, cwd), ...(runs ? referencedScripts(cmd, cwd) : [])]);
    for (const p of scripts) hits.push(...scriptHits(p, allow));
    if (!hits.length) return;
    return gate(top(hits), ev, true);
  }
  if (tool === 'Write' || tool === 'Edit' || tool === 'MultiEdit') {
    const file = String(inp.file_path || '');
    if (EDIT_OK.test(file) || isAllowed(path.resolve(file), loadAllow())) return;
    const text = tool === 'MultiEdit' ? (inp.edits || []).map(e => e.new_string || '').join('\n') : String(inp.content ?? inp.new_string ?? '');
    let first = text.split('\n')[0];
    if (tool !== 'Write') { try { first = fs.readFileSync(file, 'utf8').slice(0, 200).split('\n')[0]; } catch (_) {} }
    if (isCodeFile(file, first)) {
      const lang = /\.[a-z]+$/i.test(file) ? text : (first.startsWith('#!') && !text.startsWith('#!') ? first + '\n' + text : text);
      const h = codeNormalChrome(lang, file)[0];
      if (h) return gate({ rung: rungOf(h.reason), reason: `${h.reason}, ${tr().file(file)}` }, ev, false);
    }
    // Writing a script is not running it: only the focus stealers on a local CDP Chrome are checked here.
    if (!SCRIPT_EXT.test(file)) return;
    const s = stealIn(stripComments(text));
    if (s) return gate({ rung: 'beta-foco', steal: true, reason: tr().steals(file, s.port, s.call) }, ev, false);
  }
});
