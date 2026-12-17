// The VPS-first ladder: browser automation runs on the server first. On this computer every rung needs the
// user's own approval, one rung at a time, from strictest to least strict:
//   beta         the automation Chrome Beta (CDP port 9223), in the background
//   beta-foco    any browser window that comes to the front (Chrome Beta, other browsers, headed automation)
//   normal       the main Chrome (not Beta)
//   normal-foco  the main Chrome in the front
// This file finds the Chrome Beta / focus cases; lib/detect.mjs finds the main Chrome ones.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { NORMAL_PORT, TELL_GC, JXA_GC } from './detect.mjs';

export const PORT = String(process.env.CHROME_FOCUS_PORT || '9223');
// System Events on the main Chrome's process: AppleScript `process "Google Chrome"`, JXA `processes["Google Chrome"]`
// or `processes.byName("Google Chrome")`. The closing quote right after the name leaves "Google Chrome Beta" out.
const SE_GC = /process(?:es)?(?:\s+|\s*\[\s*|\.byName\(\s*)\\?["'`]Google Chrome\\?["'`]/;
const SE_ACT = /\b(?:click|keystroke|key code|perform action|AXRaise|AXPress|frontmost|set value|set focused)\b|\.(?:click|keystroke|keyCode|performAction|actions)\b|\bfrontmost\s*=/i;
const NP = String(NORMAL_PORT);

export const RUNGS = ['beta', 'beta-foco', 'normal', 'normal-foco'];
export const rank = r => RUNGS.indexOf(r);
export { label as LABEL, question as QUESTION, option as OPTION } from './i18n.mjs';

// Which rung an AskUserQuestion question asks for (read before "tentei"/"tried", which lists the rungs already
// tried). Parsing accepts the English and the Portuguese wording, whatever the configured language is.
export function rungOfQuestion(q) {
  const head = String(q).split(TRIED)[0];
  const foco = /com\s+foco|with\s+focus/i.test(head);
  if (/Chrome normal|main\s+Chrome/i.test(head)) return foco ? 'normal-foco' : 'normal';
  if (foco) return 'beta-foco';
  if (/Chrome Beta/i.test(head)) return 'beta';
  return null;
}
const TRIED = /\b(?:tentei|tried)\b/i;
// The question must say what was tried: always the VPS; for the main Chrome also the Beta.
export function triedOk(q, rung) {
  const parts = String(q).split(TRIED);
  if (parts.length < 2) return false;
  const t = parts.slice(1).join(' ');
  if (!/VPS/i.test(t)) return false;
  if (String(rung).startsWith('normal') && !/Beta/i.test(t)) return false;
  return true;
}

// Who listens on a local port. "ssh" means an ssh tunnel (web-unlock CHROME_REAL_REMOTE=1 brings the server's
// Chrome to 127.0.0.1:9223), so the browser behind it is on the server, not here. "Google Chrome" (exactly) is the
// main Chrome: then the port is not the automation Beta, whatever its number.
// CHROME_FOCUS_PORT_OWNER (tests): "ssh", or "9223=ssh,9231=Google Chrome" (other ports: none).
const owners = new Map();
function ownerOf(port) {
  const ov = process.env.CHROME_FOCUS_PORT_OWNER;
  if (ov != null) {
    for (const kv of ov.split(',')) {
      const [p, o] = kv.includes('=') ? kv.split('=') : ['*', kv];
      if (p.trim() === '*' || p.trim() === String(port)) return o.trim();
    }
    return 'none';
  }
  if (process.platform === 'win32') return 'unknown';
  try {
    const r = spawnSync('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-Fc'], { encoding: 'utf8', timeout: 1500 });
    const m = String(r.stdout || '').match(/^c(.+)$/m);
    return m ? m[1] : 'none';
  } catch (_) { return 'unknown'; }
}
export function portOwner(port) {
  port = String(port);
  if (!owners.has(port)) owners.set(port, ownerOf(port));
  return owners.get(port);
}
export const isMainChrome = port => portOwner(port) === 'Google Chrome';
// ssh's destination in its argv (the first word that is not an option or an option's value).
const SSH_VAL = 'BbcDEeFIiJLlmOoPpQRSWw';
export function sshDest(args) {
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a === '--') return args[i + 1] || null;
    if (a.startsWith('-') && a.length > 1) {
      const k = [...a.slice(1)].findIndex(c => SSH_VAL.includes(c));
      if (k >= 0 && k === a.length - 2) i++;
      continue;
    }
    return a;
  }
  return null;
}
// This computer: localhost, loopback, or its own host name (an ssh there runs here).
export function isThisHost(h) {
  h = String(h || '').replace(/["']/g, '').replace(/^[^@]*@/, '').replace(/:\d+$/, '').toLowerCase();
  if (!h) return false;
  if (/^(?:localhost|127(?:\.\d+){3}|\[?::1\]?|0\.0\.0\.0)$/.test(h)) return true;
  const me = os.hostname().toLowerCase(), short = me.split('.')[0];
  return h === me || h === short || h === `${short}.local`;
}
// A local port is the server's Chrome when an ssh tunnel holds it and that ssh goes to another machine.
// Test override: CHROME_FOCUS_PORT_OWNER "9223=ssh" (trusted) or "9223=ssh@localhost" (tunnel back to here).
export function isTunnel(port) {
  const o = portOwner(port);
  const m = o.match(/^(?:ssh|autossh)(?:@(.+))?$/);
  if (!m) return false;
  if (process.env.CHROME_FOCUS_PORT_OWNER != null) return !m[1] || !isThisHost(m[1]);
  try {
    const l = spawnSync('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-Fp'], { encoding: 'utf8', timeout: 1500 });
    const pid = (String(l.stdout || '').match(/^p(\d+)$/m) || [])[1];
    if (!pid) return false;
    const a = spawnSync('ps', ['-o', 'args=', '-p', pid], { encoding: 'utf8', timeout: 1500 });
    const dest = sshDest(String(a.stdout || '').trim().split(/\s+/));
    return !!dest && !isThisHost(dest);
  } catch (_) { return false; }
}

// web-unlock's chrome-real.sh runs the server's Chrome when CHROME_REAL_REMOTE=1 (in its env file or the env).
export function remoteChromeReal() {
  if (process.env.CHROME_REAL_REMOTE === '1') return true;
  const f = process.env.CHROME_FOCUS_WU_ENV || path.join(os.homedir(), '.config', 'web-unlock', 'env');
  try { return /^\s*(?:export\s+)?CHROME_REAL_REMOTE=["']?1\b/m.test(fs.readFileSync(f, 'utf8')); } catch (_) { return false; }
}

// Shell helpers (quote aware).
export function segments(t) {
  const out = []; let cur = '', q = null;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) { cur += c; if (c === '\\' && q === '"' && i + 1 < t.length) { cur += t[++i]; continue; } if (c === q) q = null; continue; }
    if (c === '\\' && i + 1 < t.length) { cur += c + t[++i]; continue; }
    if (c === "'" || c === '"') { q = c; cur += c; continue; }
    if (/[;&|\n()`]/.test(c)) { out.push(cur); cur = ''; continue; }
    cur += c;
  }
  out.push(cur);
  return out.map(s => s.trim()).filter(Boolean);
}
// keepBs: a backslash outside quotes is a path character (Windows paths), not an escape.
export function words(seg, keepBs = false) {
  const out = []; let cur = '', q = null, has = false;
  for (let i = 0; i < seg.length; i++) {
    const c = seg[i];
    if (q) { if (c === q) { q = null; continue; } if (c === '\\' && q === '"' && i + 1 < seg.length) { cur += seg[++i]; continue; } cur += c; continue; }
    if (c === "'" || c === '"') { q = c; has = true; continue; }
    if (c === '\\' && !keepBs && i + 1 < seg.length) { cur += seg[++i]; has = true; continue; }
    if (/\s/.test(c)) { if (cur || has) out.push(cur); cur = ''; has = false; continue; }
    cur += c;
  }
  if (cur || has) out.push(cur);
  return out;
}
// Wrapper options that take a value, per wrapper (sudo -u x, nice -n 5, env -u X, xargs -I {}, caffeinate -t 60).
const WRAP_VAL = { exec: /^-a$/, sudo: /^-[ughpCUDTr]$/, nice: /^-n$/, env: /^-[uSCP]$/, xargs: /^-[InLPsEd]$/, caffeinate: /^-[tw]$/ };
const WRAP = /^(?:env|nohup|exec|time|command|sudo|caffeinate|nice|op-env|xargs|then|do|else|if|while|until|\{|!|--)$/;
// Index of the real command word; fills envs with VAR=value words before it.
export function lead(w, envs = {}) {
  let i = 0;
  while (i < w.length) {
    const a = w[i].match(/^([A-Za-z_]\w*)=(.*)$/s);
    if (a) { envs[a[1]] = a[2]; i++; continue; }
    if (WRAP.test(w[i])) {
      const vr = WRAP_VAL[base(w[i])]; i++;
      while (i < w.length && /^-/.test(w[i]) && w[i] !== '--') i += vr && vr.test(w[i]) ? 2 : 1;
      continue;
    }
    if (/^g?timeout$/.test(w[i])) { i++; while (i < w.length && w[i].startsWith('-')) i += /^-[ks]$/.test(w[i]) ? 2 : 1; i++; continue; }
    break;
  }
  return i;
}
export const base = s => String(s || '').split('/').pop();

// Drops what runs on another machine: `ssh [opts] host <remote command>` (quoted, unquoted, or a heredoc).
// The tunnel itself (`ssh -L 9223:...`) stays, it has no remote command.
export function stripRemote(t) {
  t = String(t);
  const re = /(^|[;&|\n(`]|\$\()([ \t]*(?:(?:[A-Za-z_]\w*=\S*|env|nohup|exec|time|command|caffeinate|g?timeout(?:[ \t]+-\S+)*[ \t]+\S+)[ \t]+)*(?:[\w.\/~-]*\/)?(?:ssh|autossh|mosh))(?=[ \t])/g;
  let out = '', last = 0, m;
  while ((m = re.exec(t))) {
    const start = m.index + m[1].length;
    let i = start + m[2].length;
    const ws = () => { while (i < t.length && (t[i] === ' ' || t[i] === '\t')) i++; };
    const word = () => {
      const s = i; let q = null;
      while (i < t.length) {
        const c = t[i];
        if (q) { if (c === '\\' && q === '"') i++; else if (c === q) q = null; i++; continue; }
        if (c === "'" || c === '"') { q = c; i++; continue; }
        if (c === '\\') { i += 2; continue; }
        if (/[\s;&|()`]/.test(c)) break;
        i++;
      }
      return t.slice(s, i);
    };
    let host = null;
    for (;;) {
      ws();
      if (i >= t.length || /[;&|\n()`]/.test(t[i])) break;
      const w = word();
      if (!w) break;
      if (w.startsWith('-')) { if (w.length === 2 && 'BbcDEeFIiJLlmOoPpQRSWw'.includes(w[1])) { ws(); word(); } continue; }
      host = w; break;
    }
    if (!host) continue;
    const self = isThisHost(host); // ssh to this computer: its command runs here, so it is checked like a local one
    if (self) { for (;;) { ws(); if (t[i] !== '-') break; const w = word(); if (w.length === 2 && 'BbcDEeFIiJLlmOoPpQRSWw'.includes(w[1])) { ws(); word(); } } }
    const rs = i; let q = null;
    while (i < t.length) {
      const c = t[i];
      if (q) { if (c === '\\' && q === '"') i++; else if (c === q) q = null; i++; continue; }
      if (c === "'" || c === '"') { q = c; i++; continue; }
      if (c === '\\') { i += 2; continue; }
      if (/[;&|\n)`]/.test(c)) break;
      i++;
    }
    const hd = t.slice(rs, i).match(/<<-?\s*['"]?([A-Za-z_]\w*)['"]?/);
    if (hd) {
      const end = new RegExp(`\\n[ \\t]*${hd[1]}[ \\t]*(?=\\n|$)`, 'g');
      end.lastIndex = i;
      const e = end.exec(t);
      i = e ? e.index + e[0].length : t.length;
    }
    if (self) {
      let r = t.slice(rs, i).trim();
      if (/^'[^']*'$/.test(r)) r = r.slice(1, -1); else if (/^"(?:[^"\\]|\\.)*"$/.test(r)) r = r.slice(1, -1).replace(/\\(.)/g, '$1');
      out += t.slice(last, start) + r;
    } else out += t.slice(last, start) + 'ssh ' + host;
    last = i; re.lastIndex = i;
  }
  return out + t.slice(last);
}

// A local CDP port: the main Chrome when it is 9222 or the main Chrome holds it right now, else the Beta.
const isMain = (port, ctx) => String(port) === NP || !!(ctx.mainChrome && ctx.mainChrome(String(port)));
const portNote = port => (String(port) === NP ? `port ${NP}, the main Chrome` : `port ${port}, which now belongs to the main Chrome`);
const LOCAL_HOST = /^(?:localhost|127(?:\.\d+){3}|\[::1\]|::1|0\.0\.0\.0)$/i;
function cdpTarget(v) {
  v = String(v || '');
  if (/^\d+$/.test(v)) return { local: true, port: v };
  const m = v.match(/^(?:https?|wss?):\/\/(\[[^\]]+\]|[^:\/?#]+)(?::(\d+))?/i) || v.match(/^(\[[^\]]+\]|[^:\/?#\s]+):(\d+)(?:[\/?#]|$)/);
  if (!m) return { local: true, port: null };
  return { local: LOCAL_HOST.test(m[1]), port: m[2] || null };
}

// agent-browser: --cdp <local port/url> drives a browser on this computer; these subcommands bring its window
// to the front (new tab, tab switch, navigation, click on a headed browser).
const AB_VAL = /^(?:--(?:cdp|session|session-name|profile|provider|state|executable-path|args|user-agent|proxy|proxy-bypass|headers|extension|device|config|color-scheme|download-path|engine|allowed-domains|action-policy|max-output|screenshot-dir|screenshot-format|screenshot-quality|idle-timeout|timeout)|-p)$/;
const AB_FRONT = /^(?:open|goto|navigate|tab|window|click|dblclick|focus|connect)$/;
// agent-browser subcommands (from its --help, 05/12/2026): an unknown option's value is not taken for the subcommand.
const AB_SUBS = new Set('a11y auth back batch chat check click clipboard close confirm connect console cookies dashboard dblclick deny diff doctor download drag errors eval fill find focus forward get goto har highlight hover inspect install is keyboard mcp media mouse move navigate offline open pdf plugin press profiler profiles pushstate react read record reload removeinitscript requests role route screenshot scroll scrollintoview select session set skills snapshot storage stream tab text trace type uncheck unroute upgrade upload viewport visible vitals wait webmcp window'.split(' '));
function agentBrowser(w, i, ctx, envs) {
  let cdp = envs.AGENT_BROWSER_CDP || null, auto = false, headed = false, exe = null;
  const pos = [];
  for (let j = i + 1; j < w.length; j++) {
    const a = w[j];
    const eq = a.match(/^--(cdp|executable-path)=(.*)$/);
    if (eq) { if (eq[1] === 'cdp') cdp = eq[2]; else exe = eq[2]; continue; }
    if (a === '--auto-connect') { auto = true; continue; }
    if (a === '--headed') { headed = true; continue; }
    if (AB_VAL.test(a)) { const v = w[++j]; if (a === '--cdp') cdp = v; if (a === '--executable-path') exe = v; continue; }
    if (/^\d*[<>]/.test(a)) { if (/^\d*[<>]{1,2}&?$/.test(a)) j++; continue; } // redirection (and its target)
    if (a.startsWith('-')) continue;
    pos.push(a);
  }
  const si = pos.findIndex(a => AB_SUBS.has(a));
  const sub = si >= 0 ? pos[si] : (pos[0] || '');
  if (si > 0) pos.splice(0, si);
  if (sub === 'connect' && pos[1]) cdp = cdp || pos[1];
  const front = AB_FRONT.test(sub) && !(sub === 'tab' && /^(?:list|ls)$/.test(pos[1] || ''));
  const what = `agent-browser ${cdp ? `--cdp ${cdp} ` : ''}${pos.slice(0, 2).join(' ')}`.trim();
  const frontNote = front ? '; this subcommand brings the window to the front' : '';
  if (exe && /Google Chrome\.app/.test(exe)) return { rung: front || headed ? 'normal-foco' : 'normal', reason: `${what} with --executable-path of the main Chrome` };
  if (auto) return { rung: front ? 'normal-foco' : 'normal', reason: `agent-browser --auto-connect (attaches to whatever Chrome it finds open, which may be the main Chrome; give the port with --cdp)${frontNote}` };
  if (cdp) {
    const tg = cdpTarget(cdp);
    if (!tg.local) return null; // a browser on another machine
    const port = tg.port || PORT;
    if (ctx.tunnel(port)) return null; // ssh tunnel to the server's Chrome
    if (isMain(port, ctx)) return { rung: front ? 'normal-foco' : 'normal', reason: `${what} (${portNote(port)})${frontNote}` };
    return { rung: front ? 'beta-foco' : 'beta', reason: `${what} (browser on this Mac, port ${port})${frontNote}` };
  }
  if (exe && /Chrome Beta/.test(exe)) return { rung: front || headed ? 'beta-foco' : 'beta', reason: `${what} with --executable-path of Chrome Beta` };
  if (headed) return { rung: 'beta-foco', reason: `${what} --headed (browser window in front)` };
  return null;
}

const CR_RUN = /^(?:start|login|)$/;
const TEXT_CMD = /^(?:grep|egrep|fgrep|rg|ag|git|gh|echo|printf|cat|less|head|tail|jq|wc|ls|tee|pbcopy|diff|mkdir|cd|touch|chmod)$/;
const RUN_WORD = /^(?:[\w.\/-]*\/)?(?:bash|sh|zsh|node|nodejs)$/;

// One Bash command (comments and ssh remote parts already removed). Returns [{rung, reason}].
export function bashMacBrowser(t, ctx) {
  const hits = [];
  const add = (rung, reason) => hits.push({ rung, reason });
  const crAt = t.search(/chrome-real/);
  const exM = crAt > 0 ? /(?:^|[;\n]|&&)\s*export\s+CHROME_REAL_REMOTE=["']?1["']?\s*(?:;|&&|\n)/.exec(t.slice(0, crAt)) : null;
  const depth = s => (s.match(/\(/g) || []).length - (s.match(/\)/g) || []).length; // inside an unclosed ( ... ) = a subshell
  const exportRemote = !!exM && depth(t.slice(0, exM.index)) === 0;
  // Words that are only text (grep, git, echo...) are not endpoints or AppleScript that runs.
  const segs = segments(t), cmdOf = sg => { const ww = words(sg); return base(ww[lead(ww, {})]); };
  const isText = sg => { const c = cmdOf(sg) || ''; return TEXT_CMD.test(c) || (c === 'find' && !/\s-exec(?:dir)?\s/.test(sg)) || (/^(?:sed|awk|gawk)$/.test(c) && !/\bsystem\s*\(|\s-[a-z]*e[a-z]*\s+['"]?[^'"]*\/e\b/.test(sg)); };
  // Text commands are dropped, unless something reads code from a pipe (echo '...' | osascript).
  const pipeRun = /\|/.test(t) && segs.some(sg => /^(?:osascript|(?:ba|z)?sh|node|nodejs|python[\d.]*|deno|bun|xargs|ruby|perl)$/.test(cmdOf(sg) || ''));
  const subst = sg => [...sg.matchAll(/\$\(((?:[^()]|\([^()]*\))*)\)|`([^`]*)`/g)].map(m => m[1] || m[2] || ''); // $(...) runs, even in quotes
  const live = pipeRun ? t : segs.map(sg => (isText(sg) ? subst(sg).join('\n') : sg)).join('\n');
  for (let seg of segments(t)) {
    let envs = {};
    let w = words(seg);
    let i = lead(w, envs);
    if (/^(?:ba|z)?sh$/.test(base(w[i])) && w[i + 1] === '-c' && w[i + 2]) { hits.push(...bashMacBrowser(w[i + 2], ctx)); continue; }
    if (/^(?:ssh|autossh)$/.test(base(w[i]))) { // left in by stripRemote only when it goes to this computer
      const args = w.slice(i); const d = sshDest(args);
      if (d && isThisHost(d)) { const k = args.indexOf(d); hits.push(...bashMacBrowser(args.slice(k + 1).join(' '), ctx)); }
      continue;
    }
    if (w[i] === 'eval' && w[i + 1]) { hits.push(...bashMacBrowser(w.slice(i + 1).join(' '), ctx)); continue; }
    if (i >= w.length) continue;
    const cmd = base(w[i]);
    if (cmd === 'agent-browser' || (cmd === 'npx' && base(w[i + 1]) === 'agent-browser' && ++i)) {
      const h = agentBrowser(w, i, ctx, envs); if (h) hits.push(h); continue;
    }
    // web-unlock chrome-real.sh: start/login open the Chrome Beta here unless CHROME_REAL_REMOTE=1.
    let cr = -1;
    if (/^chrome-real(?:\.sh)?$/.test(cmd)) cr = i;
    else if (RUN_WORD.test(w[i]) && /^chrome-real(?:\.sh)?$/.test(base(w[i + 1]))) cr = i + 1;
    if (cr >= 0) {
      const sub = (w.slice(cr + 1).find(a => !a.startsWith('-')) || '');
      if (CR_RUN.test(sub) && !(envs.CHROME_REAL_REMOTE === '1' || exportRemote || ctx.remoteChromeReal())) {
        add(sub === 'login' ? 'beta-foco' : 'beta', `chrome-real.sh ${sub || 'start'} (opens this Mac's Chrome Beta${sub === 'login' ? ' in front' : ''}; with CHROME_REAL_REMOTE=1 it uses the server's Chrome)`);
      }
      continue;
    }
    // browser-harness wrapper `bh`: CDP to BU_CDP_URL (default the Beta on 9223).
    if (cmd === 'bh') {
      const tg = cdpTarget(envs.BU_CDP_URL || `http://127.0.0.1:${PORT}`);
      const port = tg.port || PORT;
      if (tg.local && port !== NP && !ctx.tunnel(port)) {
        const f = /\bactivate_tab\s*\(|\bactivate\s*=\s*True/.test(t);
        if (isMain(port, ctx)) { add(f ? 'normal-foco' : 'normal', `bh (browser-harness, ${portNote(port)})`); continue; }
        add(f ? 'beta-foco' : 'beta', `bh (browser-harness on this Mac's Chrome, port ${port})${f ? ' with activate_tab, which brings the tab to the front' : ''}`);
      }
      continue;
    }
    // Playwright CLI that opens a headed browser.
    const pw = cmd === 'playwright' ? i : (cmd === 'npx' && base(w[i + 1]) === 'playwright' ? i + 1 : -1);
    if (pw >= 0) {
      const sub = w[pw + 1] || '';
      if (/^(?:open|codegen|cr|ff|wk|show-trace)$/.test(sub) || w.includes('--headed') || w.includes('--ui') || w.includes('--debug')) add('beta-foco', `playwright ${sub} (opens a browser window in front)`);
      continue;
    }
    // open (with or without -g) of the Chrome Beta app: access to the Beta here. Without -g lib/detect.mjs adds the focus.
    if (/^open$/.test(cmd) && w.slice(i + 1).some(a => /Google Chrome Beta/.test(a))) add('beta', 'open -a "Google Chrome Beta" (access to this Mac\'s Chrome Beta)');
  }
  // AppleScript/JXA: the Beta, and any read of the main Chrome (any access to it needs the approval).
  if (/\bosascript\b/.test(live)) {
    if (/Google Chrome Beta/.test(live)) add(/\bactivate\b/.test(live) ? 'beta-foco' : 'beta', 'osascript on this Mac\'s Chrome Beta');
    if (TELL_GC.test(live) || JXA_GC.test(live)) add('normal', 'osascript on the main Chrome (any access to the main Chrome)');
    // System Events on the main Chrome's process reads its windows and can click its buttons (the "Allow" of
    // a debugging prompt) without "tell application". Reading = access; clicking or typing = it acts in the front.
    if (SE_GC.test(live)) add(SE_ACT.test(live) ? 'normal-foco' : 'normal', 'System Events on the main Chrome\'s process (reads its windows, can click its buttons)');
  }
  // DevTools HTTP endpoints. Listing (/json, /json/list, /json/version, /json/protocol) only reads, so it stays
  // allowed (it is also how to see whether the Chrome or the tunnel is up). close drives; new and activate bring
  // the Chrome to the front (/json/new tested 02/10/2026).
  for (const m of live.matchAll(/(?:localhost|127\.0\.0\.1|\[::1\]):(\d{2,5})\/json(?:\/(\w+))?/g)) {
    const port = m[1], act = m[2] || '';
    const f = act === 'activate' || act === 'new';
    if (port === NP) { add(f ? 'normal-foco' : 'normal', `port ${NP}/json${act ? '/' + act : ''} (the main Chrome)`); continue; }
    if (ctx.tunnel(port)) continue;
    // Listing the main Chrome's tabs is access to it too, even read-only.
    if (isMain(port, ctx)) { add(f ? 'normal-foco' : 'normal', `/json${act ? '/' + act : ''} na ${portNote(port)}`); continue; }
    if (/^(?:|list|version|protocol)$/.test(act)) continue;
    add(f ? 'beta-foco' : 'beta', `/json/${act} on port ${port} (this Mac's Chrome${f ? ', brings the tab to the front' : ''})`);
  }
  for (const m of live.matchAll(/wss?:\/\/(?:localhost|127\.0\.0\.1|\[::1\]):(\d{2,5})\/devtools/g)) {
    if (m[1] === NP) add('normal', `ws://...:${NP}/devtools (the main Chrome)`);
    else if (ctx.tunnel(m[1])) continue;
    else if (isMain(m[1], ctx)) add('normal', `ws://...:${m[1]}/devtools (${portNote(m[1])})`);
    else add('beta', `ws://...:${m[1]}/devtools (this Mac's Chrome)`);
  }
  return hits;
}

// Code (JS/Python; comments already removed): CDP to a browser on this computer, focus stealers, headed launch.
const CONNECT = /connectOverCDP|connect_over_cdp|puppeteer\.connect\s*\(|browserURL|browserWSEndpoint|debuggerAddress|webSocketDebuggerUrl|\/devtools\/(?:browser|page)\/|Target\.createTarget|chrome-real/;
const STEAL = /\bnewPage\s*\(|\bnew_page\s*\(|bringToFront|bring_to_front|\.keyboard\.|pressSequentially|press_sequentially|json\/activate|activateTarget/;
const URL_RE = /(?:https?|wss?):\/\/(\[[^\]]+\]|[A-Za-z0-9.\-]+)(?::(\d+))?/g;
// {port} when the code talks CDP to a browser here, null when it does not (or only to another machine).
export function cdpLocal(t) {
  const portLit = new RegExp(`(?<![\\d.])${PORT}(?!\\d)`).test(t);
  const hostPort = new RegExp(`\\b(?:localhost|127\\.0\\.0\\.1):${PORT}\\b`).test(t);
  const urls = [...t.matchAll(URL_RE)];
  const loc = urls.filter(u => LOCAL_HOST.test(u[1]));
  const rem = urls.filter(u => !LOCAL_HOST.test(u[1]));
  if (!CONNECT.test(t) && !hostPort && !(portLit && /remote-debugging-port/.test(t))) return null;
  const pick = loc.find(u => !u[2] || u[2] === PORT) || (rem.length ? null : loc[0]);
  if (pick) return { port: pick[2] || PORT };
  if (hostPort) return { port: PORT };
  if (rem.length) return null;
  return { port: PORT };
}
export function stealIn(t) {
  const c = cdpLocal(t);
  if (!c) return null;
  const m = t.match(STEAL);
  return m ? { port: c.port, call: m[0].replace(/\s*\($/, '(') } : null;
}
export function codeMacBrowser(t, ctx) {
  const hits = [];
  const c = cdpLocal(t);
  if (c && !ctx.tunnel(c.port)) {
    const m = t.match(STEAL);
    if (isMain(c.port, ctx)) hits.push({ rung: m ? 'normal-foco' : 'normal', reason: `CDP na ${portNote(c.port)}` });
    else hits.push(m ? { rung: 'beta-foco', reason: `CDP to this Mac's Chrome (port ${c.port}) with ${m[0].replace(/\s*\($/, '(')}, which brings Chrome to the front`, steal: true }
      : { rung: 'beta', reason: `CDP to this Mac's Chrome (port ${c.port})` });
  }
  if (/\bchannel\s*[:=]\s*["'`]chrome-beta["'`]|Google(?:\\ | )Chrome Beta\.app|["'`]Google Chrome Beta["'`]/.test(t)) hits.push({ rung: 'beta', reason: 'this Mac\'s Chrome Beta (channel chrome-beta, Google Chrome Beta.app or open -a)' });
  if (/\bheadless\s*[:=]\s*(?:false|False)\b|["'`]--headed["'`]/.test(t)) hits.push({ rung: 'beta-foco', reason: 'browser with a window (headless: false), which comes to the front' });
  return hits;
}
