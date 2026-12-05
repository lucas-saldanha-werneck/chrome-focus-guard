// Shared detection rules for the main Chrome (not Beta). Used by hooks/guard.mjs and bin/chrome-normal-scan.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

export const NORMAL_PORT = process.env.CHROME_FOCUS_NORMAL_PORT || '9222';
const NP = NORMAL_PORT.replace(/\D/g, '') || '9222';

// Reasons for something that comes to the front (takes the user's focus) end with this tag.
export const FRONT = ' [front]';
// Ladder rung of a reason from this file: focus on the main Chrome, focus on any other browser, or main Chrome.
export const rungOf = r => (String(r).includes(FRONT) ? (/main Chrome|default browser/.test(r) ? 'normal-foco' : 'beta-foco') : 'normal');

const CODE_EXT = /\.(mjs|cjs|js|ts|py|sh|zsh|bash|applescript|scpt)$/i;

export function langOf(file, firstLine = '') {
  const m = String(file).match(/\.([a-z]+)$/i);
  const ext = m ? m[1].toLowerCase() : '';
  if (['mjs', 'cjs', 'js', 'ts'].includes(ext)) return 'js';
  if (ext === 'py') return 'py';
  if (['sh', 'zsh', 'bash'].includes(ext)) return 'sh';
  if (['applescript', 'scpt'].includes(ext)) return 'as';
  if (!ext && firstLine.startsWith('#!')) {
    if (/node|deno|bun|tsx/.test(firstLine)) return 'js';
    if (/python/.test(firstLine)) return 'py';
    if (/osascript/.test(firstLine)) return 'as';
    return 'sh';
  }
  return null;
}

export function isCodeFile(file, firstLine = '') {
  return CODE_EXT.test(String(file)) || langOf(file, firstLine) !== null;
}

// Blanks out comments but keeps line numbers.
const blank = s => s.replace(/[^\n]/g, ' ');
export function stripCode(text, lang) {
  let t = String(text);
  if (lang === 'js') {
    t = t.replace(/\/\*[\s\S]*?\*\//g, blank).replace(/(^|[\s;{}()])\/\/[^\n]*/g, (m, a) => a + blank(m.slice(a.length)));
  } else if (lang === 'py' || lang === 'sh') {
    t = t.replace(/^#![^\n]*/, blank).replace(/(^|[ \t;])#[^\n]*/gm, (m, a) => a + blank(m.slice(a.length)));
    if (lang === 'py') t = t.replace(/^[ \t]*("""|''')[\s\S]*?\1/gm, blank); // docstrings
  } else if (lang === 'as') {
    t = t.replace(/\(\*[\s\S]*?\*\)/g, blank).replace(/(^|\s)--[^\n]*/g, (m, a) => a + blank(m.slice(a.length)));
  }
  return t;
}

// Shell comments only (# ...): a glob such as /tmp/* ... /x/*/y is not a JS comment.
// Splits a shell command on ; & | and newlines outside quotes. `sh -c "..."` and `eval "..."` bodies are split too.
export function shellSegs(t, extra = '') {
  t = String(t); const out = []; let cur = '', q = null;
  const sep = new RegExp(`[;&|\\n${extra}]`);
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) { cur += c; if (c === '\\' && q === '"' && i + 1 < t.length) { cur += t[++i]; continue; } if (c === q) q = null; continue; }
    if (c === '\\' && i + 1 < t.length) { cur += c + t[++i]; continue; }
    if (c === "'" || c === '"') { q = c; cur += c; continue; }
    if (sep.test(c)) { out.push(cur); cur = ''; continue; }
    cur += c;
  }
  out.push(cur);
  const res = [];
  for (const s of out) {
    res.push(s);
    const m = s.match(/^\s*(?:(?:[\w.\/-]*\/)?(?:ba|z)?sh\s+-c|eval)\s+(["'])([\s\S]*)\1\s*$/);
    if (m) res.push(...shellSegs(m[2], extra));
  }
  return res;
}

// Quote aware: a # inside quotes is text.
export function stripShell(t) {
  t = String(t); let out = '', q = null;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) { out += c; if (c === '\\' && q === '"' && i + 1 < t.length) { out += t[++i]; continue; } if (c === q) q = null; continue; }
    if (c === '\\' && i + 1 < t.length) { out += c + t[++i]; continue; }
    if (c === "'" || c === '"') { q = c; out += c; continue; }
    if (c === '#' && (i === 0 || /\s/.test(t[i - 1]))) { while (i < t.length && t[i] !== '\n') i++; if (i < t.length) out += '\n'; continue; }
    out += c;
  }
  return out;
}

const Q = `\\\\?["'\`]`;
const GC = `Google(?:\\\\ | )Chrome(?!\\s*Beta|\\\\ Beta)`; // "Google Chrome", not "Google Chrome Beta"
export const TELL_GC = new RegExp(`tell application ${Q}Google Chrome${Q}`);
export const JXA_GC = new RegExp(`Application\\(\\s*${Q}Google Chrome${Q}\\s*\\)`);
const OPEN_A_GC = new RegExp(`(?:^|\\s)-[a-zA-Z]*a\\s*\\\\?["']?(?:/Applications/)?${GC}(?:\\.app)?\\\\?["']?(?=[\\s"'\`),\\]]|$)`);
const LEAD = /^\s*(?:(?:then|do|else|nohup|exec|time|command|sudo)\s+)*/;

// One shell command (or one line of a shell script). Returns a reason or null.
function shellOpen(t) {
  for (const seg of shellSegs(t)) {
    const s = seg.replace(LEAD, '');
    if (!/^(?:\/usr\/bin\/)?open\s/.test(s)) continue;
    if (/Chrome Beta/.test(s)) continue;
    const g = /g/.test((s.split(/\s--args\b/)[0].match(/(?:^|\s)-[a-zA-Z]+/g) || []).join('').replace(/-/g, ''));
    if (OPEN_A_GC.test(s)) return g ? 'open -g -a "Google Chrome" (the main Chrome, in the background)' : 'open -a "Google Chrome" (the main Chrome)' + FRONT;
    if (!/(?:^|\s)-[a-zA-Z]*[ab]\b/.test(s) && /["']?https?:\/\//.test(s)) return g ? 'open -g <url> (default browser = main Chrome)' : 'open <url> (opens in the default browser, which is the main Chrome)' + FRONT;
  }
  return null;
}

// Any browser opened in the front (focus), Beta and extra profiles included: `open -a/-na <browser>` without -g,
// or the browser binary run directly without --headless (macOS brings its window to the front).
const BROWSER = String.raw`(?:Google Chrome(?: Beta| Canary| Dev)?|Chromium|Safari|Firefox|Brave Browser|Microsoft Edge|Arc|Vivaldi|Opera)`;
const OPEN_BROWSER = new RegExp(String.raw`(?:^|\s)-[a-zA-Z]*a\s*\\?["']?(?:/Applications/)?${BROWSER}(?:\.app)?\\?["']?(?=[\s"']|$)`);
const BIN_BROWSER = new RegExp(String.raw`^["']?[^"'\s]*?(?:\\ |[^"'\s]| (?=[^"']*["']))*?\.app/Contents/MacOS/${BROWSER}["']?(?:\s|$)`);
export function bashBrowserFront(cmd) {
  const t = stripShell(cmd);
  for (const seg of shellSegs(t)) {
    const s = seg.replace(LEAD, '');
    if (/^(?:\/usr\/bin\/)?open\s/.test(s)) {
      const flags = (s.split(/\s--args\b/)[0].match(/(?:^|\s)-[a-zA-Z]+/g) || []).join('');
      if (OPEN_BROWSER.test(s) && !/g/.test(flags.replace(/-/g, ''))) {
        return 'open -a/-na of a browser without -g (opens the window in front and steals focus). Use open -g -na "Google Chrome Beta" --args ... (with -j it stays hidden)' + FRONT;
      }
    } else if (BIN_BROWSER.test(s) && !/--headless\b/.test(s)) {
      return 'browser binary run directly (on macOS the window comes to the front). Use open -g -na "Google Chrome Beta" --args <same flags>, or --headless' + FRONT;
    }
  }
  return null;
}


// opencli drives the main Chrome through its "Browser Bridge" extension: no `open -a`, no port 9222.
// Any subcommand is denied except help/version and the ones that never touch a browser.
const OPENCLI_SAFE = new Set(['list', 'validate', 'skills', 'completion', 'daemon', 'plugin', 'adapter', 'profile', 'doctor', 'help', 'external', 'convention-audit']);
const WRAP = /^(?:[A-Za-z_]\w*=\S*|env|nohup|exec|time|command|sudo|caffeinate|nice|op-env|xargs|then|do|else|\{|!|--)$/;
const opencliReason = sub => `opencli ${sub} (drives the main Chrome through the Browser Bridge extension, without opening anything the guard can see)`;
export function opencliShell(t) {
  for (const seg of shellSegs(t, '()`')) {
    let s = seg.replace(LEAD, '');
    const c = s.match(/^(?:[\w.\/-]*\/)?(?:ba|z)?sh\s+-c\s+["']?([\s\S]*)$/);
    if (c) s = c[1];
    const w = s.trim().split(/\s+/).map(x => x.replace(/^["']+|["']+$/g, '')).filter(Boolean);
    let i = 0;
    while (i < w.length && (WRAP.test(w[i]) || (/^g?timeout$/.test(w[i]) && (i += 1, w[i] && w[i].startsWith('-') && i++, true)))) i++;
    if (i >= w.length || w[i].split('/').pop() !== 'opencli') continue;
    let j = i + 1;
    while (j < w.length && w[j].startsWith('-')) { if (w[j] === '--profile') j++; else if (/^-(?:h|V)$|^--(?:help|version)$/.test(w[j])) return null; j++; }
    if (j >= w.length) return null;
    if (OPENCLI_SAFE.has(w[j])) return null;
    return opencliReason(w[j]);
  }
  return null;
}

const PORT_RE = new RegExp(`remote-debugging-port[= ]${NP}\\b|(?:127\\.0\\.0\\.1|localhost|\\[::1\\]):${NP}\\b`);

// Bash command. opts.chromeRunning: () => boolean (only called when needed).
export function bashNormalChrome(cmd, opts = {}) {
  const t = stripShell(cmd);
  const o = shellOpen(t) || opencliShell(t);
  if (o) return o;
  if (TELL_GC.test(t) && /\bactivate\b/.test(t)) return 'tell application "Google Chrome" ... activate (main Chrome)' + FRONT;
  if (/Application\(\s*\\?["']Google Chrome\\?["']\s*\)\.activate\(/.test(t)) return "Application('Google Chrome').activate() (main Chrome)" + FRONT;
  if (/python[\d.]*\b[\s\S]*(?:-m\s+webbrowser\b|\bwebbrowser\.(?:open|open_new|open_new_tab|get)\b)/.test(t)) return 'webbrowser.open (opens in the default browser, which is the main Chrome)' + FRONT;
  if (new RegExp(`remote-debugging-port[= ]${NP}\\b`).test(t) && new RegExp(GC).test(t)) return `main Chrome with --remote-debugging-port=${NP}`;
  if (new RegExp(`:${NP}/json/activate`).test(t)) return `port ${NP} /json/activate (main Chrome)` + FRONT;
  if (new RegExp(`BU_CDP_(?:URL|WS)=\\S*:${NP}\\b|:${NP}/json/new`).test(t)) return `port ${NP} (the main Chrome)`;
  if ((TELL_GC.test(t) || JXA_GC.test(t)) && /\bosascript\b/.test(t)) {
    const running = opts.chromeRunning ? opts.chromeRunning() : true;
    if (!running) return 'osascript on the main Chrome, which is closed: this launches Chrome and it restores dozens of tabs';
  }
  return null;
}

// Script/code text. Returns [{line, reason}] (1-based lines), comments ignored.
export function codeNormalChrome(text, file) {
  const raw = String(text);
  const lang = langOf(file, raw.slice(0, 200).split('\n')[0]);
  if (!lang) return [];
  const lines = stripCode(raw, lang).split('\n');
  const hits = [];
  const add = (i, reason) => { if (!hits.some(h => h.line === i + 1)) hits.push({ line: i + 1, reason }); };
  const near = (i, re) => lines.slice(i, i + 12).some(l => re.test(l));
  lines.forEach((l, i) => {
    if (!l.trim()) return;
    if (/\bchannel\s*[:=]\s*["'`]chrome["'`]/.test(l)) return add(i, "Playwright channel 'chrome' (the main Chrome)");
    if (/Google(?:\\ | )Chrome\.app/.test(l)) return add(i, 'Google Chrome.app path (the main Chrome)');
    if (/\bopen\b/.test(l) && OPEN_A_GC.test(l)) return add(i, 'open -a "Google Chrome" (the main Chrome)');
    if (/["']-a["']\s*,\s*["']Google Chrome["']/.test(l)) return add(i, 'open -a "Google Chrome" (the main Chrome)');
    if (TELL_GC.test(l) && near(i, /\bactivate\b/)) return add(i, 'tell application "Google Chrome" ... activate (main Chrome)' + FRONT);
    if (JXA_GC.test(l) && near(i, /\.activate\s*\(/)) return add(i, "Application('Google Chrome').activate() (main Chrome)" + FRONT);
    if (/\bwebbrowser\.(?:open|open_new|open_new_tab|get)\s*\(|-m\s+webbrowser\b/.test(l)) return add(i, 'webbrowser.open (default browser = main Chrome)' + FRONT);
    if (PORT_RE.test(l)) return add(i, `port ${NP} (the main Chrome with debugging)`);
    if (lang === 'sh') { const o = shellOpen(l) || bashBrowserFront(l) || opencliShell(l); if (o) return add(i, o); }
    if (lang !== 'sh' && /\bopencli\b/.test(l)) {
      const m = l.match(/["'`]opencli["'`]\s*,\s*["'`]?([a-z][\w-]*)/i) ||
        (/\b(?:exec\w*|spawn\w*|system|Popen|check_call|check_output|call|run|\$)\s*[(`]/.test(l) && l.match(/["'`]opencli\s+([a-z][\w-]*)/i));
      if (m && !OPENCLI_SAFE.has(m[1])) return add(i, opencliReason(m[1]));
    }
    if (/Google\/Chrome\/DevToolsActivePort/.test(l)) return add(i, 'main Chrome DevToolsActivePort (connects to the main Chrome)');
    const execCall = /\b(?:exec\w*|spawn\w*|system|Popen|check_call|check_output|call|run|\$)\s*[(`]/.test(l);
    if (execCall && /["'`]open\s+(?:-g\s+)?(?:["']?https?:\/\/|\$\{|["'`]\s*\+)/.test(l)) return add(i, 'open <url> (default browser = main Chrome)' + FRONT);
    if (execCall && /\[\s*["']open["']\s*,\s*(?:f?["']https?:|[A-Za-z_.]*(?:url|link|href)\w*\s*[\],])/i.test(l)) return add(i, 'open <url> (default browser = main Chrome)' + FRONT);
  });
  return hits;
}

// Exceptions: one path prefix per line (~ allowed, # comments).
export function loadAllow(file) {
  const f = file || process.env.CHROME_FOCUS_ALLOW_FILE || path.join(os.homedir(), '.config', 'chrome-focus-guard', 'allow.txt');
  let txt = '';
  try { txt = fs.readFileSync(f, 'utf8'); } catch (_) { return []; }
  return txt.split('\n').map(l => l.replace(/#.*/, '').trim()).filter(Boolean)
    .map(l => (l.startsWith('~/') ? path.join(os.homedir(), l.slice(2)) : l));
}
const slash = s => String(s).replace(/\\/g, '/');
export const isAllowed = (p, list) => { p = slash(p); return list.map(slash).some(a => p === a || p.startsWith(a.endsWith('/') ? a : a + '/')); };

export function chromeRunning() {
  const f = process.env.CHROME_FOCUS_CHROME_RUNNING;
  if (f === '1') return true;
  if (f === '0') return false;
  try { return spawnSync('pgrep', ['-x', 'Google Chrome'], { timeout: 1500 }).status === 0; } catch (_) { return false; }
}
