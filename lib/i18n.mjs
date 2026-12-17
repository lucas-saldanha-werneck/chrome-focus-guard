// Language of the texts the guard shows (the denial and the question Claude is told to ask).
// Order: CHROME_FOCUS_LANG, then "language" in ~/.config/chrome-focus-guard/config.json (CHROME_FOCUS_CONFIG
// overrides the path), then the system language (macOS AppleLanguages, else LC_ALL/LANG), else English.
// Supported: "en" (default) and "pt". Parsing of the user's answer accepts both languages whatever this says.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const norm = v => { const s = String(v || '').trim().toLowerCase(); return s.startsWith('pt') ? 'pt' : s ? 'en' : ''; };
let cached;
export function lang() {
  if (cached) return cached;
  let l = norm(process.env.CHROME_FOCUS_LANG);
  if (!l) {
    try {
      const f = process.env.CHROME_FOCUS_CONFIG || path.join(os.homedir(), '.config', 'chrome-focus-guard', 'config.json');
      l = norm(JSON.parse(fs.readFileSync(f, 'utf8')).language);
    } catch (_) {}
  }
  if (!l && process.platform === 'darwin') {
    try {
      const r = spawnSync('defaults', ['read', '-g', 'AppleLanguages'], { encoding: 'utf8', timeout: 1500 });
      const m = String(r.stdout || '').match(/"?([A-Za-z]{2}[-_A-Za-z]*)"?\s*[,)]/);
      if (m) l = norm(m[1]);
    } catch (_) {}
  }
  if (!l) l = norm(process.env.LC_ALL || process.env.LC_MESSAGES || process.env.LANG);
  return (cached = l || 'en');
}

const RUNG_LABEL = {
  en: { beta: 'Chrome Beta in the background', 'beta-foco': 'Chrome Beta with focus', normal: 'main Chrome', 'normal-foco': 'main Chrome with focus' },
  pt: { beta: 'Chrome Beta em segundo plano', 'beta-foco': 'Chrome Beta com foco', normal: 'Chrome normal', 'normal-foco': 'Chrome normal com foco' },
};
const RUNG_QUESTION = {
  en: {
    beta: 'Allow this computer\'s Chrome Beta in the background for <what>? tried: VPS (<error>)',
    'beta-foco': 'Allow Chrome Beta with focus for <what>? tried: VPS (<error>), Chrome Beta in the background (<error>)',
    normal: 'Allow the main Chrome for <what>? tried: VPS (<error>), Chrome Beta (<error>), Chrome Beta with focus (<error>)',
    'normal-foco': 'Allow the main Chrome with focus for <what>? tried: VPS (<error>), Chrome Beta (<error>), main Chrome in the background (<error>)',
  },
  pt: {
    beta: 'Liberar o Chrome Beta do Mac em segundo plano para <o quê>? tentei: VPS (<erro>)',
    'beta-foco': 'Liberar o Chrome Beta com foco para <o quê>? tentei: VPS (<erro>), Chrome Beta em segundo plano (<erro>)',
    normal: 'Liberar o Chrome normal para <o quê>? tentei: VPS (<erro>), Chrome Beta (<erro>), Chrome Beta com foco (<erro>)',
    'normal-foco': 'Liberar o Chrome normal com foco para <o quê>? tentei: VPS (<erro>), Chrome Beta (<erro>), Chrome normal em segundo plano (<erro>)',
  },
};
const RUNG_OPTION = {
  en: { beta: 'Yes, allow Chrome Beta once', 'beta-foco': 'Yes, allow Chrome Beta with focus once', normal: 'Yes, allow the main Chrome once', 'normal-foco': 'Yes, allow the main Chrome with focus once' },
  pt: { beta: 'Sim, liberar Chrome Beta 1 vez', 'beta-foco': 'Sim, liberar Chrome Beta com foco 1 vez', normal: 'Sim, liberar Chrome normal 1 vez', 'normal-foco': 'Sim, liberar Chrome normal com foco 1 vez' },
};
const RUNG_OPTION_SESSION = {
  en: { beta: 'Yes, allow Chrome Beta for this session', 'beta-foco': 'Yes, allow Chrome Beta with focus for this session', normal: 'Yes, allow the main Chrome for this session', 'normal-foco': 'Yes, allow the main Chrome with focus for this session' },
  pt: { beta: 'Sim, liberar Chrome Beta nesta sessão', 'beta-foco': 'Sim, liberar Chrome Beta com foco nesta sessão', normal: 'Sim, liberar Chrome normal nesta sessão', 'normal-foco': 'Sim, liberar Chrome normal com foco nesta sessão' },
};
export const optionSession = r => RUNG_OPTION_SESSION[lang()][r];
export const label = r => RUNG_LABEL[lang()][r];
export const question = r => RUNG_QUESTION[lang()][r];
export const option = r => RUNG_OPTION[lang()][r];
export const NO = () => (lang() === 'pt' ? 'Não' : 'No');

const T = {
  en: {
    server: '<server>',
    noAnswer: l => `no answer from the user to an AskUserQuestion about "${l}" in the last 10 min`,
    tooOld: 'the user\'s answer is older than 10 min: ask again',
    notYes: a => `the user answered "${a}" (not "Yes")`,
    noTried: (m, q) => `the question does not say what was tried. Missing: the word "tried:" followed by "VPS"${m ? ' and "Beta"' : ''}. Ask again with this text (it passes the check), replacing <what> and each <error> with the real topic and the real errors: ${q}`,
    used: 'that answer already unlocked 1 use: ask again',
    steal: '\nWithout focus on this computer, if you reach that rung: a tab with Target.createTarget {background:true}, text by JS in evaluate, keys by Input.dispatchKeyEvent on the tab\'s session.',
    opencli: '\nopencli uses the Browser Bridge extension of the main Chrome.',
    subYes: 'You are a subagent and have no AskUserQuestion: ',
    subNo: 'Subagent (no AskUserQuestion): ',
    deny: ({ reason, rung, opencli, vps, extra, port, ladder, question, option, optionSession, no, steal, sub, refused }) =>
`Blocked (chrome-focus-guard): ${reason}. Rung needed: ${rung}.${opencli}
Rule: robot and agent browsers run on the VPS ${vps} first. On this computer, nothing without the user's approval.
1. VPS (default), one of these:
   - right there: ssh ${vps} '...'${extra}. A command through ssh ${vps} is not blocked.
   - from here, through the tunnel: CHROME_REAL_REMOTE=1 <web-unlock>/bin/chrome-real.sh start "<url>". With the tunnel up, port ${port} on this computer is the VPS's Chrome, and agent-browser --cdp ${port}, cdp.mjs and connectOverCDP pass.
2. Only if the VPS cannot do it (a login that exists only on this computer, the Keychain, a local file): ask the user for one rung at a time, in this order:
   ${ladder}
   This command needs: ${rung}. Ask with AskUserQuestion, saying what you tried, for example:
   "${question}"
   Options: "${option}", "${optionSession}" and "${no}". With the first "Yes", run the same command again within 10 min (valid for 1 use). The session answer unlocks this rung and every lower one until the session ends or /clear starts a new one: do not ask again for them in this session.${steal}
${sub}stop here and return to the main session the ready question above and what you tried on the VPS. The main session asks the user and tells you to go on; the answer in the main session's chat counts for the subagent.
Robot (claude -p): nobody can answer, so it does not unlock; use the VPS.${refused ? `\nUnlock refused: ${refused}.` : ''}`,
    tamper: t => `Blocked (chrome-focus-guard): do not write to ${t} (session transcript or guard state). That would fake the approval. Reading (cat, grep, tail, jq) is fine.`,
    tamperName: 'transcript/guard state',
    file: f => `in the file ${f}`,
    steals: (f, port, call) => `the file ${f} talks to this computer's Chrome (port ${port}) and uses ${call}, which brings Chrome to the front`,
    inCmd: ', in the command',
    inScript: s => `, in the script ${s}`,
  },
  pt: {
    server: '<servidor>',
    noAnswer: l => `nenhuma resposta do usuário a uma AskUserQuestion sobre "${l}" nos últimos 10 min`,
    tooOld: 'a resposta do usuário tem mais de 10 min: pergunte de novo',
    notYes: a => `o usuário respondeu "${a}" (não é "Sim")`,
    noTried: (m, q) => `a pergunta não diz o que foi tentado. Falta: a palavra "tentei:" seguida de "VPS"${m ? ' e "Beta"' : ''}. Pergunte de novo com este texto (passa na checagem), trocando <o quê> e cada <erro> pelo assunto e pelos erros reais: ${q}`,
    used: 'essa resposta do usuário já liberou 1 uso: pergunte de novo',
    steal: '\nSem foco neste computador, se chegar a esse degrau: aba com Target.createTarget {background:true}, texto por JS no evaluate, tecla por Input.dispatchKeyEvent na sessão da aba.',
    opencli: '\nopencli usa a extensão Browser Bridge do Chrome normal.',
    subYes: 'Você é um subagente e não tem AskUserQuestion: ',
    subNo: 'Subagente (sem AskUserQuestion): ',
    deny: ({ reason, rung, opencli, vps, extra, port, ladder, question, option, optionSession, no, steal, sub, refused }) =>
`Bloqueado (chrome-focus-guard): ${reason}. Degrau pedido: ${rung}.${opencli}
Regra: navegador de robô e agente roda na VPS ${vps} primeiro. Neste computador, nada sem o usuário liberar.
1. VPS (padrão), uma destas:
   - lá mesmo: ssh ${vps} '...'${extra}. Comando via ssh ${vps} não é bloqueado.
   - daqui, pelo túnel: CHROME_REAL_REMOTE=1 <web-unlock>/bin/chrome-real.sh start "<url>". Com o túnel de pé, a porta ${port} deste computador é o Chrome da VPS e agent-browser --cdp ${port}, cdp.mjs e connectOverCDP passam.
2. Só se a VPS não der (login que só existe neste computador, Keychain, arquivo local): peça ao usuário um degrau por vez, nesta ordem:
   ${ladder}
   Este comando precisa de: ${rung}. Pergunte com AskUserQuestion, dizendo o que tentou, por exemplo:
   "${question}"
   Opções: "${option}", "${optionSession}" e "${no}". Com o primeiro "Sim", rode o mesmo comando de novo em até 10 min (vale 1 uso). A resposta "nesta sessão" libera este degrau e todos os menores até a sessão acabar ou um /clear abrir outra: não pergunte de novo por eles nesta sessão.${steal}
${sub}pare aqui e devolva à sessão principal a pergunta pronta acima e o que tentou na VPS. A principal pergunta ao usuário e manda seguir; a resposta dele no chat da principal vale para o subagente.
Robô (claude -p): não tem quem responda, então não libera; use a VPS.${refused ? `\nLiberação recusada: ${refused}.` : ''}`,
    tamper: t => `Bloqueado (chrome-focus-guard): não escreva em ${t} (transcript da sessão ou estado do guard). Isso falsificaria a liberação. Ler (cat, grep, tail, jq) pode.`,
    tamperName: 'transcript/estado do guard',
    file: f => `no arquivo ${f}`,
    steals: (f, port, call) => `o arquivo ${f} fala com o Chrome deste computador (porta ${port}) e usa ${call}, que traz o Chrome para a frente`,
    inCmd: ', no comando',
    inScript: s => `, no script ${s}`,
  },
};
export const tr = () => T[lang()];
