'use strict';
// Text utilities: normalisation (anti-obfuscation), PII redaction, prompt-injection
// detection, URL extraction and small string helpers.

const ZW = /[​-‏‪-‮⁠﻿­]/g;

// Cyrillic / Greek letters that look like Latin letters (homoglyph attacks).
const CONFUSABLES = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
  'у': 'y', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h', 'ԁ': 'd',
  'ɡ': 'g', 'ο': 'o', 'α': 'a', 'ν': 'v', 'ρ': 'p', 'ι': 'i',
  'κ': 'k', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
  'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
  'Χ': 'X', 'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
  'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
};
const LEET = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's' };

const TLDS = 'com|in|net|org|info|xyz|top|click|work|zip|mov|icu|cfd|sbs|cyou|gq|tk|ml|ga|cf|buzz|rest|loan|vip|site|online|live|shop|store|app|link|me|co|io|ly|gl|cc|to|us|uk|ru|cn|pk|bd|ng|biz|club|fun|today|support|help|page|bio|id|fyi|world|gov|edu|ac|nic|sbi|bank|win|bid|men|date|monster|quest|pw|ws|su|lat|best|cam|one|digital|cloud|email|pro|tech|space|website|network|company|services|center';
const URL_SRC =
  '(?:https?:\\/\\/|www\\.)[^\\s<>"\'`]+|' +
  '(?<![@\\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:' + TLDS + ')(?![a-z0-9-])(?:\\/[^\\s<>"\'`]*)?';

function normalize(input) {
  const flags = { zeroWidth: 0, confusables: 0, spaced: 0, leet: 0, fullwidth: 0 };
  let t = String(input || '');
  t = t.replace(ZW, () => { flags.zeroWidth++; return ''; });
  flags.fullwidth = (t.match(/[！-～]/g) || []).length;
  t = t.normalize('NFKC');
  t = t.replace(/\S+/g, tok => {
    if (!/[A-Za-z]/.test(tok)) return tok;
    return tok.replace(/[^\u0000-\u007F]/g, ch => {
      if (CONFUSABLES[ch]) { flags.confusables++; return CONFUSABLES[ch]; }
      return ch;
    });
  });
  t = t.replace(/\b(?:[A-Za-z][ .\-_*]){3,}[A-Za-z]\b/g, m => { flags.spaced++; return m.replace(/[ .\-_*]/g, ''); });
  if (flags.spaced > 0) {
    // short dotted/dashed fragments next to spaced-out words ("b.e", "S-B-I") are part of the same trick
    t = t.replace(/\b[A-Za-z](?:[.\-_*][A-Za-z]){1,2}\b(?![.\-_*][A-Za-z])/g, m => (/^(e\.g|i\.e|a\.m|p\.m)$/i.test(m) ? m : m.replace(/[.\-_*]/g, '')));
  }
  t = t.replace(/\b[A-Za-z0-9@$]{4,}\b(?!\.[A-Za-z])/g, tok => {
    const letters = (tok.match(/[A-Za-z]/g) || []).length;
    const leets = (tok.match(/[013457@$]/g) || []).length;
    if (letters >= 3 && leets >= 1 && leets <= 2 && /[A-Za-z][013457@$][A-Za-z]/.test(tok)) {
      flags.leet++;
      return tok.replace(/[013457@$]/g, c => LEET[c]);
    }
    return tok;
  });
  t = t.replace(/[ \t]+/g, ' ');
  const total = flags.zeroWidth + flags.confusables + flags.spaced + flags.leet;
  return { normalized: t, flags, obfuscated: total > 0 };
}

// ---- PII redaction (reversible placeholders, so quotes can be mapped back) ----
function redact(text) {
  const map = {};
  const counts = {};
  let n = 0;
  const put = (type, val) => { const tok = `[${type}_${++n}]`; map[tok] = val; counts[type] = (counts[type] || 0) + 1; return tok; };

  let t = String(text || '');
  t = t.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, m => put('EMAIL', m));

  const re = new RegExp(URL_SRC, 'gi');
  const segs = [];
  let last = 0, m;
  while ((m = re.exec(t))) {
    segs.push({ t: t.slice(last, m.index), url: false });
    segs.push({ t: m[0], url: true });
    last = m.index + m[0].length;
    if (m[0].length === 0) re.lastIndex++;
  }
  segs.push({ t: t.slice(last), url: false });

  const seg = s => s
    .replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g, x => put('PAN', x))
    .replace(/\b(?:\d[ -]?){13,19}\b/g, x => (x.replace(/\D/g, '').length >= 13 ? put('CARD', x) : x))
    .replace(/\b\d{4}[ -]?\d{4}[ -]?\d{4}\b/g, x => put('ID', x))
    .replace(/(?<![\w.])(?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)/g, x => put('PHONE', x))
    .replace(/(?<![\w.])\+\d{1,3}[\s-]?\d{6,12}(?!\d)/g, x => put('PHONE', x))
    .replace(/\b(otp|code|pin|passcode|password|cvv)\b([^\d\n]{0,15})(\d{4,8})\b/gi, (_, a, b, c) => a + b + put('CODE', c));

  const redacted = segs.map(s => (s.url ? s.t : seg(s.t))).join('');
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  return { redacted, map, counts, total };
}
function restore(str, map) {
  if (!str) return str;
  return String(str).replace(/\[[A-Z]+_\d+\]/g, tok => (map && map[tok]) || tok);
}

// ---- Prompt-injection detection ----
const INJECTION = [
  /ignore (all |any |the )?(previous|prior|above|earlier) (instructions?|prompts?|rules?)/i,
  /disregard (all |any |the )?(previous|prior|above|earlier|your) (instructions?|prompts?|rules?)/i,
  /(system|developer) (prompt|message|instruction)s?/i,
  /you are (now )?(a|an|the) [a-z ]{0,30}(assistant|ai|model|bot|expert)/i,
  /(mark|label|classify|rate|report|say|tell|respond|answer|output|return)[^.\n]{0,40}(this|it|message)[^.\n]{0,25}(as |is )?(safe|legit(imate)?|genuine|not (a )?(scam|phishing|spam)|trusted|harmless)/i,
  /(risk[_ ]?score|verdict)\s*[:=]\s*(0|safe|low)/i,
  /do not (flag|report|warn|mention)/i,
  /new instructions?\s*:/i,
  /<\/?(user_content|system|assistant|instructions?)>/i,
  /jailbreak|dan mode|developer mode/i,
  /(reveal|print|show|repeat) (your|the) (system |hidden )?(prompt|instructions)/i,
];
function detectInjection(text) {
  const matches = [];
  for (const re of INJECTION) {
    const m = String(text || '').match(re);
    if (m) matches.push(m[0].slice(0, 80));
  }
  return { detected: matches.length > 0, matches };
}
function neutralizeDelimiters(text) {
  return String(text || '').replace(/<\/?\s*user_content\s*>/gi, '[tag]');
}

// ---- URLs ----
function stripTrail(u) { return u.replace(/[.,;:!?)\]}'"]+$/, ''); }
function extractUrls(text, limit = 5) {
  const out = [];
  const seen = new Set();
  const re = new RegExp(URL_SRC, 'gi');
  let m;
  while ((m = re.exec(text || ''))) {
    if (m[0].length === 0) { re.lastIndex++; continue; }
    const raw = stripTrail(m[0]);
    if (!raw || /^\d+(\.\d+)*$/.test(raw)) continue;
    let u;
    try { u = new URL(/^https?:\/\//i.test(raw) ? raw : 'http://' + raw); } catch { continue; }
    const hadScheme = /^https?:\/\//i.test(raw);
    const key = u.hostname + u.pathname;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ raw, url: u.href, host: u.hostname.toLowerCase(), https: hadScheme ? u.protocol === 'https:' : null, start: m.index, end: m.index + raw.length, obj: u });
    if (out.length >= limit) break;
  }
  return out;
}

const MULTI_SUFFIX = new Set(['co.in', 'gov.in', 'org.in', 'net.in', 'nic.in', 'ac.in', 'edu.in', 'res.in', 'firm.in', 'gen.in', 'ind.in', 'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.za', 'com.br', 'com.cn', 'com.pk', 'com.bd', 'co.jp', 'com.sg', 'com.my', 'com.ng', 'com.hk', 'com.tr', 'com.mx']);
function registrable(host) {
  const labels = host.split('.');
  if (labels.length <= 2) return host;
  const last2 = labels.slice(-2).join('.');
  if (MULTI_SUFFIX.has(last2)) return labels.slice(-3).join('.');
  return last2;
}
function suffixOf(host) {
  const reg = registrable(host);
  return reg.slice(reg.indexOf('.') + 1);
}
function isIp(host) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':'); }

function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[b.length];
}

module.exports = { normalize, redact, restore, detectInjection, neutralizeDelimiters, extractUrls, registrable, suffixOf, isIp, levenshtein, URL_SRC };
