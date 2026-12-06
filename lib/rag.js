'use strict';
// Retrieval over a scam-pattern knowledge base.
//  - Lexical engine (always on): TF-IDF over words, bigrams and character 4-grams, cosine similarity.
//  - Semantic engine (when a Gemini key exists): gemini embeddings, cached on disk.
// The two scores are blended, so retrieval works offline and gets better with a key.
const fs = require('fs');
const path = require('path');
const cfg = require('./config');

const PATTERNS = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'scam_patterns.json'), 'utf8'));
const STOP = new Set('the a an and or to of in on for is are was be your you we our it this that with at by from as have has will not can if so do'.split(' '));

function features(text) {
  const words = (String(text || '').toLowerCase().match(/[\p{L}\p{N}]+/gu) || []);
  const f = new Map();
  const bump = k => f.set(k, (f.get(k) || 0) + 1);
  const keep = words.filter(w => !STOP.has(w));
  for (const w of keep) bump('w:' + w);
  for (let i = 0; i < keep.length - 1; i++) bump('b:' + keep[i] + ' ' + keep[i + 1]);
  for (const w of keep) if (w.length >= 5) for (let i = 0; i + 4 <= w.length; i++) bump('c:' + w.slice(i, i + 4));
  return f;
}
const docText = p => [p.name, p.description, p.example, p.kw].join(' ');

const docs = PATTERNS.map(p => features(docText(p)));
const df = new Map();
for (const d of docs) for (const k of d.keys()) df.set(k, (df.get(k) || 0) + 1);
const N = docs.length;
const idf = k => Math.log((N + 1) / ((df.get(k) || 0) + 1)) + 1;
function vec(f) {
  const v = new Map();
  let norm = 0;
  for (const [k, c] of f) { const w = (1 + Math.log(c)) * idf(k); v.set(k, w); norm += w * w; }
  return { v, norm: Math.sqrt(norm) || 1 };
}
const docVecs = docs.map(vec);
function cosLex(q, d) {
  let dot = 0;
  const [small, big] = q.v.size < d.v.size ? [q.v, d.v] : [d.v, q.v];
  for (const [k, w] of small) { const o = big.get(k); if (o) dot += w * o; }
  return dot / (q.norm * d.norm);
}

// ---- Gemini embeddings (optional) ----
const cacheFile = path.join(__dirname, '..', 'data', '.embeddings-' + cfg.gemini.embedModel.replace(/[^\w.-]/g, '_') + '.json');
let docEmb = null;
let embState = 'unknown'; // unknown | ready | off | failed

async function embedBatch(texts, taskType) {
  const res = await fetch(`${cfg.gemini.base}/models/${cfg.gemini.embedModel}:batchEmbedContents`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-goog-api-key': cfg.gemini.key }, signal: AbortSignal.timeout(20000),
    body: JSON.stringify({ requests: texts.map(t => ({ model: 'models/' + cfg.gemini.embedModel, content: { parts: [{ text: t.slice(0, 2000) }] }, taskType, outputDimensionality: 768 })) }),
  });
  if (!res.ok) throw new Error('embed HTTP ' + res.status);
  const j = await res.json();
  return (j.embeddings || []).map(e => e.values);
}
async function ensureDocEmbeddings() {
  if (cfg.provider() !== 'gemini') { embState = 'off'; return false; }
  if (embState === 'ready') return true;
  if (embState === 'failed') return false;
  try {
    try { const c = JSON.parse(fs.readFileSync(cacheFile, 'utf8')); if (c.n === PATTERNS.length && c.sig === sig()) { docEmb = c.vecs; embState = 'ready'; return true; } } catch { /* no cache */ }
    const out = [];
    const texts = PATTERNS.map(docText);
    for (let i = 0; i < texts.length; i += 50) out.push(...await embedBatch(texts.slice(i, i + 50), 'RETRIEVAL_DOCUMENT'));
    docEmb = out;
    try { fs.writeFileSync(cacheFile, JSON.stringify({ n: PATTERNS.length, sig: sig(), vecs: out })); } catch { /* read-only fs */ }
    embState = 'ready';
    return true;
  } catch (e) { embState = 'failed'; console.warn('[rag] embeddings unavailable:', e.message); return false; }
}
const sig = () => String(PATTERNS.map(docText).join('').length);
function cosDense(a, b) {
  let d = 0, na = 0, nb = 0;
  for (let i = 0; i < a.length; i++) { d += a[i] * b[i]; na += a[i] * a[i]; nb += b[i] * b[i]; }
  return d / (Math.sqrt(na) * Math.sqrt(nb) || 1);
}

const clamp01 = x => Math.max(0, Math.min(1, x));
// Calibration: raw cosine -> 0..1 "closeness". Tuned on tests/eval_set.json.
const calLex = s => clamp01((s - 0.08) / 0.32);
const calSem = s => clamp01((s - 0.55) / 0.25);

async function search(query, k = 3) {
  const q = vec(features(query));
  let semScores = null;
  if (await ensureDocEmbeddings()) {
    try {
      const [qe] = await embedBatch([query], 'RETRIEVAL_QUERY');
      semScores = docEmb.map(d => cosDense(qe, d));
    } catch { semScores = null; }
  }
  const rows = PATTERNS.map((p, i) => {
    const lex = calLex(cosLex(q, docVecs[i]));
    const sem = semScores ? calSem(semScores[i]) : null;
    const sim = sem == null ? lex : 0.4 * lex + 0.6 * sem;
    return { id: p.id, name: p.name, type: p.type, benign: !!p.benign, severity: p.severity, description: p.description, advice: p.advice, similarity: sim, engine: semScores ? 'semantic+lexical' : 'lexical' };
  }).sort((a, b) => b.similarity - a.similarity);
  return rows.slice(0, k).map(r => ({ ...r, similarity: Math.round(r.similarity * 100) / 100 }));
}

// Score S (0..100) from retrieval results: how strongly the input resembles known scams.
function scoreFromMatches(matches) {
  if (!matches.length) return { S: 0, top: null };
  const top = matches[0];
  if (top.benign) return { S: 0, top, benign: top.similarity >= 0.35 };
  const sevBoost = { critical: 1.1, high: 1, medium: 0.85, low: 0.6 }[top.severity] || 1;
  return { S: Math.round(Math.min(100, top.similarity * 100 * sevBoost)), top };
}

module.exports = { search, scoreFromMatches, PATTERNS, ensureDocEmbeddings };
