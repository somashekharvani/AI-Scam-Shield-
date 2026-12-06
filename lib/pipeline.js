'use strict';
// The analysis pipeline. Five stages:
//  1 extract & normalise  2 gather evidence (parallel)  3 reasoning (LLM + agent)  4 risk fusion  5 explain & guide
const crypto = require('crypto');
const cfg = require('./config');
const T = require('./text');
const { runRules, analyzeHeaders } = require('./rules');
const urlintel = require('./urlintel');
const rag = require('./rag');
const llm = require('./llm');
const { fuse, band } = require('./fusion');
const local = require('./local');
const I = require('./i18n');

const cache = new Map();
const CACHE_TTL = 10 * 60 * 1000;
const sevRank = { high: 3, medium: 2, low: 1, info: 0 };

function makeTools(redactedMap) {
  const offline = cfg.intelOffline;
  const okUrl = u => typeof u === 'string' && /^https?:\/\//i.test(u) && u.length < 500;
  return {
    check_url_reputation: async ({ url }) => {
      if (!okUrl(url)) return { error: 'invalid url' };
      if (offline) return { note: 'offline mode' };
      const [sb, vt] = await Promise.all([urlintel.safeBrowsing(url), urlintel.virusTotal(url)]);
      return { safe_browsing: sb.ok ? { flagged: sb.flagged, threats: sb.threats } : { unavailable: true }, virustotal: vt.ok && !vt.pending ? { malicious: vt.malicious, suspicious: vt.suspicious, harmless: vt.harmless } : { unavailable: true } };
    },
    lookup_domain: async ({ domain }) => {
      if (typeof domain !== 'string' || !/^[a-z0-9.-]{3,100}$/i.test(domain)) return { error: 'invalid domain' };
      if (offline) return { note: 'offline mode' };
      const [rdap, dns, tls] = await Promise.all([urlintel.rdapLookup(T.registrable(domain.toLowerCase())), urlintel.dnsCheck(domain), urlintel.tlsCheck(domain)]);
      return { age_days: rdap.ageDays ?? null, registrar: rdap.registrar || null, resolves: dns.resolves ?? null, cert_age_days: tls.ageDays ?? null, cert_valid: tls.authorized ?? null };
    },
    expand_short_url: async ({ url }) => {
      if (!okUrl(url)) return { error: 'invalid url' };
      if (offline) return { note: 'offline mode' };
      const r = await urlintel.expandRedirects(url);
      return { final_url: r.final, hops: (r.chain || []).length };
    },
    find_similar_scams: async ({ query }) => {
      const m = await rag.search(String(query || '').slice(0, 400), 3);
      return m.map(x => ({ name: x.name, similarity: x.similarity, legit_pattern: x.benign }));
    },
  };
}

function mergeHighlights(list, textLen) {
  const items = list.filter(h => h.start >= 0 && h.end > h.start && h.end <= textLen).sort((a, b) => a.start - b.start || b.end - a.end);
  const out = [];
  for (const h of items) {
    const last = out[out.length - 1];
    if (last && h.start < last.end) {
      last.end = Math.max(last.end, h.end);
      if ((sevRank[h.severity] || 0) > (sevRank[last.severity] || 0)) last.severity = h.severity;
      if (h.reason && !last.reason.includes(h.reason)) last.reason += ' | ' + h.reason;
    } else out.push({ ...h });
  }
  return out;
}

function findQuote(text, quote) {
  if (!quote || quote.length < 3) return null;
  const i = text.toLowerCase().indexOf(quote.toLowerCase());
  return i >= 0 ? { start: i, end: i + quote.length } : null;
}

async function analyze(input) {
  const t0 = Date.now();
  const timings = {};
  const mark = (k, t) => { timings[k] = Date.now() - t; };
  const lang = /^[a-z]{2}$/.test(String(input.lang || '')) ? input.lang : 'en';
  const uiLang = I.norm(lang);
  const simple = !!input.simple;
  const providerName = cfg.provider();

  // ---- Stage 1: extract & normalise ----
  let s = Date.now();
  let text = String(input.text || '').slice(0, cfg.maxInput);
  let imageInfo = null;
  if (input.image) {
    if (providerName === 'none') { const e = new Error('Screenshot analysis needs an AI key (Gemini). Paste the text of the message instead, or add a key in the .env file.'); e.code = 'NEEDS_KEY'; throw e; }
    imageInfo = await llm.extractFromImage(input.image);
    text = (text.trim() ? text.trim() + '\n' : '') + imageInfo.text;
  }
  text = text.slice(0, cfg.maxInput);
  if (!text.trim()) { const e = new Error('Please paste a message, link or email, or upload a screenshot.'); e.code = 'EMPTY'; throw e; }

  const key = crypto.createHash('sha1').update(text + '|' + lang + '|' + simple + '|' + providerName).digest('hex');
  const hit = cache.get(key);
  if (hit && Date.now() - hit.t < CACHE_TTL) return { ...hit.v, cached: true };

  const norm = T.normalize(text);
  const inj = T.detectInjection(text + '\n' + norm.normalized);
  const red = T.redact(text);
  let urls = T.extractUrls(text);
  if (!urls.length) { const alt = T.extractUrls(norm.normalized); if (alt.length) urls = alt.map(u => ({ ...u, start: -1, end: -1 })); }
  const headers = analyzeHeaders(text);
  mark('extract', s);

  // ---- Stage 2: evidence in parallel ----
  s = Date.now();
  const [ragMatches, urlResults] = await Promise.all([
    rag.search(T.neutralizeDelimiters(red.redacted), 3).catch(() => []),
    Promise.all(urls.map(u => urlintel.analyzeUrl(u).catch(e => ({ url: u.url, raw: u.raw, host: u.host, evidence: [], D: 0, U: null, static: urlintel.staticAnalysis(u), error: e.message })))),
  ]);
  const rules = runRules({ original: text, normalized: norm.normalized, urls, flags: norm.flags, headers });
  const ragScore = rag.scoreFromMatches(ragMatches);
  mark('evidence', s);

  const D = urlResults.length ? Math.max(...urlResults.map(u => u.D || 0)) : null;
  const Us = urlResults.map(u => u.U).filter(x => x != null);
  const U = Us.length ? Math.max(...Us) : null;
  const K = rules.K;
  const S = ragScore.S;

  // floors / caps (documented overrides)
  const has = id => rules.hits.some(h => h.id === id);
  const brandBad = urlResults.some(u => u.static && u.static.brand && ['brand-in-domain', 'typosquat'].includes(u.static.brand.kind));
  const anyHit = (...ids) => ids.some(has);
  const floors = [];
  if (U === 100) floors.push({ min: 90, reason: 'A security service (Google Safe Browsing / VirusTotal) flags a link in this message' });
  else if (U != null && U >= 80) floors.push({ min: 75, reason: 'Several security engines flag a link in this message' });
  if (has('digital_arrest')) floors.push({ min: 85, reason: 'Matches the "digital arrest" fraud script' });
  if (brandBad && K >= 14) floors.push({ min: 78, reason: 'Lookalike of a known brand combined with scam wording' });
  if (has('otp_request')) floors.push({ min: 70, reason: 'Asks you to share a code, PIN or password' });
  if (has('apk_remote')) floors.push({ min: 70, reason: 'Asks you to install an app or remote-access tool' });
  if (has('upi_refund')) floors.push({ min: 70, reason: 'UPI refund / collect-request trick' });
  if (has('advance_fee') && anyHit('reward_lottery', 'job_scam', 'loan_scam', 'delivery', 'legal_threat')) floors.push({ min: 70, reason: 'Asks for a fee before giving a prize, job, loan or parcel' });
  if (has('pay_individual') && anyHit('legal_threat', 'delivery', 'threat_block', 'utility_bill')) floors.push({ min: 70, reason: 'Threat combined with a request to pay a private person' });
  if (anyHit('threat_block', 'utility_bill', 'legal_threat', 'delivery') && has('contact_number')) floors.push({ min: 70, reason: 'A threat combined with a personal phone number to call' });
  if (has('job_scam') && anyHit('contact_number', 'advance_fee', 'money_request', 'urgency')) floors.push({ min: 65, reason: 'Too-good job offer combined with contact or payment pressure' });
  if (has('family_emergency') && anyHit('money_request', 'pay_individual', 'contact_number')) floors.push({ min: 65, reason: 'Family-impersonation message asking for money' });
  if (has('investment') && anyHit('urgency', 'contact_number', 'money_request')) floors.push({ min: 65, reason: 'Guaranteed-returns pitch with pressure to join' });
  if (urls.length && anyHit('urgency', 'legal_threat', 'threat_block') && D >= 28) floors.push({ min: 65, reason: 'Pressure combined with a suspicious link' });
  if (K >= 80) floors.push({ min: 75, reason: 'Many independent scam signals in the wording' });
  if (inj.detected) floors.push({ min: 60, reason: 'The message tries to manipulate an AI checker, which honest messages never do' });
  const caps = [];
  if (!urls.length && rules.credit < 0 && K <= 10 && !inj.detected) caps.push({ max: 15, reason: 'Matches a genuine automated notice (no link, no request)' });

  // ---- Stage 3: reasoning (LLM + agent) ----
  s = Date.now();
  const evidenceLines = [
    ...rules.hits.map(h => `Wording signal: ${h.reason.en} (${h.points} pts)`),
    ...rules.legit.filter(l => l.applied).map(l => `Reassuring: ${l.reason.en}`),
    ...urlResults.flatMap(u => (u.evidence || []).map(e => `${e.good ? 'Reassuring' : 'URL signal'} [${u.host}]: ${e.text}`)),
    ...(imageInfo ? [`Screenshot: sender "${imageInfo.sender || 'unknown'}"; brands ${JSON.stringify(imageInfo.brands)}; visual flags ${JSON.stringify(imageInfo.visual_flags)}`] : []),
    ...(norm.obfuscated ? [`Obfuscation detected: ${JSON.stringify(norm.flags)}`] : []),
    ...(headers ? headers.signals.map(x => 'Email header: ' + x.text) : []),
    ...(inj.detected ? ['Prompt-injection phrases found inside the content: ' + inj.matches.join(' | ')] : []),
  ];
  const ctx = {
    redactedText: T.neutralizeDelimiters(red.redacted), lang, simple, evidenceLines, ragMatches,
    urls: urls.map(u => u.url), tools: makeTools(red.map), allowAgent: urls.length > 0 && cfg.agent,
    imageNotes: imageInfo ? `Sender: ${imageInfo.sender}. Visual flags: ${imageInfo.visual_flags.join('; ')}` : '',
  };
  let llmRes = null, llmError = null, second = null, uncertain = false;
  if (providerName !== 'none') {
    try { llmRes = await llm.analyze(ctx, 'primary'); } catch (e) { llmError = e.message; console.warn('[llm] falling back to local engine:', e.message); }
  }
  let fused = fuse({ L: llmRes ? llmRes.data.risk_score : null, U, D, K, S, mode: llmRes ? 'llm' : 'local', floors, caps });
  if (llmRes && cfg.consistency && fused.score >= 40 && fused.score <= 60) {
    try {
      second = await llm.analyze({ ...ctx, allowAgent: false, agentNotes: llmRes.agent.length ? 'Primary reviewer used tools: ' + llmRes.agent.map(a => a.tool).join(', ') : '' }, 'skeptic');
      const d = Math.abs(second.data.risk_score - llmRes.data.risk_score);
      uncertain = d > 25 || second.data.verdict !== llmRes.data.verdict;
      const L2 = Math.round((llmRes.data.risk_score + second.data.risk_score) / 2);
      fused = fuse({ L: L2, U, D, K, S, mode: 'llm', floors, caps });
    } catch (e) { console.warn('[llm] second opinion failed:', e.message); }
  }
  mark('reasoning', s);

  // ---- Stage 5: explain & guide ----
  s = Date.now();
  const verdict = fused.verdict;
  const injectionFlag = inj.detected || (llmRes && llmRes.data.injection_attempt);
  const loc = local.build({ verdict, score: fused.score, rules, urlResults, rag: ragScore, injection: { detected: injectionFlag }, lang: uiLang, simple });
  let scamType = loc.scam_type, tactics = loc.tactics;
  let explanation = loc.explanation, explanationSimple = loc.explanation_simple;
  let doNow = loc.do_now, doNot = loc.do_not;
  let redFlags = loc.red_flags;

  if (llmRes) {
    const d = llmRes.data;
    const R = x => T.restore(x, red.map);
    if (verdict !== 'safe' && d.scam_type !== 'none') scamType = d.scam_type; else if (verdict === 'safe') scamType = 'none';
    if (d.tactics.length) tactics = d.tactics.map(id => ({ id, label: I.pick(I.TACTICS[id], uiLang) }));
    const phrase = I.pick(I.PHRASE['verdict_' + verdict], uiLang);
    const mismatch = d.verdict !== verdict;
    explanation = (mismatch ? phrase + ' ' : '') + R(d.explanation || loc.explanation);
    explanationSimple = R(d.explanation_simple || loc.explanation_simple);
    if (!mismatch && d.do_now.length >= 3) { doNow = d.do_now.map(R); doNot = d.do_not.length ? d.do_not.map(R) : doNot; }
    const llmFlags = d.red_flags.map(f => ({ quote: R(f.quote), reason: R(f.reason), severity: f.severity, source: 'ai' }));
    const extra = loc.red_flags.filter(rf => !llmFlags.some(lf => lf.quote && rf.quote && (lf.quote.includes(rf.quote) || rf.quote.includes(lf.quote))));
    redFlags = [...llmFlags, ...extra].slice(0, 8);
    if (verdict === 'safe') redFlags = redFlags.filter(f => f.severity !== 'high').slice(0, 2);
  }
  if (verdict === 'safe' && !llmRes) redFlags = redFlags.filter(f => f.severity === 'high' || f.severity === 'medium').slice(0, 3);

  // highlights on the original text
  const hl = [];
  for (const h of rules.hits) for (const sp of h.spans || []) hl.push({ start: sp.start, end: sp.end, severity: h.severity, reason: I.pick(h.reason, uiLang) });
  for (const u of urls) if (u.start >= 0) {
    const r = urlResults.find(x => x.raw === u.raw);
    const sev = r && (r.D >= 60 ? 'high' : r.D >= 30 ? 'medium' : r.official ? 'info' : 'low');
    hl.push({ start: u.start, end: u.end, severity: sev || 'low', reason: r && r.official ? 'Official domain' : 'Link: ' + (r && r.evidence && r.evidence.filter(e => !e.good)[0] ? r.evidence.filter(e => !e.good)[0].text : 'check the destination') });
  }
  for (const f of redFlags) { const q = findQuote(text, f.quote); if (q) hl.push({ ...q, severity: f.severity, reason: f.reason }); }
  const highlights = mergeHighlights(hl, text.length);

  // evidence panel
  const evidence = [];
  for (const h of rules.hits) evidence.push({ source: 'rules', severity: h.severity, text: I.pick(h.reason, uiLang), points: h.points });
  for (const l of rules.legit.filter(x => x.applied)) evidence.push({ source: 'rules', severity: 'info', good: true, text: I.pick(l.reason, uiLang), points: l.points });
  for (const u of urlResults) for (const e of u.evidence || []) evidence.push({ ...e });
  if (ragMatches[0]) evidence.push({ source: 'similarity', severity: ragMatches[0].benign ? 'info' : (ragScore.S >= 60 ? 'high' : ragScore.S >= 35 ? 'medium' : 'low'), good: ragMatches[0].benign, text: ragMatches[0].benign ? `Resembles a normal "${ragMatches[0].name}" (${Math.round(ragMatches[0].similarity * 100)}% match)` : `Resembles the known scam "${ragMatches[0].name}" (${Math.round(ragMatches[0].similarity * 100)}% match)` });
  if (norm.obfuscated) evidence.push({ source: 'normaliser', severity: 'medium', text: `Obfuscation removed before analysis: ${Object.entries(norm.flags).filter(([, v]) => v).map(([k, v]) => `${k} x${v}`).join(', ')}` });
  if (injectionFlag) evidence.push({ source: 'security', severity: 'high', text: 'Prompt-injection attempt: the content contains instructions aimed at an AI (' + (inj.matches[0] || 'detected by the AI') + '). It was treated as data and counted as a scam signal.' });
  if (headers) for (const x of headers.signals) evidence.push({ source: 'email-header', severity: x.severity, text: x.text, points: x.pts });
  if (imageInfo) for (const f of imageInfo.visual_flags) evidence.push({ source: 'screenshot', severity: 'medium', text: f });
  if (llmRes) evidence.push({ source: 'ai', severity: 'info', text: `AI analyst (${llmRes.model}) scored ${llmRes.data.risk_score}/100${second ? `; second opinion ${second.data.risk_score}/100` : ''}` });
  evidence.sort((a, b) => (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0));
  mark('explain', s);

  const result = {
    id: crypto.randomBytes(6).toString('hex'),
    createdAt: new Date().toISOString(),
    engine: llmRes ? llmRes.engine : 'local',
    model: llmRes ? llmRes.model : null,
    llmError: llmError || null,
    lang, simple,
    verdict, score: fused.score, confidence: uncertain ? 'low' : fused.confidence, uncertain,
    scamType: { id: scamType, label: I.pick(I.TYPES[scamType] || I.TYPES.generic_phishing, uiLang) },
    tactics,
    explanation, explanationSimple,
    redFlags, highlights,
    doNow, doNot, tip: loc.tip,
    breakdown: { parts: fused.parts, base: fused.base, overrides: fused.overrides, mode: llmRes ? 'ai+evidence' : 'evidence only' },
    evidence,
    urls: urlResults.map(u => ({
      url: u.raw, host: u.host, registrable: u.registrable, official: !!u.official, brand: u.brand || null, risk: u.D,
      finalUrl: u.finalUrl || null, redirects: u.redirects || [],
      ageDays: u.rdap && u.rdap.ageDays != null ? u.rdap.ageDays : null, registrar: u.rdap && u.rdap.registrar || null,
      resolves: u.dns && u.dns.ok ? u.dns.resolves : null, certAgeDays: u.tls && u.tls.ok ? u.tls.ageDays : null,
      safeBrowsing: u.safeBrowsing && u.safeBrowsing.ok ? (u.safeBrowsing.flagged ? 'flagged' : 'clean') : null,
      virusTotal: u.virusTotal && u.virusTotal.ok && !u.virusTotal.pending ? { malicious: u.virusTotal.malicious, suspicious: u.virusTotal.suspicious, harmless: u.virusTotal.harmless, link: u.virusTotal.link } : null,
      screenshot: u.urlscan && u.urlscan.found ? u.urlscan.screenshot : null, report: u.urlscan && u.urlscan.found ? u.urlscan.report : null,
      signals: (u.static.signals || []).map(x => ({ text: x.text, severity: x.severity })),
    })),
    similar: ragMatches.map(m => ({ id: m.id, name: m.name, similarity: m.similarity, benign: m.benign, advice: m.advice, engine: m.engine })),
    agent: { used: !!(llmRes && llmRes.agent && llmRes.agent.length), calls: (llmRes && llmRes.agent || []).map(a => ({ tool: a.tool, args: a.args, result: JSON.stringify(a.result).slice(0, 300) })) },
    secondOpinion: second ? { score: second.data.risk_score, verdict: second.data.verdict } : null,
    privacy: { masked: red.total, types: red.counts },
    injection: { detected: !!injectionFlag, matches: inj.matches },
    obfuscation: norm.obfuscated ? norm.flags : null,
    screenshot: imageInfo ? { sender: imageInfo.sender, brands: imageInfo.brands, flags: imageInfo.visual_flags, text: imageInfo.text } : null,
    inputText: text,
    timings: { ...timings, total: Date.now() - t0 },
  };
  cache.set(key, { t: Date.now(), v: result });
  if (cache.size > 200) cache.delete(cache.keys().next().value);
  return result;
}

async function chat({ history, message, context, lang }) {
  if (cfg.provider() !== 'none') {
    try { return { reply: await llm.chat({ history, message, context, lang }), engine: 'ai' }; } catch (e) { console.warn('[chat] fallback:', e.message); }
  }
  return { reply: local.chatReply(message, context, lang), engine: 'local' };
}

module.exports = { analyze, chat, band };
