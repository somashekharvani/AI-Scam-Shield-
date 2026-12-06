'use strict';
// URL and domain intelligence.
//  - staticAnalysis: offline structural checks (always available)
//  - networkIntel:   redirect expansion, RDAP age, DNS, TLS cert, Safe Browsing, VirusTotal, urlscan.io
// All network helpers fail soft: they return { ok:false, error } and never throw.
const dns = require('dns').promises;
const net = require('net');
const tls = require('tls');
const cfg = require('./config');
const { registrable, suffixOf, isIp } = require('./text');
const { brandCheck, SHORTENERS, SUSPICIOUS_TLDS } = require('./brands');

const KEYWORDS = /(login|log-in|signin|sign-in|verify|verification|secure|security|update|kyc|account|wallet|bonus|claim|refund|support|helpdesk|unlock|reward|prize|gift|bank|payment|confirm|recover|suspend|validate|alert|pay|challan|redeem)/i;

const withTimeout = (p, ms, label = 'timeout') => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(label)), ms))]);

// ---------- static (offline) ----------
function staticAnalysis(u) {
  const host = u.host;
  const reg = registrable(host);
  const tld = suffixOf(host).split('.').pop();
  const bc = brandCheck(host);
  const signals = [];
  const add = (id, pts, severity, text) => signals.push({ id, points: pts, severity, text });

  if (isIp(host)) add('ip_host', 28, 'high', 'The link uses a raw IP address instead of a domain name');
  if (host.includes('xn--') || /[^\u0000-\u007F]/.test(host)) add('punycode', 30, 'high', 'The domain uses international (punycode) characters that can imitate a real brand');
  if (/@/.test(u.obj.username + u.obj.password) || /^https?:\/\/[^/]*@/.test(u.raw)) add('at_sign', 25, 'high', 'The link hides its real destination using an @ sign');
  if (SHORTENERS.has(reg)) add('shortener', 14, 'medium', 'Shortened link: the real destination is hidden until you click');
  if (!bc.official && SUSPICIOUS_TLDS.has(tld)) add('tld', 14, 'medium', `The ".${tld}" ending is cheap and heavily used by scam sites`);
  const label = reg.split('.')[0];
  if ((label.match(/-/g) || []).length >= 2) add('hyphens', 10, 'low', 'Domain name stuffed with hyphens, typical of throw-away scam sites');
  if (host.split('.').length >= 5) add('subdomains', 10, 'medium', 'Unusually many sub-domains, used to bury the real domain');
  if (!bc.official && KEYWORDS.test(host + u.obj.pathname)) add('keywords', 10, 'medium', 'Link text contains words like login/verify/update/KYC/refund');
  if (u.raw.length > 120) add('long_url', 5, 'low', 'Very long link');
  if (u.https === false && KEYWORDS.test(u.obj.pathname + host)) add('http', 8, 'medium', 'Not using HTTPS (no encryption) on a page that asks for sensitive action');
  if (bc.abusedPlatform) add('abused_platform', 14, 'medium', `Hosted on ${bc.abusedPlatform}, a free platform/form builder often abused by scammers`);
  if (bc.kind === 'brand-in-domain') add('brand', bc.points, 'high', `Brand impersonation: ${bc.reason}`);
  if (bc.kind === 'typosquat') add('typosquat', bc.points, 'high', `Lookalike domain: ${bc.reason}`);

  let points = signals.reduce((a, s) => a + s.points, 0);
  if (bc.official && !bc.abusedPlatform) points = Math.min(points, 5);
  return { host, registrable: reg, tld, brand: bc, official: bc.official && !bc.abusedPlatform, govAcademic: bc.govAcademic, signals, points: Math.min(100, points) };
}

// ---------- SSRF guard ----------
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const x = ip.toLowerCase();
  return x === '::1' || x === '::' || x.startsWith('fc') || x.startsWith('fd') || x.startsWith('fe80') || x.startsWith('::ffff:127.') || x.startsWith('::ffff:10.') || x.startsWith('::ffff:192.168.');
}
async function safeResolve(host) {
  if (net.isIP(host)) { if (isPrivateIp(host)) throw new Error('blocked: private address'); return [host]; }
  const recs = await dns.lookup(host, { all: true });
  if (!recs.length) throw new Error('no address');
  if (recs.some(r => isPrivateIp(r.address))) throw new Error('blocked: private address');
  return recs.map(r => r.address);
}

// ---------- network checks ----------
async function expandRedirects(startUrl, maxHops = 5) {
  const chain = [];
  let cur = startUrl;
  try {
    for (let i = 0; i < maxHops; i++) {
      const u = new URL(cur);
      if (!/^https?:$/.test(u.protocol)) break;
      await safeResolve(u.hostname);
      const res = await withTimeout(fetch(cur, { method: 'GET', redirect: 'manual', headers: { 'user-agent': 'Mozilla/5.0 (ScamShield link checker)' }, signal: AbortSignal.timeout(4500) }), 5000);
      try { res.body && res.body.cancel(); } catch { /* ignore */ }
      const loc = res.headers.get('location');
      if (res.status >= 300 && res.status < 400 && loc) {
        const next = new URL(loc, cur).href;
        chain.push({ from: cur, to: next, status: res.status });
        cur = next;
      } else break;
    }
    return { ok: true, chain, final: cur };
  } catch (e) {
    return { ok: chain.length > 0, chain, final: cur, error: String(e.message || e) };
  }
}

async function rdapLookup(domain) {
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { accept: 'application/rdap+json, application/json' }, signal: AbortSignal.timeout(6000) });
    if (res.status === 404) return { ok: true, found: false };
    if (!res.ok) return { ok: false, error: 'RDAP HTTP ' + res.status };
    const j = await res.json();
    const ev = (j.events || []).find(e => /registration/i.test(e.eventAction));
    const created = ev ? ev.eventDate : null;
    let registrar = null;
    for (const ent of j.entities || []) {
      if ((ent.roles || []).includes('registrar')) {
        const fn = (ent.vcardArray && ent.vcardArray[1] || []).find(x => x[0] === 'fn');
        registrar = fn ? fn[3] : (ent.handle || null);
      }
    }
    const age = created ? Math.floor((Date.now() - Date.parse(created)) / 86400000) : null;
    return { ok: true, found: true, created, ageDays: age, registrar };
  } catch (e) { return { ok: false, error: String(e.message || e) }; }
}

async function dnsCheck(host) {
  try {
    const recs = await withTimeout(dns.lookup(host, { all: true }), 4000);
    return { ok: true, resolves: recs.length > 0, count: recs.length };
  } catch (e) {
    if (/ENOTFOUND|ENODATA/.test(String(e.code || e.message))) return { ok: true, resolves: false };
    return { ok: false, error: String(e.code || e.message) };
  }
}

async function tlsCheck(host) {
  try {
    const ips = await safeResolve(host);
    return await new Promise(resolve => {
      const sock = tls.connect({ host: ips[0], port: 443, servername: host, rejectUnauthorized: false, timeout: 4500 }, () => {
        const cert = sock.getPeerCertificate();
        const from = cert && cert.valid_from ? Date.parse(cert.valid_from) : null;
        resolve({
          ok: true,
          authorized: sock.authorized,
          authError: sock.authorizationError ? String(sock.authorizationError) : null,
          issuer: cert && cert.issuer ? (cert.issuer.O || cert.issuer.CN) : null,
          ageDays: from ? Math.floor((Date.now() - from) / 86400000) : null,
        });
        sock.destroy();
      });
      sock.on('error', e => resolve({ ok: false, error: String(e.code || e.message) }));
      sock.on('timeout', () => { sock.destroy(); resolve({ ok: false, error: 'timeout' }); });
    });
  } catch (e) { return { ok: false, error: String(e.message || e) }; }
}

async function safeBrowsing(url) {
  if (!cfg.sbKey) return { ok: false, skipped: true, error: 'no key' };
  try {
    const res = await fetch('https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + encodeURIComponent(cfg.sbKey), {
      method: 'POST', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(6000),
      body: JSON.stringify({
        client: { clientId: 'ai-scam-shield', clientVersion: '1.0.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: [{ url }],
        },
      }),
    });
    if (!res.ok) return { ok: false, error: 'HTTP ' + res.status };
    const j = await res.json();
    const matches = (j.matches || []).map(m => m.threatType);
    return { ok: true, flagged: matches.length > 0, threats: [...new Set(matches)] };
  } catch (e) { return { ok: false, error: String(e.message || e) }; }
}

async function virusTotal(url) {
  if (!cfg.vtKey) return { ok: false, skipped: true, error: 'no key' };
  const headers = { 'x-apikey': cfg.vtKey };
  const id = Buffer.from(url).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
  const parse = j => {
    const s = (j.data && j.data.attributes && (j.data.attributes.last_analysis_stats || j.data.attributes.stats)) || null;
    if (!s) return null;
    return { malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0, undetected: s.undetected || 0 };
  };
  try {
    let res = await fetch('https://www.virustotal.com/api/v3/urls/' + id, { headers, signal: AbortSignal.timeout(7000) });
    if (res.status === 404) {
      const sub = await fetch('https://www.virustotal.com/api/v3/urls', { method: 'POST', headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded' }, body: 'url=' + encodeURIComponent(url), signal: AbortSignal.timeout(7000) });
      if (!sub.ok) return { ok: false, error: 'submit HTTP ' + sub.status };
      const sj = await sub.json();
      const aid = sj.data && sj.data.id;
      await new Promise(r => setTimeout(r, 4000));
      res = await fetch('https://www.virustotal.com/api/v3/analyses/' + aid, { headers, signal: AbortSignal.timeout(7000) });
    }
    if (res.status === 429) return { ok: false, error: 'rate limited' };
    if (!res.ok) return { ok: false, error: 'HTTP ' + res.status };
    const stats = parse(await res.json());
    if (!stats) return { ok: true, pending: true };
    return { ok: true, ...stats, link: 'https://www.virustotal.com/gui/url/' + id };
  } catch (e) { return { ok: false, error: String(e.message || e) }; }
}

async function urlscanLookup(domain) {
  if (!cfg.urlscanKey) return { ok: false, skipped: true, error: 'no key' };
  try {
    const res = await fetch('https://urlscan.io/api/v1/search/?size=1&q=' + encodeURIComponent('page.domain:"' + domain + '"'), { headers: { 'API-Key': cfg.urlscanKey }, signal: AbortSignal.timeout(6000) });
    if (!res.ok) return { ok: false, error: 'HTTP ' + res.status };
    const j = await res.json();
    const r = (j.results || [])[0];
    if (!r) return { ok: true, found: false };
    return { ok: true, found: true, screenshot: r.screenshot || ('https://urlscan.io/screenshots/' + r._id + '.png'), report: 'https://urlscan.io/result/' + r._id + '/', time: r.task && r.task.time };
  } catch (e) { return { ok: false, error: String(e.message || e) }; }
}

// ---------- combined per-URL analysis ----------
async function analyzeUrl(u) {
  const st = staticAnalysis(u);
  const out = { url: u.url, raw: u.raw, host: st.host, registrable: st.registrable, official: st.official, govAcademic: st.govAcademic, brand: st.brand.brand, static: st, redirects: [], finalUrl: null, rdap: null, dns: null, tls: null, safeBrowsing: null, virusTotal: null, urlscan: null, notes: [] };
  if (cfg.intelOffline) { out.notes.push('Network checks skipped (offline mode)'); return finalize(out); }

  const isShort = st.signals.some(s => s.id === 'shortener');
  if (isShort) {
    const ex = await expandRedirects(u.url);
    out.redirects = ex.chain || [];
    if (ex.ok && ex.final && ex.final !== u.url) {
      out.finalUrl = ex.final;
      try {
        const fu = new URL(ex.final);
        const fst = staticAnalysis({ host: fu.hostname.toLowerCase(), raw: ex.final, url: ex.final, https: fu.protocol === 'https:', obj: fu });
        out.finalStatic = fst;
      } catch { /* ignore */ }
    }
  }
  const target = out.finalUrl || u.url;
  const targetHost = out.finalStatic ? out.finalStatic.host : st.host;
  const targetReg = registrable(targetHost);

  const skipHostChecks = isIp(targetHost);
  const [rdap, dnsR, tlsR, sb, vt, us] = await Promise.all([
    skipHostChecks || (out.finalStatic ? out.finalStatic.official : st.official) ? Promise.resolve(null) : rdapLookup(targetReg),
    skipHostChecks ? Promise.resolve(null) : dnsCheck(targetHost),
    skipHostChecks ? Promise.resolve(null) : tlsCheck(targetHost),
    safeBrowsing(target),
    virusTotal(target),
    urlscanLookup(targetHost),
  ]);
  out.rdap = rdap; out.dns = dnsR; out.tls = tlsR; out.safeBrowsing = sb; out.virusTotal = vt; out.urlscan = us;
  return finalize(out);
}

// Turn raw intel into scores (D = domain risk, U = reputation risk) and evidence lines.
function finalize(o) {
  const evidence = [];
  let D = o.static.points;
  const st = o.static;
  for (const s of st.signals) evidence.push({ source: 'url', severity: s.severity, text: s.text, url: o.host });
  if (st.official) evidence.push({ source: 'url', severity: 'info', good: true, text: `${o.host} is an official ${st.brand.brand || 'known'} domain`, url: o.host });
  else if (o.govAcademic) evidence.push({ source: 'url', severity: 'info', good: true, text: `${o.host} is a government/academic domain`, url: o.host });

  if (o.finalStatic) {
    const f = o.finalStatic;
    evidence.push({ source: 'redirect', severity: f.points >= 30 ? 'high' : 'info', text: `Short link expands to ${f.host}`, url: o.host });
    for (const s of f.signals) if (!o.static.signals.some(x => x.id === s.id)) evidence.push({ source: 'redirect', severity: s.severity, text: `Destination: ${s.text}`, url: o.host });
    // the real destination matters more than the shortener itself
    D = Math.min(100, Math.max(D, f.points) + (o.static.signals.some(x => x.id === 'shortener') ? 8 : 0));
  }
  if (o.rdap && o.rdap.ok && o.rdap.found && o.rdap.ageDays != null) {
    const a = o.rdap.ageDays;
    if (a < 30) { D = Math.min(100, D + 35); evidence.push({ source: 'rdap', severity: 'high', text: `Domain was registered only ${a} day${a === 1 ? '' : 's'} ago (scam sites are usually brand new)`, url: o.host }); }
    else if (a < 90) { D = Math.min(100, D + 20); evidence.push({ source: 'rdap', severity: 'medium', text: `Domain is only ${a} days old`, url: o.host }); }
    else if (a < 365) { D = Math.min(100, D + 6); evidence.push({ source: 'rdap', severity: 'low', text: `Domain is less than a year old (${a} days)`, url: o.host }); }
    else evidence.push({ source: 'rdap', severity: 'info', good: true, text: `Domain has existed for about ${Math.floor(a / 365)} year(s)`, url: o.host });
  }
  if (o.dns && o.dns.ok && o.dns.resolves === false) { D = Math.min(100, D + 10); evidence.push({ source: 'dns', severity: 'medium', text: 'The domain does not currently resolve (often a taken-down scam site)', url: o.host }); }
  if (o.tls && o.tls.ok) {
    if (o.tls.authorized === false && o.tls.authError) { D = Math.min(100, D + 12); evidence.push({ source: 'tls', severity: 'medium', text: `Security certificate problem: ${o.tls.authError}`, url: o.host }); }
    else if (o.tls.ageDays != null && o.tls.ageDays < 14) { D = Math.min(100, D + 6); evidence.push({ source: 'tls', severity: 'low', text: `HTTPS certificate was issued only ${o.tls.ageDays} days ago`, url: o.host }); }
  }

  let U = null;
  const sb = o.safeBrowsing, vt = o.virusTotal;
  if (sb && sb.ok) {
    if (sb.flagged) { U = 100; evidence.push({ source: 'safebrowsing', severity: 'high', text: `Google Safe Browsing flags this link: ${sb.threats.join(', ').toLowerCase().replace(/_/g, ' ')}`, url: o.host }); }
    else evidence.push({ source: 'safebrowsing', severity: 'info', good: true, text: 'Not on Google Safe Browsing lists (new scams often are not listed yet)', url: o.host });
  }
  if (vt && vt.ok && !vt.pending) {
    const bad = vt.malicious + Math.floor(vt.suspicious / 2);
    if (vt.malicious >= 5) U = 100; else if (vt.malicious >= 2) U = Math.max(U || 0, 80); else if (bad >= 1) U = Math.max(U || 0, 50);
    if (bad > 0) evidence.push({ source: 'virustotal', severity: vt.malicious >= 2 ? 'high' : 'medium', text: `${vt.malicious} security engines flag this link as malicious, ${vt.suspicious} as suspicious`, url: o.host });
    else evidence.push({ source: 'virustotal', severity: 'info', good: true, text: `VirusTotal: ${vt.harmless + vt.undetected} engines found nothing`, url: o.host });
  }
  o.evidence = evidence;
  o.D = Math.round(Math.min(100, D));
  o.U = U;
  return o;
}

module.exports = { staticAnalysis, analyzeUrl, expandRedirects, rdapLookup, dnsCheck, tlsCheck, safeBrowsing, virusTotal, urlscanLookup, safeResolve, isPrivateIp };
