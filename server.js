'use strict';
// AI Scam Shield: zero-dependency Node server (static files + JSON API).
const http = require('http');
const fs = require('fs');
const path = require('path');
const cfg = require('./lib/config');
const pipeline = require('./lib/pipeline');
const llm = require('./lib/llm');
const rag = require('./lib/rag');

const PUBLIC = path.join(__dirname, 'public');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json' };

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'",
  "font-src https://fonts.gstatic.com",
  "img-src 'self' data: https://urlscan.io",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join('; ');
const SEC = { 'content-security-policy': CSP, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'permissions-policy': 'camera=(), geolocation=(), microphone=(self)' };

// simple per-IP sliding-window rate limiter
const hits = new Map();
function limited(ip) {
  const now = Date.now();
  const arr = (hits.get(ip) || []).filter(t => now - t < 60000);
  arr.push(now);
  hits.set(ip, arr);
  if (hits.size > 5000) for (const [k, v] of hits) if (!v.length || now - v[v.length - 1] > 60000) hits.delete(k);
  return arr.length > cfg.rateLimit;
}

function send(res, code, body, headers = {}) {
  const isObj = typeof body === 'object' && !Buffer.isBuffer(body);
  res.writeHead(code, { ...SEC, 'content-type': isObj ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(isObj ? JSON.stringify(body) : body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', c => { size += c.length; if (size > cfg.maxBody) { reject(Object.assign(new Error('Request too large'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch { reject(Object.assign(new Error('Invalid JSON'), { status: 400 })); } });
    req.on('error', reject);
  });
}

function parseImage(img) {
  if (!img || typeof img !== 'object') return null;
  const mime = String(img.mime || '');
  if (!/^image\/(png|jpe?g|webp|gif)$/i.test(mime)) throw Object.assign(new Error('Unsupported image type. Use PNG, JPG or WEBP.'), { status: 400 });
  const data = String(img.data || '');
  if (!data || data.length > 6.5 * 1024 * 1024 || !/^[A-Za-z0-9+/=]+$/.test(data)) throw Object.assign(new Error('Image is invalid or too large.'), { status: 400 });
  return { mime: mime.toLowerCase(), data };
}

async function api(req, res, url) {
  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || 'x';
  if (req.method === 'GET' && url.pathname === '/api/health') {
    const i = llm.info();
    return send(res, 200, { ok: true, engine: i.provider === 'none' ? 'local' : i.provider, model: i.model, agent: i.agent, reputation: { safeBrowsing: !!cfg.sbKey, virusTotal: !!cfg.vtKey, urlscan: !!cfg.urlscanKey }, intelOffline: cfg.intelOffline, patterns: rag.PATTERNS.length });
  }
  if (req.method === 'GET' && url.pathname === '/api/patterns') {
    return send(res, 200, rag.PATTERNS.map(p => ({ id: p.id, name: p.name, type: p.type, benign: !!p.benign, severity: p.severity, description: p.description, example: p.example, advice: p.advice })));
  }
  if (req.method === 'POST' && (url.pathname === '/api/analyze' || url.pathname === '/api/chat')) {
    if (limited(ip)) return send(res, 429, { error: 'Too many requests. Please wait a minute and try again.' }, { 'retry-after': '30' });
    const body = await readBody(req);
    if (url.pathname === '/api/analyze') {
      const image = parseImage(body.image);
      const result = await pipeline.analyze({ text: body.text, image, lang: body.lang, simple: !!body.simple });
      return send(res, 200, result);
    }
    const message = String(body.message || '').slice(0, 600);
    if (!message.trim()) return send(res, 400, { error: 'Please type a question.' });
    const history = Array.isArray(body.history) ? body.history.slice(-8).map(h => ({ role: h.role === 'assistant' ? 'assistant' : 'user', text: String(h.text || '').slice(0, 600) })) : [];
    const ctx = body.context && typeof body.context === 'object' ? { verdict: body.context.verdict, score: body.context.score, scamType: body.context.scamType, redFlags: (body.context.redFlags || []).slice(0, 5) } : {};
    return send(res, 200, await pipeline.chat({ history, message, context: ctx, lang: body.lang }));
  }
  return send(res, 404, { error: 'Not found' });
}

function serveStatic(req, res, url) {
  let p = decodeURIComponent(url.pathname);
  if (p === '/') p = '/index.html';
  const file = path.normalize(path.join(PUBLIC, p));
  if (!file.startsWith(PUBLIC)) return send(res, 403, 'Forbidden');
  fs.readFile(file, (err, data) => {
    if (err) {
      if (!path.extname(p)) return fs.readFile(path.join(PUBLIC, 'index.html'), (e2, d2) => (e2 ? send(res, 404, 'Not found') : send(res, 200, d2, { 'content-type': MIME['.html'] })));
      return send(res, 404, 'Not found');
    }
    send(res, 200, data, { 'content-type': MIME[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-cache' });
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'Method not allowed');
    return serveStatic(req, res, url);
  } catch (e) {
    const status = e.status || (e.code === 'EMPTY' || e.code === 'NEEDS_KEY' ? 400 : 500);
    if (status >= 500) console.error('[server]', e);
    if (!res.headersSent) send(res, status, { error: status >= 500 ? 'Something went wrong while analysing. Please try again.' : e.message, code: e.code || null });
  }
});

if (require.main === module) {
  server.listen(cfg.port, () => {
    const i = llm.info();
    console.log(`\n  AI Scam Shield running on http://localhost:${cfg.port}`);
    console.log(`  AI engine : ${i.provider === 'none' ? 'local engine (no AI key found)' : i.provider + ' / ' + i.model}`);
    console.log(`  Reputation: SafeBrowsing=${!!cfg.sbKey} VirusTotal=${!!cfg.vtKey} urlscan=${!!cfg.urlscanKey}\n`);
    rag.ensureDocEmbeddings().catch(() => {});
  });
}
module.exports = server;
