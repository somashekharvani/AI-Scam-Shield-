'use strict';
// Central configuration. Loads .env without any dependency. Keys stay on the server.
const fs = require('fs');
const path = require('path');

function loadEnv(file) {
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); } catch { return; }
  for (const line of raw.split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (!m || line.trim().startsWith('#')) continue;
    let v = m[2];
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    else v = v.replace(/\s+#.*$/, '');
    if (!(m[1] in process.env) || process.env[m[1]] === '') process.env[m[1]] = v;
  }
}
loadEnv(path.join(__dirname, '..', '.env'));

const e = process.env;
const cfg = {
  port: parseInt(e.PORT, 10) || 8080,
  gemini: {
    key: e.GEMINI_API_KEY || '',
    model: e.GEMINI_MODEL || 'gemini-2.5-flash',
    fallbacks: (e.GEMINI_FALLBACK_MODELS || 'gemini-2.0-flash,gemini-flash-latest').split(',').map(s => s.trim()).filter(Boolean),
    base: (e.GEMINI_BASE_URL || 'https://generativelanguage.googleapis.com/v1beta').replace(/\/$/, ''),
    embedModel: e.GEMINI_EMBED_MODEL || 'gemini-embedding-001',
  },
  openai: {
    base: (e.LLM_BASE_URL || '').replace(/\/$/, ''),
    key: e.LLM_API_KEY || '',
    model: e.LLM_MODEL || '',
  },
  sbKey: e.SAFE_BROWSING_API_KEY || '',
  vtKey: e.VIRUSTOTAL_API_KEY || '',
  urlscanKey: e.URLSCAN_API_KEY || '',
  agent: (e.AGENT_MODE || 'on').toLowerCase() !== 'off',
  consistency: (e.SELF_CONSISTENCY || 'on').toLowerCase() !== 'off',
  demoOnly: e.DEMO_MODE === '1',
  intelOffline: e.INTEL_OFFLINE === '1' || e.DEMO_MODE === '1',
  rateLimit: parseInt(e.RATE_LIMIT_PER_MIN, 10) || 30,
  maxInput: 6000,
  maxBody: 8 * 1024 * 1024,
};

// Which language-model provider is active.
function provider() {
  if (cfg.demoOnly) return 'none';
  const want = (e.LLM_PROVIDER || 'auto').toLowerCase();
  if (want === 'none') return 'none';
  if (want === 'gemini') return cfg.gemini.key ? 'gemini' : 'none';
  if (want === 'openai') return cfg.openai.base && cfg.openai.key ? 'openai' : 'none';
  if (cfg.gemini.key) return 'gemini';
  if (cfg.openai.base && cfg.openai.key) return 'openai';
  return 'none';
}
cfg.provider = provider;
module.exports = cfg;
