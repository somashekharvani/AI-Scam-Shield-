'use strict';
// Risk fusion: combine independent signals into one calibrated score.
//   L = LLM risk, U = URL reputation (only positive hits count), D = domain risk,
//   K = rule engine, S = similarity to known scam patterns.
// A missing signal is excluded and the remaining weights are renormalised.
// "Not listed on a blocklist" is NOT evidence of safety (new scams are unlisted), so U is only used when it flags something.
const WEIGHTS = {
  gemini: { L: 0.35, U: 0.25, D: 0.15, K: 0.15, S: 0.10 },
  local: { U: 0.25, D: 0.20, K: 0.45, S: 0.10 },
};
const PULL = 0.25; // pull the blend toward the strongest signal: one strong independent signal should matter

function band(score) { return score >= 70 ? 'dangerous' : score >= 30 ? 'suspicious' : 'safe'; }

function fuse({ L = null, U = null, D = null, K = 0, S = null, mode = 'local', floors = [], caps = [] }) {
  const w = WEIGHTS[mode === 'llm' ? 'gemini' : 'local'];
  const sig = { L, U, D, K, S };
  const used = Object.entries(sig).filter(([k, v]) => v != null && w[k] != null);
  const wsum = used.reduce((a, [k]) => a + w[k], 0) || 1;
  const parts = {};
  let base = 0;
  for (const [k, v] of used) { const wn = w[k] / wsum; parts[k] = { score: Math.round(v), weight: Math.round(wn * 100) / 100, contribution: Math.round(wn * v * 10) / 10 }; base += wn * v; }
  const maxSig = Math.max(0, ...used.map(([, v]) => v));
  let final = base + PULL * (maxSig - base);
  const applied = [];
  for (const f of floors) if (final < f.min) { final = f.min; applied.push(f.reason); }
  for (const c of caps) if (final > c.max) { final = c.max; applied.push(c.reason); }
  final = Math.max(0, Math.min(100, Math.round(final)));
  for (const k of ['L', 'U', 'D', 'K', 'S']) if (!parts[k]) parts[k] = { score: null, weight: 0, contribution: 0 };

  const strong = used.filter(([, v]) => v >= 50).length;
  const agree = used.length ? Math.max(strong, used.length - strong) / used.length : 0;
  let confidence = 'low';
  if (used.length >= 3 && agree === 1) confidence = 'high';
  else if (agree >= 0.66 && used.length >= 2) confidence = 'medium';
  if (applied.length && final >= 70) confidence = confidence === 'low' ? 'medium' : confidence;
  return { score: final, verdict: band(final), confidence, parts, overrides: applied, base: Math.round(base) };
}
module.exports = { fuse, band, WEIGHTS };
