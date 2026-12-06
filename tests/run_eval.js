'use strict';
// Offline evaluation of the local engine (no network, no AI key).
// Usage: node tests/run_eval.js [-v]
process.env.DEMO_MODE = '1';
process.env.INTEL_OFFLINE = '1';
const fs = require('fs');
const path = require('path');
const pipeline = require('../lib/pipeline');

(async () => {
  const file = process.argv.includes('--heldout') ? 'eval_heldout.json' : 'eval_set.json';
  const set = JSON.parse(fs.readFileSync(path.join(__dirname, file), 'utf8'));
  console.log('Set:', file);
  const verbose = process.argv.includes('-v');
  let tp = 0, fn = 0, fp = 0, tn = 0, tpD = 0, fpD = 0;
  const wrong = [];
  const t0 = Date.now();
  for (const s of set) {
    const r = await pipeline.analyze({ text: s.text, lang: 'en' });
    const flagged = r.score >= 30, danger = r.score >= 70;
    if (s.label === 'scam') { flagged ? tp++ : fn++; if (danger) tpD++; if (!flagged) wrong.push(['MISSED', s, r]); }
    else { flagged ? fp++ : tn++; if (danger) fpD++; if (flagged) wrong.push(['FALSE ALARM', s, r]); }
    if (verbose) console.log(String(r.score).padStart(3), r.verdict.padEnd(10), s.label.padEnd(5), s.tag);
  }
  const pct = x => (100 * x).toFixed(1) + '%';
  const precision = tp / ((tp + fp) || 1), recall = tp / ((tp + fn) || 1);
  console.log(`\nSamples: ${set.length} (${tp + fn} scam, ${tn + fp} safe)  |  engine: local rules + retrieval  |  ${(Date.now() - t0)} ms`);
  console.log(`Flagged as suspicious or dangerous (score >= 30):  precision ${pct(precision)}  recall ${pct(recall)}  false-positive rate ${pct(fp / ((fp + tn) || 1))}`);
  console.log(`Rated dangerous (score >= 70):  scams caught ${tpD}/${tp + fn}  safe wrongly dangerous ${fpD}/${tn + fp}`);
  console.log(`Confusion: TP ${tp}  FN ${fn}  FP ${fp}  TN ${tn}`);
  for (const [k, s, r] of wrong) console.log(`  ${k}: [${s.tag}] score ${r.score} (${r.verdict}) - ${s.text.slice(0, 70).replace(/\n/g, ' ')}`);
  process.exit(0);
})();
