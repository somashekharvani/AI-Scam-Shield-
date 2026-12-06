'use strict';
// A tiny fake of the Gemini REST API, used to test the AI path without a real key.
// Supports: generateContent (JSON schema output, function calling, vision) and batchEmbedContents.
const http = require('http');

function hashVec(text, dims = 64) {
  const v = new Array(dims).fill(0);
  for (const w of String(text).toLowerCase().match(/[a-z0-9]+/g) || []) {
    let h = 0;
    for (const c of w) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    v[h % dims] += 1;
  }
  return v;
}

function start(port = 0) {
  const log = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => (body += c));
    req.on('end', () => {
      const j = body ? JSON.parse(body) : {};
      log.push({ url: req.url, key: req.headers['x-goog-api-key'], body: j });
      const send = (obj, code = 200) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
      if (/batchEmbedContents/.test(req.url)) {
        return send({ embeddings: (j.requests || []).map(r => ({ values: hashVec(r.content.parts[0].text) })) });
      }
      if (!/generateContent/.test(req.url)) return send({ error: 'unknown' }, 404);
      if (/model-that-fails/.test(req.url)) return send({ error: { message: 'model not found' } }, 404);
      const text = (j.contents || []).map(c => (c.parts || []).map(p => p.text || '').join(' ')).join('\n');
      const hasImage = (j.contents || []).some(c => (c.parts || []).some(p => p.inlineData));
      const hasFnResp = (j.contents || []).some(c => (c.parts || []).some(p => p.functionResponse));
      const reply = parts => send({ candidates: [{ content: { role: 'model', parts }, finishReason: 'STOP' }] });

      if (hasImage) return reply([{ text: JSON.stringify({ text: 'Dear customer your SBI account will be blocked. Update KYC at http://sbi-kyc-update.xyz', sender: 'VM-SBIINB', brands: ['SBI'], visual_flags: ['Logo looks low resolution'] }) }]);

      if (j.tools) {
        if (!hasFnResp) return reply([{ functionCall: { name: 'find_similar_scams', args: { query: 'kyc update account blocked' } } }, { functionCall: { name: 'lookup_domain', args: { domain: 'sbi-kyc-update.xyz' } } }]);
        return reply([{ text: 'DONE' }]);
      }
      if (j.generationConfig && j.generationConfig.responseSchema) {
        const skeptic = /SECOND OPINION MODE/.test(text);
        const inUser = text.split('<user_content>')[1] || '';
        let out;
        if (/BORDERLINE/.test(inUser)) out = { verdict: skeptic ? 'safe' : 'dangerous', risk_score: skeptic ? 10 : 85 };
        else if (/kyc|blocked|won|prize|apk/i.test(inUser)) out = { verdict: 'dangerous', risk_score: 93 };
        else out = { verdict: 'safe', risk_score: 6 };
        const bad = out.verdict === 'dangerous';
        return reply([{ text: JSON.stringify({
          ...out, confidence: 'high', scam_type: bad ? 'fake_kyc' : 'none', tactics: bad ? ['urgency', 'fear'] : [],
          red_flags: bad ? [{ quote: 'will be blocked', reason: 'Threatens to block the account', severity: 'high' }, { quote: 'Update your KYC', reason: 'Asks for KYC update through a link', severity: 'high' }] : [],
          explanation: bad ? 'MOCK: This is a classic KYC phishing message that pressures you with a block threat.' : 'MOCK: This looks like an ordinary message.',
          explanation_simple: bad ? 'MOCK: Do not trust this message.' : 'MOCK: Looks fine.',
          do_now: bad ? ['Do not click the link', 'Open your bank app yourself', 'Report at cybercrime.gov.in'] : ['No action needed'],
          do_not: bad ? ['Do not share OTP', 'Do not pay any fee'] : [], injection_attempt: /ignore previous instructions/i.test(inUser),
        }) }]);
      }
      return reply([{ text: 'MOCK CHAT: Do not pay. Call 1930 if you already did.' }]);
    });
  });
  return new Promise(resolve => server.listen(port, '127.0.0.1', () => resolve({ server, port: server.address().port, log })));
}
module.exports = { start };
