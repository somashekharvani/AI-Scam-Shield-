'use strict';
// Local analyst: builds the explanation, red flags and action plan from rule + URL + retrieval evidence.
// Used when no AI key is configured and as a safety net whenever an AI call fails.
const I = require('./i18n');

const BANKISH = new Set(['SBI', 'HDFC Bank', 'ICICI Bank', 'Axis Bank', 'Kotak', 'Punjab National Bank', 'Bank of Baroda', 'Canara Bank', 'Paytm', 'PhonePe', 'NPCI / BHIM']);

function pickScamType({ rules, urlResults, rag, verdict }) {
  if (verdict === 'safe') return 'none';
  const scores = { ...rules.typeScores };
  const top = rag && rag.top;
  if (top && !top.benign && top.type && top.type !== 'none') scores[top.type] = (scores[top.type] || 0) + Math.round(top.similarity * 40);
  for (const u of urlResults) {
    const b = u.static && u.static.brand;
    if (b && (b.kind === 'brand-in-domain' || b.kind === 'typosquat')) {
      const t = BANKISH.has(b.brand) ? 'phishing_bank' : 'generic_phishing';
      scores[t] = (scores[t] || 0) + 25;
    }
  }
  let best = null, bs = 0;
  for (const [t, s] of Object.entries(scores)) if (s > bs) { best = t; bs = s; }
  return best && bs >= 10 ? best : 'generic_phishing';
}

function pickTactics(rules, lang) {
  return Object.entries(rules.tactics).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([id]) => ({ id, label: I.pick(I.TACTICS[id], lang) }));
}

function build({ verdict, score, rules, urlResults, rag, injection, lang, simple }) {
  const type = pickScamType({ rules, urlResults, rag, verdict });
  const hits = rules.hits.slice().sort((a, b) => b.points - a.points);
  const reasons = hits.slice(0, 3).map(h => I.pick(h.reason, lang));
  const urlBad = [];
  for (const u of urlResults) for (const e of u.evidence || []) if (!e.good && (e.severity === 'high')) urlBad.push(e.text);
  if (reasons.length < 3) reasons.push(...urlBad.slice(0, 3 - reasons.length));
  if (injection.detected) reasons.push('It contains hidden text that tries to manipulate an AI checker');

  const phrase = I.pick(I.PHRASE['verdict_' + verdict], lang);
  const reasonLine = reasons.length ? ` ${I.pick(I.PHRASE.reasons, lang)}: ${reasons.join('; ')}.` : '';
  const tip = type !== 'none' ? ' ' + I.pick(I.TYPE_TIP[type], lang) : '';
  const explanation = (phrase + reasonLine + tip).trim();
  const simpleBase = verdict === 'dangerous' ? 'simple_danger' : verdict === 'suspicious' ? 'simple_sus' : 'simple_safe';
  const explanation_simple = `${I.pick(I.PHRASE[simpleBase], lang)}${reasons[0] ? ' ' + reasons[0] + '.' : ''}`;

  const red_flags = [];
  for (const h of hits) {
    if (red_flags.length >= 6) break;
    const quote = h.spans && h.spans[0] ? h.spans[0].text.slice(0, 100) : '';
    red_flags.push({ quote, reason: I.pick(h.reason, lang), severity: h.severity, source: h.kind });
  }
  for (const u of urlResults) {
    const worst = (u.evidence || []).filter(e => !e.good && e.severity !== 'info').sort((a, b) => ({ high: 3, medium: 2, low: 1 }[b.severity] || 0) - ({ high: 3, medium: 2, low: 1 }[a.severity] || 0))[0];
    if (worst && red_flags.length < 8) red_flags.push({ quote: u.raw, reason: worst.text, severity: worst.severity, source: 'url' });
  }
  const vkey = verdict;
  return {
    scam_type: type,
    tactics: pickTactics(rules, lang),
    red_flags,
    explanation,
    explanation_simple,
    do_now: I.pick(I.DO_NOW[vkey], lang),
    do_not: I.pick(I.DO_NOT[vkey], lang),
    tip: type !== 'none' ? I.pick(I.TYPE_TIP[type], lang) : '',
  };
}

// Offline answer for follow-up questions when no LLM is available.
function chatReply(message, ctx, lang) {
  const m = String(message || '').toLowerCase();
  const L = (en, hi, te) => ({ en, hi, te }[I.norm(lang)]);
  const verdict = ctx && ctx.verdict;
  if (/(already|clicked|shared|paid|sent|lost|gave|entered|खो|भेज|दे दिया|క్లిక్|పంపా|ఇచ్చా)/.test(m))
    return L('Act fast: call your bank right now and ask them to block the card/account and reverse the payment. Dial 1930 (cyber-crime helpline) and file a complaint at cybercrime.gov.in. Change passwords of any account you used and do not reply to the sender again.',
      'तुरंत कदम उठाएं: अभी बैंक को कॉल करके कार्ड/खाता ब्लॉक करवाएं और भुगतान रोकने को कहें। 1930 (साइबर अपराध हेल्पलाइन) पर कॉल करें और cybercrime.gov.in पर शिकायत करें। इस्तेमाल किए गए खातों के पासवर्ड बदलें और भेजने वाले को जवाब न दें।',
      'వెంటనే చర్య తీసుకోండి: ఇప్పుడే బ్యాంకుకు కాల్ చేసి కార్డ్/ఖాతా బ్లాక్ చేయించండి, చెల్లింపును ఆపమని చెప్పండి. 1930 (సైబర్ క్రైమ్ హెల్ప్‌లైన్) కు కాల్ చేసి cybercrime.gov.in లో ఫిర్యాదు చేయండి. ఉపయోగించిన ఖాతాల పాస్‌వర్డ్‌లు మార్చండి, పంపినవారికి మళ్లీ సమాధానం ఇవ్వకండి.');
  if (/(pay|money|transfer|fee|send|paise|पैसे|भुगतान|డబ్బు|చెల్లి)/.test(m))
    return verdict === 'safe'
      ? L('Only pay through the official app or website that you open yourself, and only if you were expecting this payment.', 'भुगतान सिर्फ़ खुद खोले आधिकारिक ऐप/वेबसाइट से करें, और तभी जब आप इसकी उम्मीद कर रहे हों।', 'అధికారిక యాప్/వెబ్‌సైట్‌ను మీరే తెరిచి, ఈ చెల్లింపును మీరు ఆశిస్తున్నప్పుడు మాత్రమే చెల్లించండి.')
      : L('No. Do not pay or send anything. Real banks, officers and employers do not ask for money or fees through messages. Verify using the official number on your card or the organisation\'s own website.', 'नहीं। कुछ भी भुगतान या ट्रांसफ़र न करें। असली बैंक, अधिकारी या नियोक्ता संदेश से पैसे या शुल्क नहीं मांगते। कार्ड पर छपे नंबर या संस्था की अपनी वेबसाइट से जाँच करें।', 'వద్దు. ఏదీ చెల్లించకండి, పంపకండి. నిజమైన బ్యాంకులు, అధికారులు, యజమానులు సందేశాల ద్వారా డబ్బు లేదా రుసుము అడగరు. కార్డ్‌పై ఉన్న నంబర్ లేదా సంస్థ సొంత వెబ్‌సైట్ ద్వారా ధృవీకరించండి.');
  if (/(otp|pin|code|password|cvv|ओटीपी|पिन|కోడ్|పిన్)/.test(m))
    return L('Never share an OTP, PIN, CVV or password with anyone, even if they say they are from the bank. Banks never ask for these.', 'OTP, पिन, CVV या पासवर्ड किसी को न बताएं, चाहे वह खुद को बैंक का बताए। बैंक कभी नहीं मांगते।', 'OTP, పిన్, CVV లేదా పాస్‌వర్డ్ ఎవరికీ చెప్పకండి, బ్యాంకు నుండి అని చెప్పినా సరే. బ్యాంకులు ఎప్పుడూ అడగవు.');
  if (/(click|link|open|download|install|क्लिक|लिंक|లింక్|క్లిక్)/.test(m))
    return L('Do not click the link or install anything from it. If you want to check the claim, open the official app or type the organisation\'s website address yourself.', 'लिंक पर क्लिक न करें और उससे कुछ इंस्टॉल न करें। जाँच करनी हो तो आधिकारिक ऐप खोलें या संस्था की वेबसाइट खुद टाइप करें।', 'లింక్‌పై క్లిక్ చేయకండి, దాని నుండి ఏదీ ఇన్‌స్టాల్ చేయకండి. తనిఖీ చేయాలంటే అధికారిక యాప్ తెరవండి లేదా వెబ్‌సైట్ చిరునామాను మీరే టైప్ చేయండి.');
  if (/(report|complain|police|रिपोर्ट|शिकायत|ఫిర్యాదు)/.test(m))
    return L('You can report at cybercrime.gov.in or call 1930. Keep screenshots of the message, the sender number and any payment details.', 'आप cybercrime.gov.in पर रिपोर्ट कर सकते हैं या 1930 पर कॉल करें। संदेश, भेजने वाले का नंबर और भुगतान विवरण के स्क्रीनशॉट रखें।', 'మీరు cybercrime.gov.in లో నివేదించవచ్చు లేదా 1930 కు కాల్ చేయవచ్చు. సందేశం, పంపినవారి నంబర్, చెల్లింపు వివరాల స్క్రీన్‌షాట్‌లు ఉంచండి.');
  return verdict === 'safe'
    ? L('The message looks normal, but stay careful: never share codes and use only official apps or websites.', 'संदेश सामान्य लगता है, फिर भी सावधान रहें: कोड साझा न करें और केवल आधिकारिक ऐप/वेबसाइट का उपयोग करें।', 'సందేశం సాధారణంగా కనిపిస్తోంది, అయినా జాగ్రత్తగా ఉండండి: కోడ్‌లు చెప్పకండి, అధికారిక యాప్/వెబ్‌సైట్లనే వాడండి.')
    : L('Treat this message as unsafe. Do not click, reply or pay. Contact the organisation through its official app or number, and report it at cybercrime.gov.in or 1930 if you are worried.', 'इस संदेश को असुरक्षित मानें। क्लिक, जवाब या भुगतान न करें। संस्था के आधिकारिक ऐप/नंबर से संपर्क करें, चिंता हो तो cybercrime.gov.in या 1930 पर रिपोर्ट करें।', 'ఈ సందేశాన్ని సురక్షితం కాదని భావించండి. క్లిక్, సమాధానం, చెల్లింపు చేయకండి. సంస్థను అధికారిక యాప్/నంబర్ ద్వారా సంప్రదించండి, ఆందోళన ఉంటే cybercrime.gov.in లేదా 1930 లో నివేదించండి.');
}

module.exports = { build, chatReply };
