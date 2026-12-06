import { STR, SAMPLES, QUIZ } from './strings.js';

/* ---------- tiny helpers (all DOM is built with textContent, never innerHTML with user data) ---------- */
const $ = (s, r = document) => r.querySelector(s);
function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) { if (kid == null || kid === false) continue; e.append(kid.nodeType ? kid : document.createTextNode(String(kid))); }
  return e;
}
const ICONS = {
  shield: '<svg viewBox="0 0 64 64" aria-hidden="true"><path d="M32 4 8 13v17c0 15 10 26 24 30 14-4 24-15 24-30V13z" fill="#2438A8"/><circle cx="30" cy="30" r="9" fill="none" stroke="#fff" stroke-width="4"/><path d="m37 37 9 9" stroke="#fff" stroke-width="4" stroke-linecap="round"/></svg>',
  upload: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 16V4m0 0-4 4m4-4 4 4M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg>',
  mic: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>',
  download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4v12m0 0-4-4m4 4 4-4M4 20h16"/></svg>',
  speaker: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 9v6h4l5 4V5L8 9zM17 8a5 5 0 0 1 0 8"/></svg>',
  phone: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2z"/></svg>',
};
const ico = n => { const s = document.createElement('span'); s.innerHTML = ICONS[n]; s.style.display = 'inline-flex'; s.style.width = n === 'shield' ? '30px' : '18px'; s.style.height = s.style.width; return s; };

const ls = { get: (k, d) => { try { const v = localStorage.getItem('ss_' + k); return v == null ? d : v; } catch { return d; } }, set: (k, v) => { try { localStorage.setItem('ss_' + k, v); } catch { /* private mode */ } } };

const state = {
  lang: ['en', 'hi', 'te'].includes(ls.get('lang', 'en')) ? ls.get('lang', 'en') : 'en',
  simple: ls.get('simple', '0') === '1', theme: ls.get('theme', ''),
  view: 'check', text: '', image: null, busy: false, result: null, health: null, chat: [], patterns: null, filter: 'all', quiz: { i: 0, score: 0, answered: false, done: false }, error: '',
};
const t = (k, vars) => { let s = (STR[state.lang] && STR[state.lang][k]) || STR.en[k] || k; if (vars) for (const [a, b] of Object.entries(vars)) s = s.replace('{' + a + '}', b); return s; };
const loc = o => (o && (o[state.lang] || o.en)) || '';
const announce = m => { const l = $('#live'); if (l) l.textContent = m; };
const api = async (path, body) => {
  const res = await fetch(path, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : undefined);
  let j = null; try { j = await res.json(); } catch { /* ignore */ }
  if (!res.ok) throw new Error((j && j.error) || t('error_generic'));
  return j;
};

/* ---------- theme ---------- */
function applyTheme() { if (state.theme) document.documentElement.dataset.theme = state.theme; else delete document.documentElement.dataset.theme; }
const isDark = () => state.theme === 'dark' || (!state.theme && matchMedia('(prefers-color-scheme: dark)').matches);

/* ---------- history ---------- */
const histLoad = () => { try { return JSON.parse(ls.get('hist', '[]')); } catch { return []; } };
function histSave(r) {
  const slim = { ...r, screenshot: r.screenshot ? { ...r.screenshot, text: '' } : null };
  const list = [{ id: r.id, createdAt: r.createdAt, result: slim }, ...histLoad().filter(x => x.id !== r.id)].slice(0, 15);
  ls.set('hist', JSON.stringify(list));
}

/* ---------- app shell ---------- */
function render() {
  document.documentElement.lang = state.lang;
  document.body.classList.toggle('simple', state.simple);
  applyTheme();
  const app = $('#app');
  app.replaceChildren(header(), h('main', { id: 'main' }, h('div', { class: 'wrap' }, state.view === 'check' ? checkView() : state.view === 'learn' ? learnView() : historyView())), h('footer', {}, h('div', { class: 'wrap' }, t('footer'))));
  if (state.view === 'check') renderResult();
}

function header() {
  const tab = (v, label) => h('button', { type: 'button', 'aria-current': state.view === v ? 'page' : null, onclick: () => { state.view = v; render(); if (v === 'learn') loadPatterns(); window.scrollTo(0, 0); } }, label);
  const langBtn = (code, label) => h('button', { type: 'button', 'aria-pressed': String(state.lang === code), lang: code, onclick: () => setLang(code) }, label);
  const hl = state.health;
  const engine = h('span', { class: 'engine', title: hl ? `Safe Browsing: ${hl.reputation.safeBrowsing ? 'on' : 'off'}, VirusTotal: ${hl.reputation.virusTotal ? 'on' : 'off'}` : '' },
    h('span', { class: 'dot ' + (hl && hl.engine !== 'local' ? 'ai' : '') }), hl ? (hl.engine !== 'local' ? t('engine_ai') : t('engine_local')) : '');
  return h('header', { class: 'top' }, h('div', { class: 'wrap' },
    h('a', { class: 'brand', href: '/', onclick: e => { e.preventDefault(); state.view = 'check'; render(); } }, ico('shield'), 'Scam Shield'),
    h('nav', { class: 'tabs', 'aria-label': 'Main' }, tab('check', t('nav_check')), tab('learn', t('nav_learn')), tab('history', t('nav_history'))),
    h('div', { class: 'tools' },
      h('div', { class: 'seg', role: 'group', 'aria-label': t('lang') }, langBtn('en', 'English'), langBtn('hi', 'हिन्दी'), langBtn('te', 'తెలుగు')),
      h('label', { class: 'switch' }, h('input', { type: 'checkbox', checked: state.simple, onchange: e => { state.simple = e.target.checked; ls.set('simple', state.simple ? '1' : '0'); document.body.classList.toggle('simple', state.simple); renderResult(); } }), t('simple')),
      h('label', { class: 'switch' }, h('input', { type: 'checkbox', checked: isDark(), onchange: e => { state.theme = e.target.checked ? 'dark' : 'light'; ls.set('theme', state.theme); applyTheme(); } }), t('dark')),
      engine)));
}

function setLang(code) {
  if (code === state.lang) return;
  state.lang = code; ls.set('lang', code);
  render();
  if (state.view === 'check' && state.result && state.result.inputText) { state.text = state.result.inputText; analyze(true); }
}

/* ---------- check view ---------- */
function checkView() {
  const ta = h('textarea', { id: 'msg', rows: '8', placeholder: t('placeholder'), 'aria-label': t('placeholder'), spellcheck: 'false',
    oninput: e => { state.text = e.target.value; }, onkeydown: e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') analyze(); } });
  ta.value = state.text;
  const file = h('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp', class: 'sr', id: 'file', tabindex: '-1', onchange: onFile });
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  const stages = [1, 2, 3, 4, 5].map(n => h('li', { 'data-s': n }, h('span', { class: 'node' }, String(n)), h('b', {}, t('stage_' + n)), h('small', {}, t('stage_' + n + 'd'))));
  return h('div', {},
    h('section', { class: 'hero' }, h('h1', {}, t('hero_title')), h('p', {}, t('hero_sub'))),
    h('div', { class: 'desk' },
      h('div', {},
        h('div', { class: 'sheet paper' }, ta,
          state.image ? h('div', { class: 'thumb' }, h('img', { src: state.image.preview, alt: '' }), h('span', { class: 'grow' }, t('img_added')), h('button', { class: 'btn small', type: 'button', onclick: () => { state.image = null; render(); } }, t('img_remove'))) : null,
          h('div', { class: 'actions' },
            file,
            h('button', { class: 'btn', type: 'button', onclick: () => $('#file').click() }, ico('upload'), t('btn_upload')),
            SR ? h('button', { class: 'btn', type: 'button', id: 'micbtn', 'aria-pressed': 'false', onclick: () => toggleMic(SR) }, ico('mic'), t('btn_speak')) : null,
            h('button', { class: 'btn', type: 'button', onclick: () => { state.text = ''; state.image = null; state.result = null; state.chat = []; render(); $('#msg').focus(); } }, t('btn_clear')),
            h('span', { class: 'grow' }),
            h('button', { class: 'btn primary', type: 'button', id: 'go', onclick: () => analyze() }, t('btn_check')))),
        h('div', { class: 'samples' }, h('span', {}, t('samples_label')), SAMPLES.map(s => h('button', { class: 'chip', type: 'button', onclick: () => { state.text = s.text; state.image = null; $('#msg').value = s.text; $('#msg').focus(); } }, loc(s.label)))),
        h('p', { class: 'note-line' }, t('privacy_line')),
        h('div', { id: 'err' })),
      h('aside', { class: 'sheet pipe', 'aria-label': t('stages_title') }, h('h2', {}, t('stages_title')), h('ol', { id: 'stages' }, stages))),
    h('div', { id: 'result', tabindex: '-1' }));
}

async function onFile(e) {
  const f = e.target.files && e.target.files[0];
  if (!f) return;
  if (!/^image\//.test(f.type)) return;
  try { state.image = await shrink(f); state.text = $('#msg').value; render(); } catch { setError(t('error_generic')); }
}
function shrink(file) {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      const max = 1280, sc = Math.min(1, max / Math.max(img.width, img.height));
      const c = document.createElement('canvas'); c.width = Math.round(img.width * sc); c.height = Math.round(img.height * sc);
      c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
      const data = c.toDataURL('image/jpeg', 0.85); URL.revokeObjectURL(url);
      resolve({ mime: 'image/jpeg', data: data.split(',')[1], preview: data });
    };
    img.onerror = reject; img.src = url;
  });
}
let rec = null;
function toggleMic(SR) {
  const btn = $('#micbtn');
  if (rec) { rec.stop(); return; }
  rec = new SR(); rec.lang = { en: 'en-IN', hi: 'hi-IN', te: 'te-IN' }[state.lang]; rec.interimResults = false; rec.continuous = true;
  rec.onresult = ev => { let s = ''; for (let i = ev.resultIndex; i < ev.results.length; i++) s += ev.results[i][0].transcript + ' '; const ta = $('#msg'); ta.value = (ta.value + ' ' + s).trim(); state.text = ta.value; };
  rec.onend = () => { rec = null; if ($('#micbtn')) { $('#micbtn').setAttribute('aria-pressed', 'false'); $('#micbtn').lastChild.textContent = t('btn_speak'); } };
  rec.onerror = () => { rec = null; };
  rec.start(); btn.setAttribute('aria-pressed', 'true'); btn.lastChild.textContent = t('btn_stop');
}
const setError = m => { const e = $('#err'); if (e) e.replaceChildren(m ? h('div', { class: 'error', role: 'alert' }, m) : ''); };

let stageTimer = null;
function runStages(on) {
  clearInterval(stageTimer);
  const items = [...document.querySelectorAll('#stages li')];
  if (!on) { items.forEach(li => { li.className = 'done'; }); return; }
  let i = 0;
  const paint = () => items.forEach((li, k) => { li.className = k < i ? 'done' : k === i ? 'active' : ''; });
  paint();
  stageTimer = setInterval(() => { if (i < 3) { i++; paint(); } }, 800);
}

async function analyze(quiet) {
  if (state.busy) return;
  const ta = $('#msg'); if (ta) state.text = ta.value;
  if (!state.text.trim() && !state.image) { setError(t('placeholder')); if (ta) ta.focus(); return; }
  state.busy = true; setError('');
  const btn = $('#go'); if (btn) { btn.disabled = true; btn.textContent = t('btn_checking') + '...'; }
  runStages(true); announce(t('btn_checking'));
  const t0 = Date.now();
  try {
    const body = { text: state.text, lang: state.lang, simple: state.simple };
    if (state.image) body.image = { mime: state.image.mime, data: state.image.data };
    const res = await api('/api/analyze', body);
    const wait = Math.max(0, 900 - (Date.now() - t0)); if (wait) await new Promise(r => setTimeout(r, wait));
    state.result = res; if (!quiet) state.chat = [];
    histSave(res); runStages(false); renderResult(!quiet);
    announce(`${t('verdict_' + res.verdict)}. ${t('score_of', { n: res.score })}`);
  } catch (e) {
    clearInterval(stageTimer); document.querySelectorAll('#stages li').forEach(li => { li.className = ''; });
    setError(e.message || t('error_generic'));
  } finally { state.busy = false; const b = $('#go'); if (b) { b.disabled = false; b.textContent = t('btn_check'); } }
}

/* ---------- result view ---------- */
const sevRank = { high: 3, medium: 2, low: 1, info: 0 };
function flash(n) { const a = document.querySelector(`.note[data-n="${n}"]`), b = document.querySelector(`.hl[data-n="${n}"]`); for (const x of [a, b]) if (x) { x.classList.remove('flash'); void x.offsetWidth; x.classList.add('flash'); } if (a) a.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }

function markedText(r) {
  const text = r.inputText || '', nodes = [], notes = [];
  let pos = 0;
  for (const hl of r.highlights || []) {
    if (hl.start < pos || hl.end > text.length) continue;
    nodes.push(text.slice(pos, hl.start));
    const n = notes.length + 1; notes.push({ n, ...hl, quote: text.slice(hl.start, hl.end) });
    nodes.push(h('mark', { class: 'hl sev-' + hl.severity, 'data-n': n, tabindex: '0', role: 'button', 'aria-label': `Note ${n}: ${hl.reason}`, title: hl.reason, onclick: () => flash(n), onkeydown: e => { if (e.key === 'Enter') flash(n); } }, text.slice(hl.start, hl.end), h('sup', {}, String(n))));
    pos = hl.end;
  }
  nodes.push(text.slice(pos));
  return { nodes, notes };
}

function renderResult(scroll) {
  const box = $('#result'); if (!box) return;
  const r = state.result;
  if (!r) { box.replaceChildren(); return; }
  const vcls = { safe: 'v-safe', suspicious: 'v-suspicious', dangerous: 'v-dangerous' }[r.verdict];
  const { nodes, notes } = markedText(r);
  const lowerText = (r.inputText || '').toLowerCase();
  const extra = (r.redFlags || []).filter(f => !f.quote || !lowerText.includes(f.quote.toLowerCase()));
  const parts = r.breakdown.parts;

  const noteItems = notes.map(n => h('li', { class: 'note sev-' + n.severity, 'data-n': n.n },
    h('q', {}, h('span', { class: 'n' }, String(n.n)), n.quote), h('span', { class: 'why' }, n.reason.split(' | ').join('  /  '))));
  const extraItems = extra.map(f => h('li', { class: 'note sev-' + (f.severity || 'medium') }, f.quote ? h('q', {}, f.quote) : null, h('span', { class: 'why' }, f.reason)));

  const bars = ['L', 'U', 'D', 'K', 'S'].map(k => {
    const p = parts[k]; const off = p.score == null;
    return h('div', { class: 'bar' + (off ? ' off' : '') }, h('div', {}, t('part_' + k), h('small', {}, off ? t('part_unused') : t('counts_for', { n: Math.round(p.weight * 100) }))),
      h('div', { class: 'track' }, off ? null : h('div', { class: 'fill', style: `width:${p.score}%` })), h('b', {}, off ? '' : String(p.score)));
  });

  const doc = h('div', { class: 'sheet doc' },
    h('div', { class: 'doc-head' }, h('h2', {}, t('msg_title')),
      h('div', { class: 'stamp', role: 'img', 'aria-label': `${t('verdict_' + r.verdict)}, ${t('score_of', { n: r.score })}` }, h('b', {}, t('verdict_' + r.verdict)), h('small', {}, t('score_of', { n: r.score })))),
    r.injection.detected ? h('div', { class: 'banner' }, t('injection_title')) : null,
    r.uncertain ? h('div', { class: 'banner warn' }, t('uncertain')) : null,
    r.obfuscation ? h('div', { class: 'banner warn' }, t('obf_title')) : null,
    h('p', { class: 'msg' }, nodes),
    h('div', { class: 'meter', 'aria-hidden': 'true' }, h('i', { style: `left:${r.score}%` })),
    h('div', { class: 'meter-l', 'aria-hidden': 'true' }, h('span', {}, '0'), h('span', {}, t('verdict_safe')), h('span', {}, t('verdict_suspicious')), h('span', {}, t('verdict_dangerous')), h('span', {}, '100')),
    h('p', { class: 'note-line' }, `${t('conf')}: ${t('conf_' + r.confidence)}`));

  const side = h('div', { class: 'sheet panel' }, h('h2', {}, t('notes_title')),
    notes.length || extra.length ? h('ul', { class: 'notes' }, noteItems, extraItems.length && notes.length ? h('li', {}, h('small', {}, t('notes_other'))) : null, extraItems) : h('p', {}, t('notes_none')));

  const explain = h('div', { class: 'sheet panel' }, h('h2', {}, t('explain_title')),
    h('p', { class: state.simple ? 'body-simple' : 'lead' }, state.simple ? r.explanationSimple : r.explanation),
    r.scamType.id !== 'none' ? h('div', {}, h('h3', {}, t('type_title')), h('div', { class: 'chips' }, h('span', { class: 'chip static type' }, r.scamType.label))) : null,
    r.tactics.length ? h('div', {}, h('h3', {}, t('tactics_title')), h('div', { class: 'chips' }, r.tactics.map(x => h('span', { class: 'chip static' }, x.label)))) : null);

  const todo = h('div', { class: 'sheet panel' }, h('h2', {}, t('now_title')), h('ul', { class: 'do' }, r.doNow.map(x => h('li', {}, x))),
    r.doNot.length ? h('div', {}, h('h2', { style: 'margin-top:18px' }, t('not_title')), h('ul', { class: 'dont' }, r.doNot.map(x => h('li', {}, x)))) : null);

  const help = r.verdict !== 'safe' ? h('section', { class: 'help' }, h('h2', {}, t('report_title')), h('p', {}, t('report_text')),
    h('div', { class: 'share' }, h('a', { class: 'btn', href: 'tel:1930' }, ico('phone'), t('call_1930')), h('a', { class: 'btn', href: 'https://cybercrime.gov.in', target: '_blank', rel: 'noopener noreferrer' }, t('report_site') + ' (cybercrime.gov.in)'))) : null;

  const how = h('div', { class: 'sheet panel', style: 'margin-top:24px' }, h('h2', {}, t('how_title')), h('div', { class: 'bars' }, bars),
    h('div', { class: 'final' }, h('span', {}, t('final_score')), h('b', {}, String(r.score)), h('span', {}, `/ 100`)),
    ...r.breakdown.overrides.map(o => h('p', { class: 'raise' }, `${t('raised')}: ${o}`)));

  const urlsPanel = h('div', { class: 'sheet panel', style: 'margin-top:24px' }, h('h2', {}, t('links_title')), r.urls.length ? r.urls.map(urlCard) : h('p', {}, t('no_links')));

  const sim = h('div', { class: 'sheet panel', style: 'margin-top:24px' }, h('h2', {}, t('similar_title')),
    h('div', { class: 'sim' }, r.similar.map(s => h('div', { class: 'row' }, h('div', {}, h('b', {}, s.name), s.benign ? h('small', {}, '  ' + t('genuine_pattern')) : null, h('div', { class: 'track' }, h('div', { class: 'fill' + (s.benign ? ' ok' : ''), style: `width:${Math.round(s.similarity * 100)}%` }))), h('span', {}, t('match', { n: Math.round(s.similarity * 100) }))))),
    r.similar[0] && r.similar[0].advice ? h('p', { style: 'margin-top:12px' }, r.similar[0].advice) : null,
    h('details', {}, h('summary', {}, t('evidence_title')), h('ul', { class: 'ev' }, r.evidence.map(e => h('li', { class: e.good ? 'good' : e.severity }, e.text)))),
    r.engine !== 'local' ? h('details', {}, h('summary', {}, t('agent_title')), r.agent.calls.length ? h('div', { class: 'calls' }, r.agent.calls.map(c => h('div', {}, h('code', {}, `${c.tool}(${Object.values(c.args).join(', ')})`), ' ', c.result))) : h('p', {}, t('agent_none'))) : null,
    r.screenshot ? h('details', { open: true }, h('summary', {}, t('screenshot_title')), h('p', {}, `${t('screenshot_sender')}: ${r.screenshot.sender || '-'}`), r.screenshot.flags.length ? h('ul', { class: 'ev' }, r.screenshot.flags.map(f => h('li', { class: 'medium' }, f))) : null) : null,
    h('div', { class: 'meta' },
      h('span', {}, r.engine !== 'local' ? t('engine_used_ai', { m: r.model || r.engine }) : (r.llmError ? t('engine_fallback') : t('engine_used_local'))),
      h('span', {}, r.engine === 'local' ? t('privacy_local') : r.privacy.masked ? t('privacy_masked', { n: r.privacy.masked }) : t('privacy_none')),
      h('span', {}, t('took', { s: (r.timings.total / 1000).toFixed(1) }))));

  const share = h('div', { class: 'sheet panel', style: 'margin-top:24px' }, h('h2', {}, t('share_title')),
    h('div', { class: 'share' },
      h('button', { class: 'btn', type: 'button', onclick: copyWarning }, ico('copy'), t('copy_warning')),
      h('button', { class: 'btn', type: 'button', onclick: downloadCard }, ico('download'), t('dl_card')),
      h('button', { class: 'btn', type: 'button', id: 'readbtn', onclick: readAloud }, ico('speaker'), t('read_aloud'))));

  const chat = h('div', { class: 'sheet panel chat' }, h('h2', {}, t('ask_title')),
    h('div', { class: 'samples' }, [t('ask_s1'), t('ask_s2'), t('ask_s3')].map(q => h('button', { class: 'chip', type: 'button', onclick: () => ask(q) }, q))),
    h('div', { class: 'log', id: 'chatlog', 'aria-live': 'polite' }),
    h('form', { onsubmit: e => { e.preventDefault(); const i = $('#askin'); const q = i.value.trim(); if (q) { i.value = ''; ask(q); } } },
      h('input', { type: 'text', id: 'askin', placeholder: t('ask_placeholder'), 'aria-label': t('ask_placeholder'), maxlength: '300' }), h('button', { class: 'btn primary', type: 'submit' }, t('ask_send'))));

  box.replaceChildren(h('section', { class: 'result ' + vcls },
    h('div', { class: 'verdict-row' }, doc, side),
    h('div', { class: 'cols' }, explain, todo), help, how, urlsPanel, sim, share, chat));
  renderChat();
  if (scroll) { box.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' }); box.focus({ preventScroll: true }); }
}

function urlCard(u) {
  const tags = [];
  if (u.official) tags.push(h('span', { class: 'tag ok' }, t('link_official')));
  else if (u.brand) tags.push(h('span', { class: 'tag bad' }, t('link_brand', { b: u.brand })));
  tags.push(h('span', { class: 'tag ' + (u.risk >= 60 ? 'bad' : u.risk >= 30 ? 'mid' : 'ok') }, `${u.risk}/100`));
  const kv = [];
  if (u.ageDays != null) kv.push(['age', t('age'), t('days', { n: u.ageDays })]);
  if (u.registrar) kv.push(['reg', t('registrar'), u.registrar]);
  if (u.finalUrl) kv.push(['fin', t('leads_to'), u.finalUrl]);
  if (u.safeBrowsing) kv.push(['sb', t('sb'), u.safeBrowsing === 'flagged' ? t('flagged') : t('clean')]);
  if (u.virusTotal) kv.push(['vt', t('vt'), u.virusTotal.malicious + u.virusTotal.suspicious > 0 ? t('engines', { m: u.virusTotal.malicious + u.virusTotal.suspicious, t: u.virusTotal.malicious + u.virusTotal.suspicious + u.virusTotal.harmless }) : t('clean')]);
  return h('div', { class: 'urlcard' }, h('h3', {}, u.url), h('div', {}, tags),
    u.signals.length ? h('ul', { class: 'ev' }, u.signals.map(s => h('li', { class: s.severity }, s.text))) : null,
    kv.length ? h('dl', { class: 'kv' }, kv.map(([, a, b]) => [h('dt', {}, a), h('dd', {}, b)])) : null,
    u.screenshot ? h('img', { src: u.screenshot, alt: '', loading: 'lazy' }) : null);
}

/* ---------- chat, share, read aloud ---------- */
function renderChat() {
  const log = $('#chatlog'); if (!log) return;
  log.replaceChildren(...state.chat.map(m => h('div', { class: 'bubble ' + (m.role === 'user' ? 'me' : 'bot') }, m.text)));
}
async function ask(q) {
  const r = state.result; if (!r) return;
  const history = state.chat.slice();
  state.chat.push({ role: 'user', text: q }); renderChat();
  state.chat.push({ role: 'assistant', text: '...' }); renderChat();
  try {
    const res = await api('/api/chat', { message: q, history, lang: state.lang, context: { verdict: r.verdict, score: r.score, scamType: r.scamType.label, redFlags: r.redFlags.map(f => f.reason) } });
    state.chat[state.chat.length - 1].text = res.reply;
  } catch (e) { state.chat[state.chat.length - 1].text = e.message; }
  renderChat();
}
function warningText() {
  const r = state.result;
  const snippet = (r.inputText || '').replace(/\s+/g, ' ').slice(0, 140);
  return `Scam Shield: ${t('verdict_' + r.verdict)} (${t('score_of', { n: r.score })})\n${r.scamType.id !== 'none' ? r.scamType.label + '\n' : ''}\n"${snippet}"\n\n${r.doNow.slice(0, 3).map(x => '- ' + x).join('\n')}\n\n${t('report_text')}`;
}
async function copyWarning() {
  const txt = warningText();
  try { await navigator.clipboard.writeText(txt); } catch { const ta = h('textarea', { class: 'sr' }); ta.value = txt; document.body.append(ta); ta.select(); document.execCommand('copy'); ta.remove(); }
  announce(t('copied')); toast(t('copied'));
}
function toast(msg) { const old = $('#toast'); if (old) old.remove(); const el = h('div', { id: 'toast', role: 'status', style: 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:var(--ink);color:var(--paper);padding:10px 18px;border-radius:8px;z-index:30;max-width:90vw' }, msg); document.body.append(el); setTimeout(() => el.remove(), 3000); }
function wrap(ctx, text, x, y, maxW, lh) { const words = text.split(/(\s+)/); let line = ''; for (const w of words) { if (ctx.measureText(line + w).width > maxW && line.trim()) { ctx.fillText(line.trim(), x, y); y += lh; line = w.trimStart(); } else line += w; } if (line.trim()) { ctx.fillText(line.trim(), x, y); y += lh; } return y; }
async function downloadCard() {
  const r = state.result;
  const col = { safe: ['#0e7a5f', '#e3f4ee'], suspicious: ['#a85f00', '#fff1d6'], dangerous: ['#c42b2b', '#fde6e4'] }[r.verdict];
  try { await document.fonts.load('700 40px "Bricolage Grotesque"'); await document.fonts.load('400 30px "Noto Sans"'); await document.fonts.load('400 30px "Noto Sans Devanagari"'); await document.fonts.load('400 30px "Noto Sans Telugu"'); } catch { /* fonts optional */ }
  const c = document.createElement('canvas'); c.width = 1080; c.height = 1350; const x = c.getContext('2d');
  x.fillStyle = '#f3f5fa'; x.fillRect(0, 0, 1080, 1350);
  x.fillStyle = col[1]; x.fillRect(0, 0, 1080, 420);
  x.fillStyle = '#161b33'; x.font = '700 40px "Bricolage Grotesque","Noto Sans",sans-serif'; x.fillText('Scam Shield', 64, 90);
  x.save(); x.translate(64, 150); x.strokeStyle = col[0]; x.lineWidth = 8; x.strokeRect(0, 0, 640, 170);
  x.fillStyle = col[0]; x.font = '700 84px "Bricolage Grotesque","Noto Sans","Noto Sans Devanagari","Noto Sans Telugu",sans-serif'; x.fillText(t('verdict_' + r.verdict).toUpperCase(), 28, 105);
  x.font = '600 30px "Noto Sans","Noto Sans Devanagari","Noto Sans Telugu",sans-serif'; x.fillText(t('score_of', { n: r.score }), 28, 150); x.restore();
  x.fillStyle = '#161b33'; x.font = '600 38px "Noto Sans","Noto Sans Devanagari","Noto Sans Telugu",sans-serif';
  let y = 500; if (r.scamType.id !== 'none') y = wrap(x, r.scamType.label, 64, y, 950, 52) + 10;
  x.font = 'italic 400 32px "Noto Sans","Noto Sans Devanagari","Noto Sans Telugu",sans-serif'; x.fillStyle = '#4a5170';
  y = wrap(x, '"' + (r.inputText || '').replace(/\s+/g, ' ').slice(0, 150) + '"', 64, y + 20, 950, 46) + 30;
  x.font = '400 34px "Noto Sans","Noto Sans Devanagari","Noto Sans Telugu",sans-serif'; x.fillStyle = '#161b33';
  for (const a of r.doNow.slice(0, 3)) y = wrap(x, '- ' + a, 64, y, 950, 48) + 10;
  x.fillStyle = col[0]; x.fillRect(0, 1210, 1080, 140); x.fillStyle = '#fff'; x.font = '600 34px "Noto Sans",sans-serif';
  x.fillText('1930  |  cybercrime.gov.in', 64, 1285);
  const a = h('a', { href: c.toDataURL('image/png'), download: 'scam-shield-warning.png' }); document.body.append(a); a.click(); a.remove();
  toast(t('card_saved'));
}
function readAloud() {
  const btn = $('#readbtn');
  if (!('speechSynthesis' in window)) return;
  if (speechSynthesis.speaking) { speechSynthesis.cancel(); btn.lastChild.textContent = t('read_aloud'); return; }
  const r = state.result;
  const u = new SpeechSynthesisUtterance([t('verdict_' + r.verdict), r.explanationSimple, ...r.doNow.slice(0, 3)].join('. '));
  u.lang = { en: 'en-IN', hi: 'hi-IN', te: 'te-IN' }[state.lang]; u.onend = () => { if (btn) btn.lastChild.textContent = t('read_aloud'); };
  speechSynthesis.speak(u); btn.lastChild.textContent = t('stop_reading');
}

/* ---------- learn view ---------- */
async function loadPatterns() {
  if (state.patterns) return;
  try { state.patterns = await api('/api/patterns'); } catch { state.patterns = []; }
  if (state.view === 'learn') render();
}
function learnView() {
  const f = (k, label) => h('button', { class: 'chip', type: 'button', 'aria-pressed': String(state.filter === k), style: state.filter === k ? 'background:var(--accent);color:var(--accent-ink);border-color:var(--accent)' : '', onclick: () => { state.filter = k; render(); } }, label);
  const list = (state.patterns || []).filter(p => state.filter === 'all' || (state.filter === 'scam' ? !p.benign : p.benign));
  const sevCol = { critical: 'bad', high: 'bad', medium: 'mid', low: 'ok' };
  return h('div', {},
    h('h1', { style: 'max-width:none' }, t('learn_title')), h('p', { class: 'hero', style: 'color:var(--ink2);max-width:62ch' }, t('learn_sub')),
    h('div', { class: 'samples' }, f('all', t('filter_all')), f('scam', t('filter_scam')), f('ok', t('filter_ok'))),
    h('div', { class: 'grid' }, list.map(p => h('details', { class: 'sheet pat' }, h('summary', {}, h('b', {}, p.name), h('span', { class: 'tag ' + (p.benign ? 'ok' : sevCol[p.severity] || 'mid'), style: 'margin-left:8px;border-radius:999px;padding:0 8px;font-size:.78rem' }, p.benign ? 'OK' : p.severity)),
      h('div', { class: 'pb' }, h('p', {}, p.description), h('blockquote', {}, p.example), h('p', {}, h('b', {}, p.advice)))))),
    quizView());
}
function quizView() {
  const q = state.quiz;
  const wrap = h('section', { class: 'sheet quiz' }, h('h2', {}, t('quiz_title')), h('p', {}, t('quiz_sub')));
  if (q.done) { wrap.append(h('p', { class: 'lead' }, t('quiz_done', { n: q.score, t: QUIZ.length })), h('button', { class: 'btn primary', type: 'button', onclick: () => { state.quiz = { i: 0, score: 0, answered: false, done: false }; render(); } }, t('quiz_again'))); return wrap; }
  const item = QUIZ[q.i];
  const pick = guess => { q.answered = true; q.last = guess === item.scam; if (q.last) q.score++; render(); };
  wrap.append(h('div', { class: 'q' }, item.text));
  if (!q.answered) wrap.append(h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', onclick: () => pick(true) }, t('quiz_scam')), h('button', { class: 'btn', type: 'button', onclick: () => pick(false) }, t('quiz_ok'))));
  else wrap.append(h('div', { class: 'fb ' + (q.last ? 'right' : 'wrong'), role: 'status' }, h('b', {}, q.last ? t('quiz_right') : t('quiz_wrong')), ' ', item.why),
    h('p', {}, h('button', { class: 'btn primary', type: 'button', onclick: () => { if (q.i + 1 >= QUIZ.length) q.done = true; else { q.i++; q.answered = false; } render(); } }, t('quiz_next'))));
  wrap.append(h('p', { class: 'note-line' }, `${q.i + 1} / ${QUIZ.length}`));
  return wrap;
}

/* ---------- history view ---------- */
function historyView() {
  const list = histLoad();
  return h('div', {}, h('h1', { style: 'max-width:none' }, t('history_title')), h('p', { style: 'color:var(--ink2)' }, t('history_sub')),
    list.length ? h('div', { class: 'hist' }, list.map(e => h('div', { class: 'sheet hrow' },
      h('div', { class: 'pillscore v-' + e.result.verdict }, String(e.result.score)),
      h('div', {}, h('p', {}, h('b', {}, t('verdict_' + e.result.verdict)), e.result.scamType.id !== 'none' ? ' - ' + e.result.scamType.label : ''), h('small', {}, (e.result.inputText || '').replace(/\s+/g, ' ').slice(0, 110)), h('br'), h('small', {}, new Date(e.createdAt).toLocaleString())),
      h('button', { class: 'btn small', type: 'button', onclick: () => { state.result = e.result; state.text = e.result.inputText || ''; state.view = 'check'; state.chat = []; render(); $('#result').scrollIntoView(); } }, t('history_open')))),
      h('p', {}, h('button', { class: 'btn small', type: 'button', onclick: () => { ls.set('hist', '[]'); render(); } }, t('history_clear'))))
      : h('div', { class: 'sheet empty' }, t('history_empty')));
}

/* ---------- boot ---------- */
render();
api('/api/health').then(hl => { state.health = hl; const e = $('.engine'); if (e) { render(); } }).catch(() => {});
