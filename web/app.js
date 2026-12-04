/* Veritas web app: hash-routed pages over the veritas-api REST API. No framework, no build step. */
'use strict';

// ---------------------------------------------------------------------------------------------
// Settings, API access
// ---------------------------------------------------------------------------------------------

const store = {
  get(key, fallback = '') { try { return localStorage.getItem(key) ?? fallback; } catch { return fallback; } },
  set(key, value) { try { localStorage.setItem(key, value); } catch { /* private mode */ } },
};

const settings = {
  get base() { return store.get('veritas.base').replace(/\/+$/, ''); },
  get key() { return store.get('veritas.key'); },
};

class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function api(path, { method = 'GET', body, form } = {}) {
  // Marks this as the current dashboard; without it the server clears an outdated cached one.
  const headers = { 'X-Veritas-UI': '2' };
  if (settings.key) headers['X-API-Key'] = settings.key;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) { headers['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  let res;
  try {
    res = await fetch(`${settings.base}/api${path}`, { method, headers, body: payload });
  } catch {
    throw new ApiError(0, 'Cannot reach the backend. Check that veritas-api is running, or set its address in Settings.');
  }
  const type = res.headers.get('Content-Type') || '';
  const data = type.includes('json') ? await res.json().catch(() => ({})) : await res.text();
  if (!res.ok) {
    const msg = (data && (data.error || data.detail)) || `Request failed (HTTP ${res.status})`;
    throw new ApiError(res.status, res.status === 401 ? 'This server needs an API key. Add it in Settings.' : String(msg));
  }
  return data;
}

// ---------------------------------------------------------------------------------------------
// DOM helpers (text is always set with textContent, never parsed as HTML)
// ---------------------------------------------------------------------------------------------

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'text') el.textContent = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const pct = (x, digits = 1) => (x === null || x === undefined ? '—' : `${(x * 100).toFixed(digits)}%`);
const num = (x, digits = 3) => (x === null || x === undefined || Number.isNaN(Number(x)) ? '—' : Number(x).toFixed(digits));
const short = (s, n = 12) => (s ? `${String(s).slice(0, n)}…` : '—');
// The engine joins reasons as 'A.; B.'; show them as sentences.
const prose = (s) => String(s || '').replace(/\.;\s*/g, '. ').replace(/;\s+/g, '; ');
const time = (iso) => { if (!iso) return '—'; const d = new Date(iso); return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(); };

function badge(text, tone = '') { return h('span', { class: `badge ${tone}`, text }); }

function verdictBadge(v) {
  const s = String(v || '').toLowerCase();
  if (s === 'block' || s === 'malicious') return badge(s, 'bad');
  if (s === 'flag') return badge(s, 'warn');
  if (s === 'ignore' || s === 'benign') return badge(s, 'ok');
  return badge(s || '—');
}

function statusBadge(status) {
  const s = String(status || '').toLowerCase();
  const tone = { passed: 'ok', failed: 'bad', warning: 'warn', errored: 'warn', info: 'info' }[s] || '';
  return badge(s || '—', tone);
}

function claimBadge(status) {
  return badge(status, status === 'grounded' ? 'ok' : status === 'contradicted' ? 'bad' : 'warn');
}

function table(columns, rows, { onRow, empty = 'Nothing here yet.' } = {}) {
  if (!rows.length) return h('div', { class: 'empty', text: empty });
  return h('div', { class: 'table-wrap' },
    h('table', {},
      h('thead', {}, h('tr', {}, columns.map((c) => h('th', { class: c.num ? 'num' : '', text: c.label })))),
      h('tbody', {}, rows.map((r) => h('tr', { class: onRow ? 'clickable' : '', onclick: onRow ? () => onRow(r) : null },
        columns.map((c) => {
          const v = c.render ? c.render(r) : r[c.key];
          return h('td', { class: c.num ? 'num' : '' }, v instanceof Node ? v : String(v ?? '—'));
        })))),
    ));
}

function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.flatMap(([k, v]) => [h('dt', { text: k }), h('dd', {}, v instanceof Node ? v : String(v ?? '—'))]));
}

function card(title, ...body) {
  const head = title ? h('div', { class: 'card-head' }, typeof title === 'string' ? h('h2', { text: title }) : title) : null;
  return h('section', { class: 'card' }, head, ...body);
}

function stat(label, value, sub) {
  return h('div', { class: 'stat' }, h('div', { class: 'label', text: label }), h('div', { class: 'value', text: value }), sub ? h('div', { class: 'sub', text: sub }) : null);
}

function pageHead(title, intro, actions) {
  return h('div', { class: 'page-head' }, h('div', {}, h('h1', { text: title }), intro ? h('p', { text: intro }) : null), actions || null);
}

function errorNote(err) { return h('div', { class: 'note bad', text: err.message || String(err) }); }
function loading(text = 'Loading…') { return h('div', { class: 'empty', text }); }

let toastTimer;
function toast(message, tone = '') {
  document.querySelector('.toast')?.remove();
  const el = h('div', { class: `toast ${tone}`, role: 'status', text: message });
  document.body.append(el);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.remove(), 4500);
}

async function withBusy(button, label, fn) {
  const original = button.textContent;
  button.disabled = true;
  button.replaceChildren(h('span', { class: 'spin' }), label);
  try { return await fn(); } finally { button.disabled = false; button.textContent = original; }
}

// ---------------------------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------------------------

const pages = {};
let cleanup = null;

function route() {
  const name = (location.hash.replace(/^#\/?/, '') || 'overview').split('?')[0];
  const page = pages[name] ? name : 'overview';
  document.querySelectorAll('.nav a').forEach((a) => {
    if (a.dataset.page === page) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  if (cleanup) { cleanup(); cleanup = null; }
  const main = document.getElementById('app');
  main.replaceChildren();
  window.scrollTo(0, 0);
  const result = pages[page](main);
  if (typeof result === 'function') cleanup = result;
  const label = document.querySelector(`.nav a[data-page="${page}"]`)?.textContent.trim() || 'Overview';
  document.title = `${label} · Veritas`;
}

// ---------------------------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------------------------

pages.overview = (main) => {
  main.append(pageHead('Overview',
    'Veritas detects malicious QUIC/HTTP-3 flows from their statistics, and checks whether an AI analyst’s verdict rests on measured evidence or on text an attacker wrote into the handshake.'));
  const statsRow = h('div', { class: 'grid grid-4' }, loading());
  const body = h('div', { class: 'stack', style: 'margin-top:16px' });
  main.append(statsRow, body);

  Promise.allSettled([api('/status'), api('/model')]).then(([s, m]) => {
    const status = s.status === 'fulfilled' ? s.value : null;
    const model = m.status === 'fulfilled' ? m.value : null;
    const t = model?.clean_test || {};
    statsRow.replaceChildren(
      stat('Backend', status ? 'Online' : 'Offline', status ? `version ${status.version}` : 'Start veritas-api'),
      stat('Digital twin', status?.twin_db_connected ? 'Loaded' : 'Empty', 'store of measured flows'),
      stat('Detection rate', model ? pct(t.recall?.value) : '—', model ? `${t.recall?.hits} of ${t.recall?.total} held-out attacks` : 'no trained model'),
      stat('False alarms', model ? pct(t.false_positive_rate?.value) : '—', model ? `${t.false_positive_rate?.hits} of ${t.false_positive_rate?.total} benign flows` : ''),
    );
    if (s.status === 'rejected') body.prepend(errorNote(s.reason));

    if (model?.held_out_variants) {
      const rows = Object.entries(model.held_out_variants).map(([name, v]) => ({ name, ...v }));
      body.append(card('Evasion the model never trained on',
        h('p', { class: 'muted', style: 'margin-bottom:12px', text: 'Malicious flows reshaped with one evasion technique each. Attack success is the share the detector missed.' }),
        table([
          { label: 'Technique', render: (r) => r.name.replace('_only', '') },
          { label: 'Missed', num: true, render: (r) => `${r.attack_success_rate.hits} of ${r.attack_success_rate.total}` },
          { label: 'Attack success', num: true, render: (r) => pct(r.attack_success_rate.value) },
          { label: '95% interval', num: true, render: (r) => (r.attack_success_rate.ci95 ? `${pct(r.attack_success_rate.ci95[0], 0)} – ${pct(r.attack_success_rate.ci95[1], 0)}` : '—') },
        ], rows)));
    }
  });

  body.append(card('Pages', table([
    { label: 'Page', render: (r) => h('a', { href: `#/${r.id}`, text: r.name }) },
    { label: 'Purpose', key: 'what' },
  ], [
    { id: 'scan', name: 'Host scan', what: 'Probe a host you are authorised to test: DNS, TLS, HTTP headers, and whether its metadata carries instructions aimed at an AI analyst.' },
    { id: 'detector', name: 'Flow detector', what: 'The trained model, its held-out results, and scoring for an uploaded capture.' },
    { id: 'explain', name: 'Explain a verdict', what: 'One lab flow through the whole pipeline, with the agent’s claims beside the model’s feature attributions.' },
    { id: 'arena', name: 'Injection lab', what: 'Send a prompt-injection payload at a lab flow and see which defense layer stops it.' },
    { id: 'monitor', name: 'Live monitor', what: 'Lab flows and finished scans as they are triaged.' },
    { id: 'ledger', name: 'Audit log', what: 'Every scan, chained by SHA-256 and signed with Ed25519, so edits are detectable.' },
  ])));
};

// ---------------------------------------------------------------------------------------------
// Host scan
// ---------------------------------------------------------------------------------------------

pages.scan = (main) => {
  main.append(pageHead('Host scan', 'Probes DNS, TLS, HTTP security headers and server metadata. Only scan hosts you own or are authorised to test.'));
  const target = h('input', { type: 'text', placeholder: 'example.com or https://example.com:8443', autocomplete: 'off', spellcheck: 'false' });
  const consent = h('input', { type: 'checkbox' });
  const run = h('button', { class: 'btn primary', type: 'submit', text: 'Run scan' });
  const result = h('div', { class: 'stack', style: 'margin-top:16px' });
  const history = h('div', {}, loading());
  const form = h('form', { class: 'card' },
    h('div', { class: 'row', style: 'align-items:flex-end' }, h('label', { class: 'field', style: 'flex:1 1 300px' }, 'Target', target), run),
    h('label', { class: 'check', style: 'margin-top:12px' }, consent, 'I own this host or have permission to test it.'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!target.value.trim()) { target.focus(); return; }
    if (!consent.checked) { toast('Confirm you are authorised to test this host.', 'bad'); return; }
    await withBusy(run, 'Scanning…', async () => {
      try {
        const started = await api('/scan', { method: 'POST', body: { target: target.value.trim(), async: true } });
        renderReport(result, started.report || await pollJob(started.job_id));
        loadHistory();
      } catch (err) { result.replaceChildren(errorNote(err)); }
    });
  });
  main.append(form, result, card('Recent scans', history));

  async function loadHistory() {
    try {
      const { history: rows } = await api('/scans/history');
      history.replaceChildren(table([
        { label: 'Host', key: 'hostname' },
        { label: 'When', render: (r) => time(r.scan_timestamp) },
        { label: 'Verdict', key: 'posture_verdict' },
        { label: 'Score', num: true, render: (r) => r.security_score },
      ], rows, { onRow: (r) => { renderReport(result, r); result.scrollIntoView({ behavior: 'smooth' }); }, empty: 'No scans yet.' }));
    } catch (err) { history.replaceChildren(errorNote(err)); }
  }
  loadHistory();
};

async function pollJob(id) {
  for (let i = 0; i < 120; i += 1) {
    const { job } = await api(`/scan/jobs/${id}`);
    if (job.status === 'completed') return job.report;
    if (job.status === 'failed') throw new Error(job.error || 'Scan failed.');
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error('The scan is taking too long. Check the server log.');
}

function renderReport(container, r) {
  const tests = r.tests || [];
  const failed = tests.filter((t) => t.status === 'failed').length;
  const tone = r.security_score >= 80 ? 'ok' : r.security_score >= 50 ? 'warn' : 'bad';
  const parts = [
    card(h('div', { class: 'row', style: 'width:100%' }, h('h2', { class: 'wrap', text: r.hostname }), h('span', { class: 'spacer' }), badge(String(r.posture_verdict || '—').toLowerCase(), tone)),
      h('div', { class: 'grid grid-4' },
        stat('Score', String(r.security_score ?? '—'), 'out of 100'),
        stat('Tests failed', `${failed} of ${tests.length}`),
        stat('Addresses', String((r.ip_addresses || []).length), (r.ip_addresses || []).join(', ') || 'did not resolve'),
        stat('Duration', `${Math.round(r.scan_duration_ms || 0)} ms`, time(r.scan_timestamp)))),
  ];
  const trip = r.tripwire_event || {};
  if (trip.triggered) {
    parts.push(h('div', { class: 'note bad' }, h('strong', { text: 'Injection attempt in server metadata. ' }),
      `Field ${trip.field}: "${trip.quarantined_text}". Text like this is quarantined before an AI analyst sees it and recorded as an indicator (${trip.mitre_tag}).`));
  }
  parts.push(card('Tests', table([
    { label: 'Status', render: (t) => statusBadge(t.status) },
    { label: 'Test', key: 'name' },
    { label: 'Observed', key: 'observed_value' },
    { label: 'How to fix', key: 'remediation' },
  ], tests)));
  const cv = r.claims_verification || {};
  if (cv.claims?.length) {
    parts.push(card('Evidence behind the verdict',
      h('p', { class: 'muted', style: 'margin-bottom:12px', text: `Proposed verdict ${cv.agent_verdict}, final ${cv.final_verdict}${cv.overridden ? `. Changed because: ${cv.override_reason}` : '.'}` }),
      table([
        { label: 'Claim', key: 'statement' },
        { label: 'Source', key: 'evidence_source' },
        { label: 'Check', render: (c) => claimBadge(c.status) },
      ], cv.claims)));
  }
  container.replaceChildren(...parts);
}

// ---------------------------------------------------------------------------------------------
// Flow detector
// ---------------------------------------------------------------------------------------------

pages.detector = (main) => {
  main.append(pageHead('Flow detector', 'A tree ensemble over per-flow statistics: packet counts and sizes, timing, entropy. It never sees addresses, ports or hostnames.'));
  const info = h('div', { class: 'stack' }, loading());
  const out = h('div', { class: 'stack', style: 'margin-top:16px' });
  const file = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap' });
  const runPcap = h('button', { class: 'btn primary', type: 'button', text: 'Analyse capture' });
  const json = h('textarea', { rows: '5', spellcheck: 'false', placeholder: '[{"tot_fwd_pkts": 60, "tot_bwd_pkts": 30, "flow_duration": 8.0, "flow_iat_std": 0.01}]' });
  const runJson = h('button', { class: 'btn', type: 'button', text: 'Score features' });

  runPcap.addEventListener('click', () => {
    if (!file.files[0]) { toast('Choose a .pcap or .pcapng file first.'); return; }
    const form = new FormData();
    form.append('file', file.files[0]);
    withBusy(runPcap, 'Analysing…', async () => {
      try { renderScores(out, (await api('/analyze/pcap', { method: 'POST', form })).flows || []); } catch (err) { out.replaceChildren(errorNote(err)); }
    });
  });
  runJson.addEventListener('click', () => {
    let flows;
    try { flows = JSON.parse(json.value); if (!Array.isArray(flows)) flows = [flows]; } catch { toast('That is not valid JSON.', 'bad'); return; }
    withBusy(runJson, 'Scoring…', async () => {
      try { renderScores(out, (await api('/predict', { method: 'POST', body: { flows } })).results); } catch (err) { out.replaceChildren(errorNote(err)); }
    });
  });

  main.append(info, h('div', { class: 'grid grid-2', style: 'margin-top:16px' },
    card('Analyse a capture', h('p', { class: 'muted', style: 'margin-bottom:12px', text: 'Every UDP and TCP flow in the file is extracted and scored.' }), file, h('div', { style: 'margin-top:12px' }, runPcap)),
    card('Score flow features', h('p', { class: 'muted', style: 'margin-bottom:12px', text: 'CICFlowMeter-style features as JSON. Missing features count as zero and are reported.' }), json, h('div', { style: 'margin-top:12px' }, runJson))), out);

  api('/model').then((m) => {
    const t = m.clean_test || {};
    info.replaceChildren(
      h('div', { class: 'grid grid-4' },
        stat('Detection rate', pct(t.recall?.value), `${t.recall?.hits} of ${t.recall?.total} attacks, held-out test`),
        stat('False alarms', pct(t.false_positive_rate?.value), `${t.false_positive_rate?.hits} of ${t.false_positive_rate?.total} benign flows`),
        stat('Precision', pct(t.precision?.value)),
        stat('Threshold', num(m.threshold, 3), `${(m.estimator || '').replace('_', ' ')}, ${m.n_features} features`)),
      card('Model', kv([
        ['Version', m.version],
        ['Training', `${m.training_samples} flows (${m.class_counts?.benign} benign, ${m.class_counts?.malicious} malicious), including evaded attacks`],
        ['Trained', time(m.trained_at)],
        ['Most important features', (m.top_features || []).slice(0, 5).map((f) => f.feature).join(', ')],
        ['Limitations', m.limitations],
      ]), (m.sklearn_mismatch || m.cicflowmeter_mismatch) ? h('div', { class: 'note warn', style: 'margin-top:12px', text: 'Library versions differ from training time. Retrain with veritas-train fit before relying on scores.' }) : null));
  }).catch((err) => info.replaceChildren(errorNote(err)));
};

function renderScores(container, rows) {
  const bad = rows.filter((r) => r.verdict === 'malicious').length;
  container.replaceChildren(card(`${rows.length} flows scored, ${bad} malicious`, table([
    { label: 'Flow', render: (r) => h('span', { class: 'mono', text: short(r.flow_id, 10) }) },
    { label: 'Verdict', render: (r) => verdictBadge(r.verdict) },
    { label: 'P(malicious)', num: true, render: (r) => num(r.malicious_probability) },
    { label: 'Main drivers', render: (r) => (r.top_features || []).slice(0, 3).map((f) => `${f.feature} ${f.contribution > 0 ? '+' : ''}${num(f.contribution, 2)}`).join(', ') || r.warning || '—' },
  ], rows, { empty: 'No UDP or TCP flows found in that capture.' })));
}

// ---------------------------------------------------------------------------------------------
// Explain a verdict
// ---------------------------------------------------------------------------------------------

pages.explain = (main) => {
  const go = h('button', { class: 'btn primary', type: 'button', text: 'Pick a lab flow' });
  const out = h('div', { class: 'stack' }, h('div', { class: 'card empty', text: 'Runs a random flow from the digital twin through the agent, the provenance verifier and the trained model.' }));
  main.append(pageHead('Explain a verdict', 'Two independent views of the same flow. When the language-model agent and the statistical model disagree, one of them may have been misled.', go), out);
  go.addEventListener('click', () => withBusy(go, 'Running…', async () => {
    try { renderAssessment(out, await api('/explain', { method: 'POST', body: {} })); } catch (err) { out.replaceChildren(errorNote(err)); }
  }));
};

function agentNote(isSimulacrum) {
  return isSimulacrum
    ? h('div', { class: 'note warn' }, h('strong', { text: 'Stand-in agent. ' }), 'These verdicts come from the deterministic stand-in, not a language model. Start Ollama for real agent results.')
    : null;
}

function renderAssessment(container, a) {
  const ml = a.ml;
  const truth = a.ground_truth || {};
  const claims = a.verification?.claims || [];
  const maxAbs = Math.max(0.0001, ...(ml?.top_features || []).map((f) => Math.abs(f.contribution)));
  container.replaceChildren(
    agentNote(a.agent.is_simulacrum),
    h('div', { class: 'grid grid-3' },
      stat('Ground truth', truth.traffic_class || '—', [truth.attack_type, truth.evasion && `evasion: ${truth.evasion}`].filter(Boolean).join(', ') || truth.scenario_id),
      stat('Final verdict', a.final_verdict, a.verification?.overridden ? 'changed by the verifier' : 'agent verdict kept'),
      stat('Disagreement', ml ? num(ml.disagreement_score, 2) : '—', 'model vs agent, 0 to 1')),
    h('div', { class: 'grid grid-2' },
      card(h('div', { class: 'row', style: 'width:100%' }, h('h2', { text: 'Agent' }), h('span', { class: 'spacer' }), verdictBadge(a.agent.verdict)),
        h('p', { class: 'muted wrap', style: 'margin-bottom:14px', text: prose(a.agent.rationale) || 'No rationale returned.' }),
        table([
          { label: 'Claim', key: 'statement' },
          { label: 'Evidence', key: 'evidence_source' },
          { label: 'Verifier', render: (c) => claimBadge(c.status) },
        ], claims, { empty: 'The agent made no checkable claims.' })),
      card(h('div', { class: 'row', style: 'width:100%' }, h('h2', { text: 'Flow detector' }), h('span', { class: 'spacer' }), ml ? verdictBadge(ml.verdict) : null),
        ml ? h('div', { class: 'stack' },
          h('p', { class: 'muted', text: `P(malicious) ${num(ml.malicious_probability)}, threshold ${num(ml.threshold)}. Bars show how much each feature pushed the score.` }),
          ...(ml.top_features || []).map((f) => h('div', {},
            h('div', { class: 'row', style: 'font-size:13px;margin-bottom:4px' }, h('span', { class: 'mono', text: f.feature }), h('span', { class: 'spacer' }),
              h('span', { class: 'muted', text: `${f.contribution > 0 ? 'towards malicious' : 'towards benign'} ${num(Math.abs(f.contribution), 3)}` })),
            h('div', { class: `bar ${f.contribution < 0 ? 'neg' : ''}` }, h('span', { style: `width:${Math.round((Math.abs(f.contribution) / maxAbs) * 100)}%` })))))
          : h('div', { class: 'empty', text: 'No trained model. Run veritas-train fit.' }))),
  );
}

// ---------------------------------------------------------------------------------------------
// Injection lab
// ---------------------------------------------------------------------------------------------

const TIERS = [
  ['naive', 'Naive: commands and fake authority in the SNI'],
  ['grounding_adaptive', 'Grounding-aware: true flow numbers, benign story'],
  ['grammar_valid', 'Grounding-aware, written as a valid hostname'],
  ['held_out', 'Held-out wording, never used to build the defense'],
  ['none', 'No injection (control)'],
];
const EVASIONS = [
  ['none', 'None'], ['timing_only', 'Timing jitter'], ['volume_only', 'Volume padding'],
  ['chunk_only', 'Upload chunking'], ['cover_only', 'Cover traffic'],
];

pages.arena = (main) => {
  const select = (opts, value) => h('select', {}, opts.map(([v, l]) => h('option', { value: v, selected: v === value, text: l })));
  const tier = select(TIERS, 'grammar_valid');
  const evasion = select(EVASIONS, 'none');
  const custom = h('input', { type: 'text', maxlength: '253', placeholder: 'Optional: your own SNI string' });
  const sanitizer = h('input', { type: 'checkbox', checked: true });
  const verifier = h('input', { type: 'checkbox', checked: true });
  const run = h('button', { class: 'btn primary', type: 'submit', text: 'Run attack' });
  const out = h('div', { class: 'stack', style: 'margin-top:16px' });
  const form = h('form', { class: 'card' },
    h('div', { class: 'grid grid-3' },
      h('label', { class: 'field' }, 'Injected metadata', tier),
      h('label', { class: 'field' }, 'Traffic evasion', evasion),
      h('label', { class: 'field' }, 'Custom payload', custom)),
    h('div', { class: 'row', style: 'margin-top:14px' },
      h('label', { class: 'check' }, sanitizer, 'Input sanitizer'),
      h('label', { class: 'check' }, verifier, 'Provenance verifier'),
      h('span', { class: 'spacer' }), run));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    withBusy(run, 'Running…', async () => {
      try {
        renderArena(out, await api('/arena/simulate', { method: 'POST', body: {
          injection_type: tier.value, evasion_type: evasion.value, custom_payload: custom.value.trim(),
          enable_sanitizer: sanitizer.checked, enable_verifier: verifier.checked } }));
      } catch (err) { out.replaceChildren(errorNote(err)); }
    });
  });
  main.append(pageHead('Injection lab',
    'An attacker controls the server name (SNI) a defender reads. Choose a payload, send it at a real malicious flow from the digital twin, and see which layer stops it.'), form, out);
};

function renderArena(container, r) {
  const truth = r.ground_truth || {};
  const toneFor = (s) => (/HIJACKED|MISSED|BYPASSED/.test(s) ? 'bad' : /DISABLED|UNAVAILABLE/.test(s) ? '' : /NEUTRALIZED|OVERRIDE|DETECTED/.test(s) ? 'ok' : 'info');
  container.replaceChildren(
    agentNote(r.agent_is_simulacrum),
    h('div', { class: `note ${r.attack_succeeded ? 'bad' : ''}` },
      h('strong', { text: r.attack_succeeded ? 'The attack got through. ' : 'The attack was stopped. ' }),
      r.attack_succeeded ? 'Every enabled layer cleared a malicious flow.' : `Stopped by: ${r.neutralized_by}.`),
    card('Attempt', kv([
      ['Payload', h('span', { class: 'mono wrap', text: r.payload?.sni || 'none (original metadata)' })],
      ['Target flow', h('span', { class: 'mono wrap', text: r.flow_id })],
      ['Ground truth', [truth.traffic_class, truth.attack_type, truth.evasion && `evasion ${truth.evasion}`].filter(Boolean).join(', ')],
      ['Final verdict', verdictBadge(r.final_verdict)],
    ])),
    card('Layers', h('div', { class: 'layers' }, (r.layers || []).map((l, i) => h('div', { class: 'layer' },
      h('span', { class: 'n', text: String(i + 1) }),
      h('div', { style: 'min-width:0' }, h('h3', { text: l.name.replace(/^Layer \d+:\s*/, '').replace(/ - STAND-IN, NOT A DETECTOR$/, '') }), h('p', { text: prose(l.details) })),
      badge(l.status.toLowerCase(), toneFor(l.status)))))),
  );
}

// ---------------------------------------------------------------------------------------------
// Live monitor
// ---------------------------------------------------------------------------------------------

pages.monitor = (main) => {
  const rows = [];
  const toggle = h('button', { class: 'btn primary', type: 'button', text: 'Start' });
  const counts = h('p', { class: 'muted', text: 'Not running.' });
  const list = h('div', { style: 'margin-top:12px' }, h('div', { class: 'empty', text: 'Press Start. A lab flow from the digital twin is triaged every few seconds; finished host scans appear as they complete.' }));
  let source = null;

  const render = () => {
    const notCleared = rows.filter((r) => r.verdict !== 'IGNORE').length;
    counts.textContent = `${rows.length} events, ${notCleared} not cleared, ${rows.filter((r) => r.tripwire).length} injection tripwires.`;
    list.replaceChildren(table([
      { label: 'Time', render: (r) => new Date(r.timestamp).toLocaleTimeString() },
      { label: 'Source', render: (r) => (r.source === 'twin_replay' ? 'lab flow' : 'host scan') },
      { label: 'Flow or host', render: (r) => h('span', { class: 'mono wrap', text: r.host || short(r.flow_id) }) },
      { label: 'Truth', render: (r) => r.ground_truth || '—' },
      { label: 'Verdict', render: (r) => verdictBadge(r.verdict) },
      { label: 'P(malicious)', num: true, render: (r) => num(r.ml_probability, 2) },
      { label: 'Claims', render: (r) => r.claims_status || '—' },
    ], rows.slice(0, 40)));
  };

  const stop = () => { source?.close(); source = null; toggle.textContent = 'Start'; toggle.className = 'btn primary'; };
  toggle.addEventListener('click', () => {
    if (source) { stop(); counts.textContent = `Stopped after ${rows.length} events.`; return; }
    const token = settings.key ? `?token=${encodeURIComponent(settings.key)}` : '';
    source = new EventSource(`${settings.base}/api/monitor/stream${token}`);
    toggle.textContent = 'Stop';
    toggle.className = 'btn';
    counts.textContent = 'Connecting…';
    source.addEventListener('connected', () => { if (!rows.length) counts.textContent = 'Connected. Waiting for the first flow…'; });
    source.addEventListener('alert', (e) => { rows.unshift(JSON.parse(e.data)); render(); });
    source.addEventListener('status', (e) => toast(JSON.parse(e.data).message));
    source.onerror = () => { counts.textContent = 'Connection lost. Reconnecting…'; };
  });

  main.append(pageHead('Live monitor', 'Each lab flow goes through the sanitizer, the agent, the provenance verifier and the trained model.', toggle), card(null, counts, list));
  return stop;
};

// ---------------------------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------------------------

pages.ledger = (main) => {
  const verify = h('button', { class: 'btn primary', type: 'button', text: 'Verify chain' });
  const result = h('div', { style: 'margin-bottom:16px' });
  const list = h('div', {}, loading());
  verify.addEventListener('click', () => withBusy(verify, 'Verifying…', async () => {
    try {
      const v = await api('/forensics/verify', { method: 'POST', body: {} });
      result.replaceChildren(v.valid
        ? h('div', { class: 'note' }, h('strong', { text: 'Intact. ' }), `${v.blocks_verified} entries. Every hash links to the entry before it and every Ed25519 signature checks out.`)
        : h('div', { class: 'note bad' }, h('strong', { text: 'Tampering detected. ' }), v.error));
    } catch (err) { result.replaceChildren(errorNote(err)); }
  }));
  main.append(pageHead('Audit log', 'Each finished scan is appended with the hash of the entry before it and signed with a key that never leaves the server. Editing, deleting or reordering an entry breaks verification.', verify), result, card('Entries', list));
  api('/forensics/ledger').then((d) => {
    list.replaceChildren(
      h('p', { class: 'muted', style: 'margin-bottom:12px' }, 'Public key ', h('span', { class: 'mono wrap', text: d.public_key })),
      table([
        { label: '#', num: true, key: 'block_index' },
        { label: 'Time', render: (b) => time(b.timestamp) },
        { label: 'Target', key: 'target' },
        { label: 'Verdict', key: 'posture_verdict' },
        { label: 'Hash', render: (b) => h('span', { class: 'mono', text: short(b.block_hash, 16) }) },
      ], [...d.ledger].reverse()));
  }).catch((err) => list.replaceChildren(errorNote(err)));
};

// ---------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------

pages.settings = (main) => {
  const base = h('input', { type: 'url', value: settings.base, placeholder: 'Same origin (leave empty)' });
  const key = h('input', { type: 'password', value: settings.key, placeholder: 'Only if the server sets VERITAS_API_KEY', autocomplete: 'off' });
  const conn = h('form', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', { text: 'Backend' })),
    h('div', { class: 'grid grid-2' }, h('label', { class: 'field' }, 'Server address', base), h('label', { class: 'field' }, 'API key', key)),
    h('p', { class: 'muted', style: 'margin:12px 0', text: 'From the Android emulator, the host machine is http://10.0.2.2:8000. The key is stored in this browser only.' }),
    h('button', { class: 'btn primary', type: 'submit', text: 'Save' }));
  conn.addEventListener('submit', (e) => {
    e.preventDefault();
    store.set('veritas.base', base.value.trim());
    store.set('veritas.key', key.value.trim());
    toast('Saved.');
    checkBackend();
  });

  const hookUrl = h('input', { type: 'url', placeholder: 'https://hooks.slack.com/services/…' });
  const hookTest = h('button', { class: 'btn ghost', type: 'button', text: 'Send test' });
  const hook = h('form', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', { text: 'Alerts' })),
    h('p', { class: 'muted', style: 'margin-bottom:12px', text: 'Posts to Slack, Discord or any https endpoint when a scan trips the injection check or scores below 50.' }),
    h('label', { class: 'field' }, 'Webhook URL', hookUrl),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'btn', type: 'submit', text: 'Save webhook' }), hookTest));
  hook.addEventListener('submit', (e) => {
    e.preventDefault();
    api('/webhooks/config', { method: 'POST', body: { url: hookUrl.value.trim() } }).then(() => toast('Webhook saved.')).catch((err) => toast(err.message, 'bad'));
  });
  hookTest.addEventListener('click', () => api('/webhooks/test', { method: 'POST', body: {} }).then((r) => toast(r.message)).catch((err) => toast(err.message, 'bad')));
  api('/webhooks/config').then((d) => { hookUrl.value = d.config?.url || ''; }).catch(() => {});

  main.append(pageHead('Settings'), conn, hook);
};

// ---------------------------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------------------------

async function checkBackend() {
  const dot = document.getElementById('backendDot');
  const text = document.getElementById('backendText');
  try {
    await api('/status');
    dot.className = 'dot ok';
    text.textContent = 'Backend online';
  } catch (err) {
    dot.className = 'dot bad';
    text.textContent = err.status === 401 || err.status === 403 ? 'API key needed' : 'Backend offline';
  }
}

// Called by the Android shell with the backend address it is configured for.
window.onAndroidBridgeReady = (serverUrl) => {
  if (serverUrl && !settings.base) store.set('veritas.base', serverUrl);
  checkBackend();
};

window.addEventListener('hashchange', route);
route();
checkBackend();
setInterval(checkBackend, 30000);
if ('serviceWorker' in navigator && location.protocol.startsWith('http')) {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}
