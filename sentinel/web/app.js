const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const VERDICT_COLOR = { info: 'var(--text-faint)', low: 'var(--cyan)', medium: 'var(--warn)', high: '#fb923c', critical: 'var(--danger)' };
const VIEWS = ['overview', 'detections', 'blocks', 'rules', 'lab'];

const state = {
  view: 'overview',
  theme: localStorage.getItem('sentinel-theme') || 'dark',
  live: true,
  overview: null,
  detections: [],
  blocks: [],
  audit: [],
  rules: [],
  mitre: null,
  sim: null,
  config: null,
  filter: { severity: 'all', q: '' },
  rulesQuery: '',
  cursor: -1,
  selected: null,
  loading: true,
  failures: 0,
  timers: {},
};

const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pct = (value) => `${Math.round((Number(value) || 0) * 100)}%`;
const clamp01 = (value) => Math.min(1, Math.max(0, Number(value) || 0));

const pad = (value) => String(value).padStart(2, '0');

function clockTime(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
function dateTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function relative(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 45) return 'baru saja';
  if (diff < 3600) return `${Math.round(diff / 60)} mnt lalu`;
  if (diff < 86400) return `${Math.round(diff / 3600)} jam lalu`;
  return `${Math.round(diff / 86400)} hari lalu`;
}
function duration(seconds) {
  const s = Math.max(0, Math.round(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h) return `${h}j ${m}m`;
  if (m) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: options.body ? { 'Content-Type': 'application/json' } : undefined,
    ...options,
  });
  const text = await response.text();
  const data = text ? JSON.parse(text) : null;
  if (!response.ok) throw new Error(data?.detail || `HTTP ${response.status}`);
  return data;
}

function toast(message, tone = 'ok') {
  const node = document.createElement('div');
  node.className = 'toast';
  node.dataset.tone = tone;
  node.innerHTML = `<svg><use href="#i-${tone === 'err' ? 'alert' : 'check'}"/></svg><span>${esc(message)}</span>`;
  $('#toasts').append(node);
  setTimeout(() => node.remove(), 3600);
}

/* ---------------- navigation ---------------- */
function setView(view, { focus = true } = {}) {
  if (!VIEWS.includes(view)) return;
  state.view = view;
  $$('.view').forEach((node) => { node.hidden = node.id !== `view-${view}`; });
  $$('.nav-item').forEach((node) => {
    const active = node.dataset.view === view;
    if (active) node.setAttribute('aria-current', 'page');
    else node.removeAttribute('aria-current');
  });
  if (focus) $('#main').scrollTo?.({ top: 0 });
  if (view === 'detections') loadDetections();
  if (view === 'blocks') loadBlocks();
  if (view === 'rules') loadRules();
  if (view === 'lab') loadLab();
}

/* ---------------- overview ---------------- */
const PROTECTION = {
  protected: { tone: 'ok', label: 'Terlindungi', headline: 'Tidak ada serangan aktif', detail: 'Trafik dinilai berkelanjutan oleh model, aturan, dan baseline.' },
  defending: { tone: 'elevated', label: 'Mempertahankan', headline: 'Serangan ditahan', detail: 'Ada IP yang diblokir aktif; permintaan berikutnya dari IP tersebut ditolak.' },
  attention: { tone: 'attack', label: 'Perlu perhatian', headline: 'Ancaman lolos tanpa blokir', detail: 'Deteksi high/critical muncul sementara blokir otomatis sedang dimatikan.' },
};

function protectionInfo(overview) {
  return PROTECTION[overview?.protection?.status] || PROTECTION.protected;
}

function renderStatus(overview, offline = false) {
  const cluster = $('#status-cluster');
  if (offline) {
    cluster.innerHTML = `<span class="status-pill" data-state="offline"><span class="dot"></span>Server tidak terjangkau</span>`;
    return;
  }
  const info = protectionInfo(overview);
  const state_ = info.tone;
  const label = info.label;
  const meta = [
    ['Model', overview?.model?.version || '—'],
    ['Akurasi', overview?.model ? pct(overview.model.holdout_accuracy) : '—'],
    ['Uptime', duration(overview?.uptime_seconds || 0)],
  ];
  cluster.innerHTML = `
    <span class="status-pill" data-state="${state_}"><span class="dot"></span>${esc(label)}</span>
    <span class="status-meta">${meta.map(([k, v]) => `<span>${k} <b>${esc(v)}</b></span>`).join('')}</span>`;
}

function renderHero(overview) {
  const info = protectionInfo(overview);
  const state_ = info.tone;
  const open = overview.threats_total || 0;
  const headline = info.headline;
  const detail = info.detail;
  $('#hero').innerHTML = `
    <div class="hero-main">
      <span class="hero-orb" data-state="${esc(state_)}"><svg><use href="#i-shield"/></svg></span>
      <div class="hero-copy">
        <h1>${esc(headline)}</h1>
        <p>${esc(detail)}</p>
      </div>
    </div>
    <div class="hero-stat"><span>Ancaman</span><b>${open}</b></div>
    <div class="hero-stat"><span>IP diblokir</span><b>${overview.blocked_ips || 0}</b></div>
    <div class="hero-stat"><span>Event</span><b>${overview.events_total || 0}</b></div>`;
}

function sparkline(values) {
  if (!values.length) return '';
  const max = Math.max(1, ...values);
  const step = 100 / Math.max(1, values.length - 1);
  const points = values.map((v, i) => `${(i * step).toFixed(2)},${(30 - (v / max) * 28).toFixed(2)}`).join(' ');
  return `<svg class="spark" viewBox="0 0 100 32" preserveAspectRatio="none" aria-hidden="true">
    <polyline points="${points}" fill="none" stroke="var(--accent)" stroke-width="1.6" stroke-linecap="round"/></svg>`;
}

function renderKpis(overview) {
  const timeline = overview.timeline || [];
  const events = timeline.map((p) => p.events);
  const threats = timeline.map((p) => p.threats);
  const cards = [
    { label: 'Event dianalisis', value: overview.events_total ?? 0, note: `${overview.events_buffered ?? 0} di buffer`, spark: events, tone: '' },
    { label: 'Ancaman', value: overview.threats_total ?? 0, note: `ambang alert ${pct(state.config?.risk_alert_threshold ?? 0.55)}`, spark: threats, tone: (overview.threats_total ? 'danger' : '') },
    { label: 'IP diblokir', value: overview.blocked_ips ?? 0, note: `${overview.auto_blocks ?? 0} otomatis`, spark: threats, tone: '' },
    { label: 'Profil perilaku', value: overview.baseline?.profiles ?? 0, note: 'baseline anomali per-IP', spark: events, tone: 'ok' },
  ];
  $('#kpi-row').innerHTML = cards.map((card) => `
    <article class="kpi" data-tone="${card.tone}">
      <span>${esc(card.label)}</span><b>${card.value}</b><small>${esc(card.note)}</small>
      ${sparkline(card.spark)}
    </article>`).join('');
}

function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function drawTimeline() {
  const canvas = $('#timeline-chart');
  const timeline = state.overview?.timeline || [];
  if (!canvas || !timeline.length) return;
  const wrap = canvas.parentElement;
  const width = wrap.clientWidth;
  const height = wrap.clientHeight;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * dpr);
  canvas.height = Math.round(height * dpr);
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const padL = 34, padR = 10, padT = 12, padB = 22;
  const iw = Math.max(10, width - padL - padR);
  const ih = Math.max(10, height - padT - padB);
  const maxEvents = Math.max(4, ...timeline.map((p) => p.events));
  const maxThreats = Math.max(1, ...timeline.map((p) => p.threats));
  const peak = Math.max(maxEvents, maxThreats);
  const x = (i) => padL + (timeline.length === 1 ? iw / 2 : (i / (timeline.length - 1)) * iw);
  const y = (v) => padT + ih - (v / peak) * ih;

  ctx.font = '10px var(--mono)';
  ctx.strokeStyle = cssVar('--line');
  ctx.fillStyle = cssVar('--text-faint');
  ctx.lineWidth = 1;
  for (let i = 0; i <= 3; i += 1) {
    const gy = padT + (ih / 3) * i;
    ctx.beginPath();
    ctx.moveTo(padL, gy);
    ctx.lineTo(padL + iw, gy);
    ctx.stroke();
    ctx.fillText(String(Math.round(peak - (peak / 3) * i)), 4, gy + 3);
  }

  const areaGrad = ctx.createLinearGradient(0, padT, 0, padT + ih);
  areaGrad.addColorStop(0, 'rgba(56, 189, 248, .38)');
  areaGrad.addColorStop(1, 'rgba(56, 189, 248, 0)');
  ctx.beginPath();
  ctx.moveTo(x(0), padT + ih);
  timeline.forEach((point, i) => ctx.lineTo(x(i), y(point.events)));
  ctx.lineTo(x(timeline.length - 1), padT + ih);
  ctx.closePath();
  ctx.fillStyle = areaGrad;
  ctx.fill();

  ctx.beginPath();
  timeline.forEach((point, i) => (i ? ctx.lineTo(x(i), y(point.events)) : ctx.moveTo(x(i), y(point.events))));
  ctx.strokeStyle = cssVar('--cyan');
  ctx.lineWidth = 2;
  ctx.stroke();

  const threatPoints = timeline.filter((p) => p.threats > 0);
  if (threatPoints.length) {
    ctx.beginPath();
    timeline.forEach((point, i) => (i ? ctx.lineTo(x(i), y(point.threats)) : ctx.moveTo(x(i), y(point.threats))));
    ctx.strokeStyle = cssVar('--danger');
    ctx.lineWidth = 1.8;
    ctx.setLineDash([4, 3]);
    ctx.stroke();
    ctx.setLineDash([]);
    timeline.forEach((point, i) => {
      if (!point.threats) return;
      ctx.beginPath();
      ctx.arc(x(i), y(point.threats), 2.6, 0, Math.PI * 2);
      ctx.fillStyle = cssVar('--danger');
      ctx.fill();
    });
  }

  const labelStep = Math.ceil(timeline.length / 6);
  ctx.fillStyle = cssVar('--text-faint');
  timeline.forEach((point, i) => {
    if (i % labelStep && i !== timeline.length - 1) return;
    const text = point.minute;
    const tw = ctx.measureText(text).width;
    ctx.fillText(text, Math.min(Math.max(x(i) - tw / 2, padL - 6), padL + iw - tw), height - 6);
  });

  canvas._geom = { padL, padT, iw, ih, peak, timeline };
}

function bindChartHover() {
  const canvas = $('#timeline-chart');
  const tip = $('#chart-tip');
  canvas.addEventListener('mousemove', (event) => {
    const geom = canvas._geom;
    if (!geom) return;
    const rect = canvas.getBoundingClientRect();
    const px = event.clientX - rect.left;
    const ratio = (px - geom.padL) / geom.iw;
    const index = Math.round(ratio * (geom.timeline.length - 1));
    const point = geom.timeline[Math.max(0, Math.min(geom.timeline.length - 1, index))];
    if (!point) return;
    tip.hidden = false;
    tip.style.left = `${Math.max(60, Math.min(rect.width - 60, px))}px`;
    tip.style.top = `${event.clientY - rect.top}px`;
    tip.innerHTML = `<b>${esc(point.minute)}</b> · ${point.events} event · ${point.threats} ancaman`;
  });
  canvas.addEventListener('mouseleave', () => { tip.hidden = true; });
}

function renderAttackers(overview) {
  const list = overview.top_attackers || [];
  const host = $('#top-attackers');
  if (!list.length) {
    host.innerHTML = `<div class="empty"><svg><use href="#i-shield"/></svg><b>Belum ada sumber mencurigakan</b><p>Semua trafik masih di bawah ambang risiko.</p></div>`;
    return;
  }
  host.innerHTML = list.map((item, index) => `
    <div class="attacker">
      <span class="rank">${index + 1}</span>
      <span class="attacker-meta">
        <span class="attacker-ip">${esc(item.ip)}</span>
        <small>${item.hits} deteksi · ${esc(item.top_rule || '-')} · ${relative(item.last_seen)}</small>
      </span>
      <span class="attacker-risk" style="color:${VERDICT_COLOR[verdictFor(item.max_risk)]}">${item.max_risk.toFixed(2)}</span>
    </div>`).join('');
}

function verdictFor(risk) {
  if (risk >= 0.9) return 'critical';
  if (risk >= 0.75) return 'high';
  if (risk >= 0.55) return 'medium';
  if (risk >= 0.3) return 'low';
  return 'info';
}

function renderVerdicts(overview) {
  const verdicts = overview.verdicts || {};
  const total = Object.values(verdicts).reduce((a, b) => a + b, 0);
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const host = $('#verdict-bars');
  if (!total) {
    host.innerHTML = `<p class="dim">Belum ada verdict tercatat.</p>`;
    return;
  }
  host.innerHTML = order.filter((v) => verdicts[v]).map((v) => `
    <div class="verdict-row">
      <span>${v}</span>
      <div class="verdict-track"><div class="verdict-fill" style="width:${(verdicts[v] / total) * 100}%;background:${VERDICT_COLOR[v]}"></div></div>
      <b>${verdicts[v]}</b>
    </div>`).join('');
}

function renderModel(overview) {
  const model = overview.model || {};
  $('#model-sub').textContent = `${model.kind || 'model'} · ${model.training_samples || 0} sampel · akurasi ${pct(model.holdout_accuracy)}`;
  const weights = (model.top_weights || []).slice(0, 6);
  const max = Math.max(0.001, ...weights.map((w) => Math.abs(w.weight)));
  $('#model-weights').innerHTML = weights.map((w) => `
    <div class="weight">
      <code>${esc(w.feature)}</code>
      <div class="weight-track"><div class="weight-fill" style="width:${(Math.abs(w.weight) / max) * 100}%"></div></div>
    </div>`).join('');
}

function ruleTags(rules, limit = 2) {
  const list = rules || [];
  const shown = list.slice(0, limit).map((r) => `<span class="rule-tag">${esc(r.name)}</span>`).join('');
  const extra = list.length > limit ? `<span class="rule-tag">+${list.length - limit}</span>` : '';
  return `<div class="rule-tags">${shown || '<span class="rule-tag">anomali</span>'}${extra}</div>`;
}

function renderFeed() {
  const rows = state.detections.slice(0, 7);
  const body = $('#feed-table tbody');
  if (!rows.length) {
    body.innerHTML = `<tr><td colspan="5"><div class="empty"><svg><use href="#i-list"/></svg><b>Belum ada deteksi</b><p>Kirim log atau jalankan simulasi untuk mengisi aliran ini.</p></div></td></tr>`;
    return;
  }
  body.innerHTML = rows.map((item) => `
    <tr data-id="${esc(item.id)}">
      <td class="dim mono">${clockTime(item.ts)}</td>
      <td class="mono">${esc(item.event.ip)}</td>
      <td class="path-cell"><span class="method">${esc(item.event.method)}</span>${esc(item.event.path)}</td>
      <td>${ruleTags(item.rules, 1)}</td>
      <td class="num risk-cell" style="color:${VERDICT_COLOR[item.verdict]}">${item.risk.toFixed(2)}</td>
    </tr>`).join('');
  $$('#feed-table tbody tr[data-id]').forEach((row) => row.addEventListener('click', () => openDetection(row.dataset.id)));
}

function renderOverview() {
  const overview = state.overview;
  if (!overview) return;
  renderStatus(overview);
  renderHero(overview);
  renderKpis(overview);
  renderAttackers(overview);
  renderVerdicts(overview);
  renderModel(overview);
  renderFeed();
  drawTimeline();
  const badge = $('#nav-detections-badge');
  badge.hidden = !overview.threats_total;
  badge.textContent = overview.threats_total || 0;
  const blockBadge = $('#nav-blocks-badge');
  blockBadge.hidden = !overview.blocked_ips;
  blockBadge.textContent = overview.blocked_ips || 0;
}

/* ---------------- detections ---------------- */
function visibleDetections() {
  const threshold = state.filter.severity === 'all' ? 0 : SEVERITY_RANK[state.filter.severity];
  const query = state.filter.q.trim().toLowerCase();
  return state.detections.filter((item) => {
    if (SEVERITY_RANK[item.verdict] < threshold) return false;
    if (!query) return true;
    const haystack = [item.event.ip, item.event.path, item.event.user_agent, item.narrative,
      ...(item.rules || []).map((r) => `${r.id} ${r.name} ${r.category}`)].join(' ').toLowerCase();
    return haystack.includes(query);
  });
}

function renderDetections() {
  const rows = visibleDetections();
  const body = $('#detections-table tbody');
  $('#detections-sub').textContent = `${rows.length} dari ${state.detections.length} deteksi · ${state.filter.severity === 'all' ? 'semua severity' : state.filter.severity + '+'}`;
  const empty = $('#detections-empty');
  empty.hidden = rows.length > 0;
  if (!rows.length) {
    empty.innerHTML = `<svg><use href="#i-search"/></svg><b>Tidak ada yang cocok</b><p>Ubah filter severity atau hapus kata kunci pencarian.</p>`;
  }
  body.innerHTML = rows.map((item, index) => `
    <tr data-id="${esc(item.id)}" data-index="${index}" aria-selected="${state.selected?.id === item.id}">
      <td class="dim mono">${clockTime(item.ts)}</td>
      <td><span class="verdict" data-v="${item.verdict}">${item.verdict}</span></td>
      <td class="mono">${esc(item.event.ip)}</td>
      <td class="path-cell"><span class="method">${esc(item.event.method)}</span>${esc(item.event.path)}</td>
      <td>${ruleTags(item.rules, 2)}</td>
      <td class="num dim">${pct(item.model_probability)}</td>
      <td class="num risk-cell" style="color:${VERDICT_COLOR[item.verdict]}">${item.risk.toFixed(2)}</td>
    </tr>`).join('');
  $$('#detections-table tbody tr[data-id]').forEach((row) => {
    row.addEventListener('click', () => openDetection(row.dataset.id));
  });
}

/* ---------------- drawer ---------------- */
function scoreBlock(label, value, display) {
  return `<div class="score"><span>${label}</span><b>${display}</b>
    <div class="score-track"><div class="score-fill" style="width:${clamp01(value) * 100}%"></div></div></div>`;
}

function openDetection(id) {
  const item = state.detections.find((d) => d.id === id);
  if (!item) return;
  state.selected = item;
  const drawer = $('#drawer');
  $('#drawer-verdict').dataset.v = item.verdict;
  $('#drawer-verdict').textContent = item.verdict;
  $('#drawer-title').textContent = `${item.event.method} ${item.event.path}`;
  $('#drawer-meta').textContent = `${item.event.ip} · ${dateTime(item.ts)} · risiko ${item.risk.toFixed(2)}`;

  const rules = (item.rules || []).map((rule) => `
    <div class="rule-card">
      <header><h3>${esc(rule.name)}</h3><code>${esc(rule.id)}</code></header>
      <p>${esc(rule.category)} · severity ${esc(rule.severity)}</p>
      ${rule.evidence ? `<p class="mono dim">${esc(rule.evidence)}</p>` : ''}
      <div class="mitre-chips">${(rule.mitre || []).map((code) => `<span class="mitre-chip">${esc(code)}</span>`).join('')}</div>
    </div>`).join('') || '<p class="dim">Tidak ada aturan yang cocok; keputusan berasal dari model dan baseline.</p>';

  const contributions = (item.explanation || []).slice(0, 6).map((c) => `
    <div class="contrib-row">
      <span title="${esc(c.label)}">${esc(c.label)}</span>
      <div class="contrib-track"><div class="contrib-fill" style="width:${clamp01(Math.abs(c.contribution)) * 100}%"></div></div>
      <b>${c.contribution >= 0 ? '+' : ''}${c.contribution.toFixed(2)}</b>
    </div>`).join('');

  $('#drawer-body').innerHTML = `
    <section>
      <div class="section-label">Penilaian</div>
      <div class="scores">
        ${scoreBlock('Risiko', item.risk, item.risk.toFixed(2))}
        ${scoreBlock('Model', item.model_probability, pct(item.model_probability))}
        ${scoreBlock('Aturan', item.rule_score, item.rule_score.toFixed(2))}
      </div>
    </section>
    ${item.narrative ? `<section><div class="section-label">Analisis</div><p class="narrative">${esc(item.narrative)}</p></section>` : ''}
    ${item.recommended_action ? `<section><div class="action-note"><svg><use href="#i-alert"/></svg><span>${esc(item.recommended_action)}</span></div></section>` : ''}
    <section><div class="section-label">Aturan yang cocok</div><div class="rule-grid">${rules}</div></section>
    ${contributions ? `<section><div class="section-label">Kontribusi fitur</div><div class="contrib">${contributions}</div></section>` : ''}
    <section>
      <div class="section-label">Permintaan</div>
      <dl class="kv">
        <dt>IP</dt><dd>${esc(item.event.ip)}</dd>
        <dt>Metode</dt><dd>${esc(item.event.method)}</dd>
        <dt>Path</dt><dd>${esc(item.event.path)}</dd>
        <dt>Status</dt><dd>${item.event.status}</dd>
        <dt>Ukuran</dt><dd>${item.event.bytes_out} B keluar · ${item.event.bytes_in} B masuk</dd>
        <dt>User agent</dt><dd>${esc(item.event.user_agent || '—')}</dd>
        <dt>Anomali</dt><dd>${item.anomaly_score.toFixed(2)}</dd>
        <dt>Status tinjauan</dt><dd>${esc(item.label)}</dd>
      </dl>
    </section>`;

  $('#drawer-foot').innerHTML = `
    <button class="primary-btn" type="button" data-action="block"><svg><use href="#i-ban"/></svg>Blokir IP</button>
    <button class="ghost-btn" type="button" data-action="confirm"><svg><use href="#i-check"/></svg>Konfirmasi ancaman</button>
    <button class="ghost-btn" type="button" data-action="false_positive"><svg><use href="#i-close"/></svg>False positive</button>`;

  drawer.setAttribute('aria-hidden', 'false');
  $('#scrim').hidden = false;
  $('#drawer-close').focus();
}

function closeDrawer() {
  $('#drawer').setAttribute('aria-hidden', 'true');
  $('#scrim').hidden = true;
  state.selected = null;
}

async function actOnSelection(action) {
  const item = state.selected;
  if (!item) return;
  try {
    if (action === 'block') {
      await api('/api/block', { method: 'POST', body: JSON.stringify({ ip: item.event.ip, reason: `manual dari deteksi ${item.id}` }) });
      toast(`IP ${item.event.ip} diblokir`);
    } else {
      await api('/api/feedback', { method: 'POST', body: JSON.stringify({ detection_id: item.id, label: action }) });
      toast(action === 'confirm' ? 'Ditandai sebagai ancaman' : 'Ditandai sebagai false positive');
    }
    await refresh();
  } catch (error) {
    toast(error.message, 'err');
  }
}

/* ---------------- blocks ---------------- */
function renderBlocks() {
  const body = $('#blocks-table tbody');
  $('#blocks-sub').textContent = `${state.blocks.length} IP aktif diblokir`;
  const empty = $('#blocks-empty');
  empty.hidden = state.blocks.length > 0;
  if (!state.blocks.length) {
    empty.innerHTML = `<svg><use href="#i-ban"/></svg><b>Tidak ada IP diblokir</b><p>Blokir muncul otomatis saat risiko melewati ambang, atau tambahkan manual.</p>`;
  }
  body.innerHTML = state.blocks.map((entry) => `
    <tr>
      <td class="mono">${esc(entry.ip)}</td>
      <td class="dim">${esc(entry.reason)}</td>
      <td><span class="rule-tag">${esc(entry.source)}</span></td>
      <td class="dim">${entry.expires_at ? dateTime(entry.expires_at) : 'permanen'}</td>
      <td class="num"><button class="ghost-btn sm" data-unblock="${esc(entry.ip)}">Buka</button></td>
    </tr>`).join('');
  $$('#blocks-table [data-unblock]').forEach((button) => {
    button.addEventListener('click', async () => {
      try {
        await api('/api/unblock', { method: 'POST', body: JSON.stringify({ ip: button.dataset.unblock }) });
        toast(`Blokir ${button.dataset.unblock} dibuka`);
        await loadBlocks();
        await loadOverview();
      } catch (error) {
        toast(error.message, 'err');
      }
    });
  });

  $('#audit-list').innerHTML = state.audit.length
    ? state.audit.map((entry) => `<li><time>${clockTime(entry.ts)}</time><span class="ip">${esc(entry.ip)}</span><span class="dim">${esc(entry.reason || '')}</span><span class="tag">${esc(entry.action)}</span></li>`).join('')
    : '<li class="dim">Belum ada aksi.</li>';
}

/* ---------------- rules ---------------- */
function renderRules() {
  const query = state.rulesQuery.trim().toLowerCase();
  const rules = state.rules.filter((rule) => !query || `${rule.id} ${rule.name} ${rule.category}`.toLowerCase().includes(query));
  $('#rules-sub').textContent = `${rules.length} aturan aktif`;
  $('#rule-grid').innerHTML = rules.map((rule) => `
    <article class="rule-card">
      <header><h3>${esc(rule.name)}</h3><code>${esc(rule.id)}</code></header>
      <p>${esc(rule.category)}</p>
      <span class="verdict" data-v="${esc(rule.severity)}">${esc(rule.severity)}</span>
      <div class="mitre-chips">${(rule.mitre || []).map((code) => `<span class="mitre-chip">${esc(code)}</span>`).join('')}</div>
    </article>`).join('');

  const mitre = state.mitre;
  if (!mitre) return;
  $('#mitre-sub').textContent = `${mitre.observed.length} dari ${mitre.catalog_size} teknik teramati`;
  $('#mitre-grid').innerHTML = mitre.techniques.map((tech) => `
    <div class="mitre-item" data-observed="${tech.observed}">
      <code>${esc(tech.id)}</code>
      <span title="${esc(tech.name)}">${esc(tech.name)}</span>
      <i class="flag"></i>
    </div>`).join('');
}

/* ---------------- lab ---------------- */
function renderLab() {
  const config = state.config;
  if (config) {
    const form = $('#config-form');
    form.auto_block_enabled.checked = !!config.auto_block_enabled;
    form.risk_block_threshold.value = config.risk_block_threshold;
    form.risk_alert_threshold.value = config.risk_alert_threshold;
    $('#block-threshold-out').textContent = Number(config.risk_block_threshold).toFixed(2);
    $('#alert-threshold-out').textContent = Number(config.risk_alert_threshold).toFixed(2);
  }
  const sim = state.sim;
  $('#sim-status').textContent = sim?.running
    ? `Berjalan: ${sim.scenario} · sisa ${Math.max(0, Math.round(sim.remaining_seconds ?? 0))}s`
    : 'Tidak berjalan';
  $('#sim-stop').disabled = !sim?.running;
}

/* ---------------- data loading ---------------- */
async function loadOverview() {
  try {
    const overview = await api('/api/overview');
    state.overview = overview;
    state.config = overview.config || state.config;
    state.failures = 0;
    renderOverview();
    if (state.view === 'lab') renderLab();
  } catch (error) {
    state.failures += 1;
    if (state.failures > 1) renderStatus(null, true);
    throw error;
  }
}

async function loadDetections() {
  try {
    state.detections = await api('/api/detections?limit=120');
    renderDetections();
    if (state.view === 'overview') renderFeed();
  } catch (error) {
    if (state.failures > 1) toast(`Deteksi gagal dimuat: ${error.message}`, 'err');
  }
}

async function loadBlocks() {
  try {
    [state.blocks, state.audit] = await Promise.all([api('/api/blocks'), api('/api/audit?limit=40')]);
    renderBlocks();
  } catch (error) {
    toast(`Blokir gagal dimuat: ${error.message}`, 'err');
  }
}

async function loadRules() {
  try {
    if (!state.rules.length) state.rules = await api('/api/rules');
    if (!state.mitre) state.mitre = await api('/api/mitre');
    renderRules();
  } catch (error) {
    toast(`Aturan gagal dimuat: ${error.message}`, 'err');
  }
}

const SCENARIO_LABEL = {
  mixed: 'Campuran', recon: 'Pemindaian (recon)', bruteforce: 'Brute force', sqli: 'Injection (SQLi/XSS)',
  ddos: 'Flood / DDoS', c2: 'Beacon C2', exfil: 'Eksfiltrasi data', ransomware: 'Ransomware',
  webshell: 'Webshell', credential_stuffing: 'Credential stuffing',
};

async function loadLab() {
  try {
    state.sim = await api('/api/simulate');
    const scenarios = state.sim?.scenarios || [];
    const select = $('#sim-scenario');
    const current = select.value;
    if (scenarios.length && select.options.length !== scenarios.length) {
      select.innerHTML = scenarios
        .map((name) => `<option value="${esc(name)}">${esc(SCENARIO_LABEL[name] || name)}</option>`)
        .join('');
      select.value = current || scenarios[0];
    }
    renderLab();
  } catch (error) {
    toast(`Status simulasi gagal dimuat: ${error.message}`, 'err');
  }
}

async function refresh() {
  const button = $('#refresh-btn');
  button.classList.add('spin');
  try {
    await loadOverview();
    if (state.view === 'detections') await loadDetections();
    if (state.view === 'blocks') await loadBlocks();
  } catch (error) {
    if (state.failures > 2) toast('Server tidak merespons', 'err');
  } finally {
    setTimeout(() => button.classList.remove('spin'), 400);
  }
}

/* ---------------- polling ---------------- */
function startPolling() {
  stopPolling();
  state.timers.overview = setInterval(() => { if (state.live && !document.hidden) refresh(); }, 4000);
  state.timers.detections = setInterval(() => {
    if (state.live && !document.hidden && state.view === 'detections') loadDetections();
  }, 6000);
  state.timers.blocks = setInterval(() => {
    if (state.live && !document.hidden && state.view === 'blocks') loadBlocks();
  }, 9000);
}
function stopPolling() {
  Object.values(state.timers).forEach(clearInterval);
  state.timers = {};
}

/* ---------------- theme ---------------- */
function applyTheme(theme) {
  state.theme = theme;
  document.documentElement.dataset.theme = theme;
  localStorage.setItem('sentinel-theme', theme);
  $('#theme-toggle svg use').setAttribute('href', theme === 'dark' ? '#i-moon' : '#i-sun');
  requestAnimationFrame(drawTimeline);
}

/* ---------------- wiring ---------------- */
function bindNav() {
  $$('.nav-item').forEach((button) => button.addEventListener('click', () => setView(button.dataset.view)));
  $$('[data-goto]').forEach((button) => button.addEventListener('click', () => setView(button.dataset.goto)));
}

function bindFilters() {
  $('#severity-filter').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-severity]');
    if (!button) return;
    state.filter.severity = button.dataset.severity;
    $$('#severity-filter button').forEach((node) => node.setAttribute('aria-pressed', String(node === button)));
    renderDetections();
  });
  const search = $('#global-search');
  search.addEventListener('input', () => {
    state.filter.q = search.value;
    if (state.filter.q && state.view !== 'detections') setView('detections', { focus: false });
    renderDetections();
  });
  $('#rules-search').addEventListener('input', (event) => {
    state.rulesQuery = event.target.value;
    renderRules();
  });
}

function bindForms() {
  $('#block-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = new FormData(event.target);
    const ip = String(data.get('ip') || '').trim();
    if (!ip) return;
    try {
      await api('/api/block', {
        method: 'POST',
        body: JSON.stringify({
          ip,
          reason: String(data.get('reason') || '').trim() || 'manual block by analyst',
          minutes: data.get('minutes') ? Number(data.get('minutes')) : null,
        }),
      });
      toast(`IP ${ip} diblokir`);
      event.target.reset();
      await loadBlocks();
      await loadOverview();
    } catch (error) {
      toast(error.message, 'err');
    }
  });

  $('#ingest-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const lines = String(new FormData(event.target).get('lines') || '').trim();
    if (!lines) return;
    const host = $('#ingest-result');
    try {
      const result = await api('/api/ingest', { method: 'POST', body: JSON.stringify({ lines, source: 'dashboard' }) });
      host.hidden = false;
      host.innerHTML = `<b>${result.accepted}</b> event diterima · <b>${result.threats}</b> ancaman · risiko maks <b>${result.max_risk.toFixed(2)}</b>${result.skipped ? ` · ${result.skipped} baris dilewati` : ''}${result.blocked.length ? ` · diblokir: ${result.blocked.map(esc).join(', ')}` : ''}`;
      toast('Log dianalisis');
      await refresh();
      if (state.view === 'detections') await loadDetections();
    } catch (error) {
      host.hidden = false;
      host.innerHTML = `<span style="color:var(--danger)">${esc(error.message)}</span>`;
    }
  });

  $('#ingest-sample').addEventListener('click', () => {
    $('#ingest-form textarea').value = [
      '203.0.113.9 - - [12/May/2026:10:22:31 +0000] "GET /.env HTTP/1.1" 200 512 "-" "curl/8.4"',
      '203.0.113.9 - - [12/May/2026:10:22:32 +0000] "GET /?id=1%27+OR+1%3D1-- HTTP/1.1" 500 120 "-" "sqlmap/1.8"',
      '198.51.100.24 - - [12/May/2026:10:22:33 +0000] "POST /login HTTP/1.1" 401 64 "-" "python-requests/2.32"',
    ].join('\n');
  });

  $('#sim-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = new FormData(event.target);
    try {
      await api('/api/simulate', {
        method: 'POST',
        body: JSON.stringify({
          scenario: data.get('scenario'),
          intensity: Number(data.get('intensity')),
          duration_seconds: Number(data.get('duration')),
        }),
      });
      toast('Simulasi dimulai');
      await loadLab();
    } catch (error) {
      toast(error.message, 'err');
    }
  });
  $('#sim-stop').addEventListener('click', async () => {
    try {
      await api('/api/simulate/stop', { method: 'POST' });
      toast('Simulasi dihentikan');
      await loadLab();
    } catch (error) {
      toast(error.message, 'err');
    }
  });
  $('#sim-form').intensity?.addEventListener('input', (event) => {
    $('#sim-intensity-out').textContent = `${Number(event.target.value).toFixed(1)}×`;
  });
  $('#sim-form').addEventListener('input', (event) => {
    if (event.target.name === 'intensity') $('#sim-intensity-out').textContent = `${Number(event.target.value).toFixed(1)}×`;
  });

  $('#config-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.target;
    try {
      state.config = await api('/api/config', {
        method: 'POST',
        body: JSON.stringify({
          auto_block_enabled: form.auto_block_enabled.checked,
          risk_block_threshold: Number(form.risk_block_threshold.value),
          risk_alert_threshold: Number(form.risk_alert_threshold.value),
        }),
      });
      toast('Ambang respons disimpan');
      await loadOverview();
    } catch (error) {
      toast(error.message, 'err');
    }
  });
  $('#config-form').addEventListener('input', (event) => {
    if (event.target.name === 'risk_block_threshold') $('#block-threshold-out').textContent = Number(event.target.value).toFixed(2);
    if (event.target.name === 'risk_alert_threshold') $('#alert-threshold-out').textContent = Number(event.target.value).toFixed(2);
  });
}

function bindChrome() {
  $('#theme-toggle').addEventListener('click', () => applyTheme(state.theme === 'dark' ? 'light' : 'dark'));
  $('#refresh-btn').addEventListener('click', refresh);
  $('#live-toggle').addEventListener('click', (event) => {
    state.live = !state.live;
    event.currentTarget.setAttribute('aria-pressed', String(state.live));
    toast(state.live ? 'Pembaruan otomatis aktif' : 'Pembaruan otomatis dijeda');
    if (state.live) refresh();
  });
  $('#drawer-close').addEventListener('click', closeDrawer);
  $('#scrim').addEventListener('click', closeDrawer);
  $('#drawer-foot').addEventListener('click', (event) => {
    const button = event.target.closest('[data-action]');
    if (button) actOnSelection(button.dataset.action);
  });
  const modal = $('#shortcuts-modal');
  $('#help-btn').addEventListener('click', () => { modal.hidden = false; $('#shortcuts-close').focus(); });
  $('#shortcuts-close').addEventListener('click', () => { modal.hidden = true; });
  modal.addEventListener('click', (event) => { if (event.target === modal) modal.hidden = true; });
  window.addEventListener('resize', () => requestAnimationFrame(drawTimeline));
  document.addEventListener('visibilitychange', () => { if (!document.hidden && state.live) refresh(); });
}

function bindKeyboard() {
  let awaitingGo = false;
  document.addEventListener('keydown', (event) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName);
    if (event.key === 'Escape') {
      $('#shortcuts-modal').hidden = true;
      if (state.selected) closeDrawer();
      else if (typing) event.target.blur();
      return;
    }
    if (typing || event.metaKey || event.ctrlKey || event.altKey) return;

    if (awaitingGo) {
      awaitingGo = false;
      const index = Number(event.key);
      if (index >= 1 && index <= VIEWS.length) { event.preventDefault(); setView(VIEWS[index - 1]); return; }
    }
    if (event.key === 'g') { awaitingGo = true; setTimeout(() => { awaitingGo = false; }, 1200); return; }
    if (event.key === '/') { event.preventDefault(); $('#global-search').focus(); return; }
    if (event.key === '?') { event.preventDefault(); $('#shortcuts-modal').hidden = false; return; }
    if (event.key === 'r') { event.preventDefault(); refresh(); return; }
    if (event.key === 't') { event.preventDefault(); applyTheme(state.theme === 'dark' ? 'light' : 'dark'); return; }
    if (state.selected) {
      if (event.key === 'b') { event.preventDefault(); actOnSelection('block'); return; }
      if (event.key === 'c') { event.preventDefault(); actOnSelection('confirm'); return; }
      if (event.key === 'x') { event.preventDefault(); actOnSelection('false_positive'); return; }
    }
    if (event.key === 'j' || event.key === 'k') {
      const rows = visibleDetections();
      if (!rows.length) return;
      event.preventDefault();
      if (state.view !== 'detections') setView('detections', { focus: false });
      const current = state.selected ? rows.findIndex((row) => row.id === state.selected.id) : -1;
      const next = event.key === 'j' ? Math.min(rows.length - 1, current + 1) : Math.max(0, current - 1);
      const row = rows[next];
      if (row) {
        state.cursor = next;
        openDetection(row.id);
        $$('#detections-table tbody tr').forEach((node) => node.setAttribute('aria-selected', String(node.dataset.id === row.id)));
        $$('#detections-table tbody tr')[next]?.scrollIntoView({ block: 'nearest' });
      }
    }
  });
}

async function boot() {
  applyTheme(state.theme);
  bindNav();
  bindFilters();
  bindForms();
  bindChrome();
  bindKeyboard();
  bindChartHover();
  setView('overview', { focus: false });
  try {
    await loadOverview();
    state.loading = false;
    await loadDetections();
  } catch (error) {
    renderStatus(null, true);
    toast('Tidak bisa menghubungi server Sentinel', 'err');
  }
  startPolling();
}

document.addEventListener('DOMContentLoaded', boot);
