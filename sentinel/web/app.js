const state = {
  overview: null,
  detections: [],
  selectedId: null,
  minRisk: 0,
  rules: [],
  mitre: [],
  busy: false,
};

const $ = (id) => document.getElementById(id);
const num = (value) => new Intl.NumberFormat("id-ID").format(value ?? 0);
const pct = (value) => `${(value * 100).toFixed(1)}%`;

function escapeHtml(text) {
  return String(text ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const body = await response.json();
      detail = body.detail || detail;
    } catch (_) { /* respons tanpa JSON */ }
    throw new Error(detail);
  }
  return response.headers.get("content-type")?.includes("application/json")
    ? response.json()
    : response.text();
}

let toastTimer = null;
function toast(message) {
  let node = document.querySelector(".toast");
  if (!node) {
    node = document.createElement("div");
    node.className = "toast";
    document.body.appendChild(node);
  }
  node.textContent = message;
  node.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.remove("show"), 2600);
}

function timeAgo(iso) {
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return `${Math.floor(seconds)} dtk lalu`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} mnt lalu`;
  return `${Math.floor(seconds / 3600)} jam lalu`;
}

/* ------------------------------------------------------------------ charts */
function drawTimeline(series) {
  const canvas = $("timeline");
  const dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 640;
  const height = 150;
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const padLeft = 30;
  const padBottom = 18;
  const plotW = width - padLeft - 8;
  const plotH = height - padBottom - 8;
  const peak = Math.max(4, ...series.map((p) => Math.max(p.events, p.threats)));

  ctx.strokeStyle = "rgba(148,163,184,0.14)";
  ctx.fillStyle = "rgba(127,147,173,0.85)";
  ctx.font = "10px ui-monospace, monospace";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 3; i += 1) {
    const y = 8 + (plotH / 3) * i;
    ctx.beginPath();
    ctx.moveTo(padLeft, y);
    ctx.lineTo(width - 8, y);
    ctx.stroke();
    ctx.fillText(String(Math.round(peak - (peak / 3) * i)), 4, y + 3);
  }

  const xAt = (index) => padLeft + (plotW / Math.max(1, series.length - 1)) * index;
  const yAt = (value) => 8 + plotH - (value / peak) * plotH;

  const area = (key) => {
    ctx.beginPath();
    series.forEach((point, index) => {
      const x = xAt(index);
      const y = yAt(point[key]);
      if (index === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.lineTo(xAt(series.length - 1), 8 + plotH);
    ctx.lineTo(xAt(0), 8 + plotH);
    ctx.closePath();
  };

  const gradient = ctx.createLinearGradient(0, 0, 0, height);
  gradient.addColorStop(0, "rgba(34,211,238,0.30)");
  gradient.addColorStop(1, "rgba(34,211,238,0.01)");
  area("events");
  ctx.fillStyle = gradient;
  ctx.fill();

  const line = (key, color, fillArea) => {
    if (fillArea) {
      const g = ctx.createLinearGradient(0, 0, 0, height);
      g.addColorStop(0, "rgba(251,113,133,0.26)");
      g.addColorStop(1, "rgba(251,113,133,0.01)");
      area(key);
      ctx.fillStyle = g;
      ctx.fill();
    }
    ctx.beginPath();
    series.forEach((point, index) => {
      const x = xAt(index);
      const y = yAt(point[key]);
      if (index === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.8;
    ctx.stroke();
  };

  line("events", "#22d3ee", false);
  line("threats", "#fb7185", true);

  ctx.fillStyle = "rgba(127,147,173,0.85)";
  series.forEach((point, index) => {
    if (index % 5 !== 0 && index !== series.length - 1) return;
    ctx.fillText(point.minute, xAt(index) - 12, height - 4);
  });
}

/* ------------------------------------------------------------------ renders */
function renderProtection(overview) {
  const { protection } = overview;
  const pill = $("protection-pill");
  const labels = { protected: "Terlindungi", defending: "Membendung", attention: "Perlu tinjauan" };
  pill.dataset.state = protection.status;
  $("protection-label").textContent = labels[protection.status] || protection.status;
  $("hero-badge").textContent = protection.auto_block_enabled ? "AI AKTIF · AUTOBLOCK" : "AI AKTIF · MANUAL";
  $("model-version").textContent = overview.model.version;
  $("model-accuracy").textContent = pct(overview.model.holdout_accuracy);

  const minutes = Math.floor(overview.uptime_seconds / 60);
  $("uptime").textContent = minutes < 60
    ? `${minutes} mnt`
    : `${Math.floor(minutes / 60)}j ${minutes % 60}m`;

  $("kpi-events").textContent = num(overview.events_total);
  $("kpi-threats").textContent = num(overview.threats_total);
  $("kpi-blocks").textContent = num(overview.blocked_ips);
  $("kpi-autoblocks").textContent = num(overview.auto_blocks);
  $("kpi-profiles").textContent = num(overview.baseline.profiles);

  const categories = Object.entries(overview.categories)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([name, count]) => `${name} ${count}`);
  $("hero-sub").textContent = categories.length
    ? `Tren ancaman: ${categories.join(" · ")}`
    : "Memantau lalu lintas masuk secara real-time.";

  $("auto-block").checked = overview.config.auto_block_enabled;
  $("block-threshold").value = overview.config.risk_block_threshold;
  $("block-threshold-value").textContent = overview.config.risk_block_threshold.toFixed(2);
  $("alert-threshold").value = overview.config.risk_alert_threshold;
  $("alert-threshold-value").textContent = overview.config.risk_alert_threshold.toFixed(2);

  drawTimeline(overview.timeline);
}

function groupDetections(items) {
  const groups = new Map();
  for (const detection of items) {
    const key = `${detection.event.ip}|${detection.rules[0]?.id || "anomaly"}|${detection.verdict}`;
    const existing = groups.get(key);
    if (existing) existing.count += 1;
    else groups.set(key, { detection, count: 1 });
  }
  return [...groups.values()];
}

function renderFeed() {
  const feed = $("feed");
  const scrollTop = feed.scrollTop;
  const items = state.detections.filter((d) => d.risk >= state.minRisk);

  if (!items.length) {
    feed.innerHTML = '<div class="empty">Belum ada deteksi di atas filter ini.</div>';
    return;
  }

  feed.innerHTML = groupDetections(items).map(({ detection: d, count }) => {
    const rules = d.rules.slice(0, 3).map((r) => `<span class="chip">${escapeHtml(r.name)}</span>`);
    const mitre = [...new Set(d.rules.flatMap((r) => r.mitre))].slice(0, 3)
      .map((code) => `<span class="chip mitre">${escapeHtml(code)}</span>`);
    const flags = [];
    if (count > 1) flags.push(`<span class="chip count">${count}×</span>`);
    if (d.blocked) flags.push('<span class="chip blocked">diblokir</span>');
    if (d.label === "confirmed") flags.push('<span class="chip confirmed">dikonfirmasi</span>');
    if (d.label === "false_positive") flags.push('<span class="chip fp">false positive</span>');

    return `
      <article class="detection ${d.id === state.selectedId ? "selected" : ""}"
               data-id="${d.id}" data-verdict="${d.verdict}">
        <div class="detection-top">
          <span class="risk ${d.verdict}">${d.verdict} · ${d.risk.toFixed(2)}</span>
          <span class="detection-ip">${escapeHtml(d.event.ip)}</span>
          <span class="detection-time">${timeAgo(d.ts)}</span>
        </div>
        <div class="detection-path">${escapeHtml(d.event.method)} ${escapeHtml(d.event.path)}</div>
        <div class="detection-rules">${[...rules, ...mitre, ...flags].join("")}</div>
        <div class="risk-bar"><i style="width:${Math.round(d.risk * 100)}%"></i></div>
      </article>`;
  }).join("");

  feed.scrollTop = scrollTop;
  feed.querySelectorAll(".detection").forEach((node) => {
    node.addEventListener("click", () => {
      state.selectedId = node.dataset.id;
      renderFeed();
      renderInsight();
    });
  });
}

function meter(label, value, cls = "") {
  return `
    <div class="meter">
      <div class="meter-head"><span>${label}</span><span>${value.toFixed(2)}</span></div>
      <div class="meter-bar ${cls}"><i style="width:${Math.round(value * 100)}%"></i></div>
    </div>`;
}

function renderInsight() {
  const body = $("insight-body");
  const detection = state.detections.find((d) => d.id === state.selectedId);
  const badge = $("insight-verdict");

  if (!detection) {
    badge.textContent = "—";
    body.innerHTML = '<p class="muted">Pilih satu deteksi untuk melihat alasan model, kontribusi fitur, dan rekomendasi tindakan.</p>';
    return;
  }

  badge.textContent = detection.verdict;
  const features = detection.explanation.length
    ? detection.explanation.map((f) => `
        <div class="feature-row">
          <span title="${escapeHtml(f.label)}">${escapeHtml(f.label)} · ${f.value.toFixed(2)}</span>
          <div class="feature-track"><i style="width:${Math.min(100, Math.max(4, Math.abs(f.contribution) * 90))}%"></i></div>
        </div>`).join("")
    : '<p class="muted small">Tidak ada fitur dominan; keputusan berasal dari aturan pasti.</p>';

  const rules = detection.rules.length
    ? detection.rules.map((r) => `<span class="chip">${escapeHtml(r.id)} · ${escapeHtml(r.name)}</span>`).join("")
    : '<span class="chip">Anomali perilaku</span>';

  body.innerHTML = `
    <div>
      <span class="risk ${detection.verdict}">${detection.verdict.toUpperCase()} · ${detection.risk.toFixed(2)}</span>
      <h3 style="margin-top:8px">${escapeHtml(detection.rules[0]?.name || "Anomali perilaku")}</h3>
      <div class="target">${escapeHtml(detection.event.method)} ${escapeHtml(detection.event.path)}</div>
      <div class="target">${escapeHtml(detection.event.ip)} · ${new Date(detection.ts).toLocaleTimeString("id-ID")}</div>
    </div>
    ${meter("Probabilitas model AI", detection.model_probability)}
    ${meter("Skor aturan", detection.rule_score, "rules")}
    ${meter("Anomali perilaku", detection.anomaly_score, "anomaly")}
    <p class="narrative">${escapeHtml(detection.narrative)}</p>
    <div class="feature-list">${features}</div>
    <div class="detection-rules">${rules}</div>
    <div class="action-box"><b>Rekomendasi</b>${escapeHtml(detection.recommended_action)}</div>
    <div class="insight-actions">
      <button class="btn btn-danger" data-act="block" ${detection.blocked ? "disabled" : ""}>Blokir IP</button>
      <button class="btn" data-act="confirm" ${detection.label === "confirmed" ? "disabled" : ""}>Konfirmasi ancaman</button>
      <button class="btn btn-ghost" data-act="fp" ${detection.label === "false_positive" ? "disabled" : ""}>Tandai false positive</button>
    </div>`;

  body.querySelectorAll("[data-act]").forEach((button) => {
    button.addEventListener("click", () => handleInsightAction(button.dataset.act, detection));
  });
}

function renderAttackers(overview) {
  const list = $("attackers");
  if (!overview.top_attackers.length) {
    list.innerHTML = '<li class="empty small">Belum ada sumber mencurigakan</li>';
    return;
  }
  list.innerHTML = overview.top_attackers.map((item) => `
    <li>
      <span class="attacker-ip">${escapeHtml(item.ip)}</span>
      <span class="attacker-meta"><b>${item.max_risk.toFixed(2)}</b> · ${item.hits}×<br>
        ${escapeHtml(item.top_rule)}</span>
    </li>`).join("");
}

function renderBlocks(blocks) {
  const list = $("blocks");
  $("block-count").textContent = String(blocks.length);
  if (!blocks.length) {
    list.innerHTML = '<li class="empty small">Tidak ada IP diblokir</li>';
    return;
  }
  list.innerHTML = blocks.map((block) => `
    <li>
      <span class="block-ip">${escapeHtml(block.ip)}</span>
      <span class="block-meta">${block.source === "auto" ? "otomatis" : "analis"}
        <button class="btn-mini" data-ip="${escapeHtml(block.ip)}">buka</button>
      </span>
    </li>`).join("");
  list.querySelectorAll(".btn-mini").forEach((button) => {
    button.addEventListener("click", async () => {
      await api("/api/unblock", { method: "POST", body: JSON.stringify({ ip: button.dataset.ip }) });
      toast(`Blokir ${button.dataset.ip} dibuka`);
      refresh();
    });
  });
}

function renderSimulator(overview) {
  const simulator = overview.simulator;
  const active = simulator.campaigns.length;
  $("sim-status").textContent = active
    ? `Kampanye aktif: ${simulator.campaigns.map((c) => `${c.scenario} (${c.ticks_left})`).join(", ")}`
    : `Simulator siaga · ${num(simulator.emitted)} event dipancarkan`;
}

function renderMitre() {
  const grid = $("mitre");
  grid.innerHTML = state.mitre.map((technique) => `
    <span class="mitre-chip ${technique.observed ? "hit" : ""}"
          title="${escapeHtml(technique.name)} · ${escapeHtml(technique.tactic)}">
      <b>${escapeHtml(technique.id)}</b>${escapeHtml(technique.name)}
    </span>`).join("");
}

function renderRules() {
  $("rules").innerHTML = state.rules.map((rule) => `
    <div class="rule-card">
      <b>${escapeHtml(rule.id)}</b>
      <span>${escapeHtml(rule.name)}</span>
      <em class="${rule.severity}">${rule.severity} · ${escapeHtml(rule.category)}</em>
    </div>`).join("");
}

/* ------------------------------------------------------------------ actions */
async function handleInsightAction(action, detection) {
  if (state.busy) return;
  state.busy = true;
  try {
    if (action === "block") {
      await api("/api/block", {
        method: "POST",
        body: JSON.stringify({ ip: detection.event.ip, reason: `blokir analis pada ${detection.id}` }),
      });
      toast(`${detection.event.ip} diblokir`);
    } else {
      const label = action === "confirm" ? "confirmed" : "false_positive";
      await api("/api/feedback", {
        method: "POST",
        body: JSON.stringify({ detection_id: detection.id, label }),
      });
      toast(label === "confirmed"
        ? "Umpan balik tersimpan — model diperbarui"
        : "Ditandai false positive — blokir dibatalkan");
    }
    await refresh();
  } catch (error) {
    toast(`Gagal: ${error.message}`);
  } finally {
    state.busy = false;
  }
}

async function refresh() {
  try {
    const [overview, detections, blocks] = await Promise.all([
      api("/api/overview"),
      api(`/api/detections?limit=60&min_risk=0.55`),
      api("/api/blocks"),
    ]);
    state.overview = overview;
    state.detections = detections;
    if (!state.selectedId && detections.length) state.selectedId = detections[0].id;
    if (state.selectedId && !detections.some((d) => d.id === state.selectedId)) {
      state.selectedId = detections[0]?.id ?? null;
    }
    renderProtection(overview);
    renderFeed();
    renderInsight();
    renderAttackers(overview);
    renderBlocks(blocks);
    renderSimulator(overview);
  } catch (error) {
    $("hero-sub").textContent = `Koneksi backend terputus: ${error.message}`;
  }
}

async function loadStatic() {
  try {
    const [rules, mitre] = await Promise.all([api("/api/rules"), api("/api/mitre")]);
    state.rules = rules;
    state.mitre = mitre.techniques;
    renderRules();
    renderMitre();
  } catch (_) { /* diulang pada interval berikutnya */ }
}

/* -------------------------------------------------------------------- wiring */
$("severity-filter").addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  document.querySelectorAll("#severity-filter button").forEach((node) => node.classList.remove("active"));
  button.classList.add("active");
  state.minRisk = Number(button.dataset.min);
  renderFeed();
});

$("launch").addEventListener("click", async () => {
  const scenario = $("scenario").value;
  const intensity = Number($("intensity").value);
  try {
    await api("/api/simulate", {
      method: "POST",
      body: JSON.stringify({ scenario, intensity, duration_seconds: 60 }),
    });
    toast(`Simulasi ${scenario} diluncurkan (${intensity}×)`);
  } catch (error) {
    toast(`Gagal: ${error.message}`);
  }
});

$("stop-sim").addEventListener("click", async () => {
  await api("/api/simulate/stop", { method: "POST" });
  toast("Simulasi dihentikan");
});

$("intensity").addEventListener("input", (event) => {
  $("intensity-value").textContent = `${event.target.value}.0×`;
});

$("ingest-btn").addEventListener("click", async () => {
  const lines = $("log-input").value.trim();
  if (!lines) {
    toast("Tempel dulu baris log yang ingin dianalisis");
    return;
  }
  try {
    const result = await api("/api/ingest", { method: "POST", body: JSON.stringify({ lines }) });
    $("ingest-result").textContent =
      `${result.accepted} event · ${result.threats} ancaman · risiko tertinggi ${result.max_risk.toFixed(2)}`;
    toast(result.threats ? `${result.threats} ancaman terdeteksi dari log` : "Log dianalisis, tidak ada ancaman");
    await refresh();
  } catch (error) {
    toast(`Gagal: ${error.message}`);
  }
});

async function pushConfig(payload) {
  try {
    await api("/api/config", { method: "POST", body: JSON.stringify(payload) });
    await refresh();
    toast("Kebijakan respons diperbarui");
  } catch (error) {
    toast(`Gagal: ${error.message}`);
  }
}

$("auto-block").addEventListener("change", (event) => {
  pushConfig({ auto_block_enabled: event.target.checked });
});
$("block-threshold").addEventListener("change", (event) => {
  pushConfig({ risk_block_threshold: Number(event.target.value) });
});
$("alert-threshold").addEventListener("change", (event) => {
  pushConfig({ risk_alert_threshold: Number(event.target.value) });
});

$("clock").textContent = new Date().toLocaleTimeString("id-ID");
setInterval(() => {
  $("clock").textContent = new Date().toLocaleTimeString("id-ID");
}, 1000);

window.addEventListener("resize", () => {
  if (state.overview) drawTimeline(state.overview.timeline);
});

loadStatic();
refresh();
setInterval(refresh, 2500);
setInterval(loadStatic, 15000);
