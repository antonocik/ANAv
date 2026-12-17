(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const number = new Intl.NumberFormat("en-US");
  const isAndroid = /AnAVAndroid/.test(navigator.userAgent);
  const i18n = window.AnAVi18n;
  const t = (key, vars) => i18n ? i18n.t(key, vars) : key;

  const toastStack = $("#toastStack");
  function toast(title, message, icon = "i-check") {
    const node = document.createElement("div");
    node.className = "toast";
    node.innerHTML = `<svg class="icon" aria-hidden="true"><use href="#${icon}"></use></svg><div><strong>${title}</strong>${message}</div>`;
    toastStack.appendChild(node);
    window.setTimeout(() => {
      node.classList.add("is-out");
      window.setTimeout(() => node.remove(), 260);
    }, 4200);
  }

  /* Navigation */
  const rail = $("#rail");
  const menuButton = $("#menuButton");
  const crumbLabel = $("#crumbLabel");
  const navLinks = $$("[data-nav]");

  function setActiveNav(id) {
    navLinks.forEach((link) => link.classList.toggle("is-active", link.dataset.nav === id));
    const active = navLinks.find((link) => link.dataset.nav === id);
    if (active) crumbLabel.textContent = active.getAttribute("aria-label");
  }

  menuButton.addEventListener("click", () => {
    const open = rail.classList.toggle("is-open");
    menuButton.setAttribute("aria-expanded", String(open));
  });

  navLinks.forEach((link) => {
    link.addEventListener("click", () => {
      setActiveNav(link.dataset.nav);
      rail.classList.remove("is-open");
      menuButton.setAttribute("aria-expanded", "false");
    });
  });

  const sectionObserver = new IntersectionObserver((entries) => {
    const visible = entries
      .filter((entry) => entry.isIntersecting)
      .sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
    if (visible) setActiveNav(visible.target.dataset.section);
  }, { rootMargin: "-22% 0px -62% 0px", threshold: [0.08, 0.3, 0.6] });

  $$("[data-section]").forEach((section) => sectionObserver.observe(section));

  /* Count-up metrics */
  const countObserver = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      animateCount(entry.target);
      countObserver.unobserve(entry.target);
    });
  }, { threshold: 0.4 });

  function animateCount(element) {
    const target = Number(element.dataset.count || 0);
    const start = performance.now();
    const duration = 1100;
    const tick = (now) => {
      const progress = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      element.textContent = number.format(Math.round(target * eased));
      if (progress < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  $$(".metric-value").forEach((element) => countObserver.observe(element));

  /* Shields */
  const shieldSwitches = $$(".switch");
  const shieldCount = $("#shieldCount");
  const allShieldsButton = $("#allShields");

  function refreshShieldState() {
    const active = shieldSwitches.filter((toggle) => toggle.classList.contains("is-on")).length;
    shieldCount.textContent = String(active);
    allShieldsButton.textContent = active === shieldSwitches.length ? t("Disable all") : t("Enable all");
    const card = allShieldsButton.closest(".section-head");
    if (card) card.dataset.active = String(active);
  }

  shieldSwitches.forEach((toggle) => {
    toggle.addEventListener("click", () => {
      const on = toggle.classList.toggle("is-on");
      toggle.setAttribute("aria-checked", String(on));
      const card = toggle.closest("[data-shield-card]");
      if (card) {
        card.classList.toggle("is-off", !on);
        const state = $(".shield-state", card);
        if (state) state.textContent = on ? t("Active") : t("Paused");
      }
      refreshShieldState();
      const name = card ? $("h3", card).textContent : t("Shield");
      toast(on ? t("{name} enabled", { name }) : t("{name} paused", { name }), on ? t("Layer is back on watch.") : t("Traffic is passing without this layer."), on ? "i-check" : "i-alert");
    });
  });

  allShieldsButton.addEventListener("click", () => {
    const shouldEnable = shieldSwitches.some((toggle) => !toggle.classList.contains("is-on"));
    shieldSwitches.forEach((toggle) => {
      toggle.classList.toggle("is-on", shouldEnable);
      toggle.setAttribute("aria-checked", String(shouldEnable));
      const card = toggle.closest("[data-shield-card]");
      if (card) {
        card.classList.toggle("is-off", !shouldEnable);
        const state = $(".shield-state", card);
        if (state) state.textContent = shouldEnable ? t("Active") : t("Paused");
      }
    });
    refreshShieldState();
    toast(shouldEnable ? t("All shields enabled") : t("All shields paused"), shouldEnable ? t("Full defense-in-depth restored.") : t("Telemetry remains visible while shields rest."), shouldEnable ? "i-shield" : "i-alert");
  });

  /* Quick scan */
  const quickScan = $("#quickScan");
  const stopScan = $("#stopScan");
  const scanTray = $("#scanTray");
  const scanBar = $("#scanBar");
  const scanPercent = $("#scanPercent");
  const scanStatus = $("#scanStatus");
  const scanLabel = $("#scanLabel");
  let scanTimer = null;
  let scanValue = 0;

  function setScan(value) {
    scanValue = Math.max(0, Math.min(100, value));
    scanBar.style.width = `${scanValue}%`;
    scanPercent.textContent = `${Math.round(scanValue)}%`;
  }

  function finishScan(completed) {
    window.clearInterval(scanTimer);
    scanTimer = null;
    scanTray.classList.remove("is-running");
    quickScan.disabled = false;
    stopScan.disabled = true;
    scanLabel.textContent = t("Quick scan · memory, startup, downloads");
    if (completed) {
      setScan(100);
      scanStatus.textContent = t("Complete · no threats found");
      toast(t("Quick scan complete"), t("4,812 objects checked. No active threats."), "i-check");
    } else {
      scanStatus.textContent = t("Stopped at {percent}%", { percent: Math.round(scanValue) });
      toast(t("Scan stopped"), t("Partial results retained in the activity log."), "i-alert");
    }
  }

  quickScan.addEventListener("click", () => {
    if (scanTimer) return;
    scanValue = 0;
    setScan(0);
    scanTray.classList.add("is-running");
    scanStatus.textContent = t("Inspecting memory, startup and download roots…");
    scanLabel.textContent = t("Quick scan · in progress");
    quickScan.disabled = true;
    stopScan.disabled = false;
    scanTimer = window.setInterval(() => {
      const step = 1 + Math.random() * 2.8;
      setScan(scanValue + step);
      if (scanValue >= 100) finishScan(true);
    }, 160);
  });

  stopScan.addEventListener("click", () => {
    if (scanTimer) finishScan(false);
  });

  stopScan.disabled = true;

  /* Activity chart */
  const chartBars = $("#chartBars");
  const chartTotal = $("#chartTotal");
  const chartThreats = $("#chartThreats");
  const rangeButtons = $$("[data-range]");

  const chartSets = {
    "24h": {
      total: 1842,
      threats: 14,
      bars: [18, 22, 14, 12, 20, 27, 38, 54, 62, 48, 42, 51, 66, 58, 44, 39, 52, 70, 82, 68, 55, 46, 34, 26],
      flags: [0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 2, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0],
      axis: ["00:00", "06:00", "12:00", "18:00", "24:00"],
    },
    "7d": {
      total: 11240,
      threats: 48,
      bars: [38, 46, 52, 41, 63, 58, 71, 49, 55, 67, 73, 61, 44, 36],
      flags: [0, 1, 0, 0, 2, 0, 1, 0, 0, 1, 0, 2, 0, 0],
      axis: ["MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"],
    },
    "30d": {
      total: 48920,
      threats: 196,
      bars: [58, 64, 49, 71, 76, 62, 80, 74, 68, 83, 79, 70, 64, 56, 48],
      flags: [1, 0, 0, 2, 1, 0, 3, 1, 0, 2, 1, 0, 2, 0, 1],
      axis: ["01", "08", "15", "22", "30"],
    },
  };

  function renderChart(range, randomize = false) {
    const data = chartSets[range];
    const bars = randomize
      ? data.bars.map((value) => Math.max(8, Math.min(96, value + (Math.random() * 14 - 7))))
      : data.bars;
    const max = Math.max(...bars);
    chartBars.innerHTML = "";
    bars.forEach((value, index) => {
      const bar = document.createElement("span");
      bar.className = "bar";
      const height = Math.max(3, Math.round((value / max) * 92));
      const flag = data.flags[index] || 0;
      bar.style.setProperty("--h", `${height}%`);
      bar.style.setProperty("--f", `${Math.min(100, flag * 18 + 5)}%`);
      bar.style.setProperty("--fo", flag ? "1" : "0");
      bar.title = t("{axis} · {value} files · {flag} flagged", { axis: data.axis[Math.min(data.axis.length - 1, Math.floor((index / bars.length) * data.axis.length))], value, flag });
      chartBars.appendChild(bar);
    });
    chartTotal.textContent = number.format(data.total);
    chartThreats.textContent = number.format(data.threats);
    const axis = $(".chart-axis");
    if (axis) axis.innerHTML = data.axis.map((label) => `<span>${t(label)}</span>`).join("");
  }

  rangeButtons.forEach((button) => {
    button.addEventListener("click", () => {
      rangeButtons.forEach((item) => {
        item.classList.toggle("is-active", item === button);
        item.setAttribute("aria-selected", String(item === button));
      });
      renderChart(button.dataset.range);
    });
  });

  $("#refreshChart").addEventListener("click", () => {
    const active = rangeButtons.find((button) => button.classList.contains("is-active"));
    renderChart(active ? active.dataset.range : "24h", true);
    toast(t("Telemetry refreshed"), t("Sampling window re-read from the local cache."), "i-refresh");
  });

  renderChart("24h");

  /* Threat feed filter */
  const feedSearch = $("#feedSearch");
  const feedItems = $$(".feed-item");
  const feedEmpty = $("#feedEmpty");

  feedSearch.addEventListener("input", () => {
    const query = feedSearch.value.trim().toLowerCase();
    let visible = 0;
    feedItems.forEach((item) => {
      const haystack = `${item.dataset.search} ${item.textContent}`.toLowerCase();
      const show = !query || haystack.includes(query);
      item.hidden = !show;
      if (show) visible += 1;
    });
    feedEmpty.hidden = visible > 0;
  });

  /* Database update */
  const updateDatabase = $("#updateDatabase");
  const dbPanel = $(".db-panel");
  const dbProgress = $("#dbProgress");
  const dbProgressBar = dbProgress.querySelector("span");
  const dbCount = $("#dbCount");
  const dbUpdated = $("#dbUpdated");
  const dbFoot = $("#dbFoot");
  let dbTimer = null;

  updateDatabase.addEventListener("click", () => {
    if (dbTimer) return;
    updateDatabase.disabled = true;
    dbPanel.classList.add("is-updating");
    dbProgress.hidden = false;
    dbProgressBar.style.width = "0%";
    dbFoot.textContent = t("freshclam · checking feed…");
    toast(t("Database update started"), t("Checking main.cvd, daily.cvd and local YARA rules."), "i-refresh");
    let progress = 0;
    dbTimer = window.setInterval(() => {
      progress += 6 + Math.random() * 9;
      dbProgressBar.style.width = `${Math.min(100, progress)}%`;
      if (progress >= 100) {
        window.clearInterval(dbTimer);
        dbTimer = null;
        const current = Number(dbCount.textContent.replace(/,/g, "")) || 12842;
        dbCount.textContent = number.format(current + 128);
        dbUpdated.textContent = t("just now");
        dbFoot.textContent = "main.cvd · daily.cvd · yara";
        dbPanel.classList.remove("is-updating");
        updateDatabase.disabled = false;
        window.setTimeout(() => { dbProgress.hidden = true; }, 600);
        toast(t("Signatures updated"), t("128 new definitions imported. Engine is healthy."), "i-db");
      }
    }, 140);
  });

  /* Network rescan */
  $("#refreshNetwork").addEventListener("click", () => {
    const connections = $$(".connection");
    connections.forEach((row) => {
      row.style.opacity = "0.35";
      window.setTimeout(() => { row.style.opacity = "1"; }, 220);
    });
    toast(t("Network sweep complete"), t("12 sockets mapped to local processes. No new blacklist matches."), "i-globe");
  });

  /* Quarantine */
  const quarantineBody = $("#quarantineBody");
  const quarantineBadge = $("#quarantine .count-badge");

  quarantineBody.addEventListener("click", (event) => {
    const button = event.target.closest("[data-action]");
    if (!button) return;
    const row = button.closest("[data-row]");
    if (!row) return;
    const file = $(".file-cell strong", row).textContent;
    const action = button.dataset.action;
    row.classList.add("is-removed");
    $$("[data-action]", row).forEach((item) => { item.disabled = true; });
    if (quarantineBadge) {
      const current = Number(quarantineBadge.textContent) || 7;
      quarantineBadge.textContent = t("{count} files", { count: Math.max(0, current - 1) });
    }
    toast(action === "restore" ? t("File restored") : t("File deleted permanently"), action === "restore" ? t("{file} · returned to origin after verification.", { file }) : t("{file} · overwritten and removed from the vault.", { file }), action === "restore" ? "i-restore" : "i-trash");
  });

  $("#emptyQuarantine").addEventListener("click", () => {
    toast(t("Vault summary"), t("7 items total · 4 shown in this preview · encrypted at rest."), "i-lock");
  });

  /* Release metadata */
  const releaseVersion = $("#releaseVersion");
  const releaseDate = $("#releaseDate");
  const releaseState = $("#releaseState");
  const assetList = $("#assetList");
  const downloadTop = $("#downloadTop");
  const downloadInstaller = $("#downloadInstaller");
  let releasePublishedAt = null;

  function formatReleaseDate(value) {
    if (!value) return "";
    return new Date(value).toLocaleDateString(i18n && i18n.lang === "id" ? "id-ID" : "en-GB", {
      day: "2-digit", month: "short", year: "numeric",
    });
  }

  function formatSize(bytes) {
    if (!bytes) return "—";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function renderAssets(assets) {
    const preferred = isAndroid
      ? assets.filter((asset) => /\.apk$/i.test(asset.name) || /sha256sums/i.test(asset.name))
      : assets
        .filter((asset) => /setup.*\.exe$/i.test(asset.name) || /win64\.zip$/i.test(asset.name) || /sha256sums/i.test(asset.name))
        .sort((a, b) => {
          const rank = (name) => /setup.*\.exe$/i.test(name) ? 0 : /win64\.zip$/i.test(name) ? 1 : 2;
          return rank(a.name) - rank(b.name);
        });
    if (!preferred.length) return;
    assetList.innerHTML = "";
    preferred.forEach((asset) => {
      const link = document.createElement("a");
      link.href = asset.browser_download_url;
      link.target = "_blank";
      link.rel = "noreferrer";
      link.innerHTML = `<span>${asset.name}</span><span class="mono">${formatSize(asset.size)}</span><svg class="icon" aria-hidden="true"><use href="#i-arrow"></use></svg>`;
      assetList.appendChild(link);
      if (/\.apk$/i.test(asset.name)) {
        downloadInstaller.href = asset.browser_download_url;
        downloadTop.href = asset.browser_download_url;
      } else if (/setup.*\.exe$/i.test(asset.name)) {
        downloadInstaller.href = asset.browser_download_url;
        downloadTop.href = asset.html_url || asset.browser_download_url;
      }
    });
  }

  fetch("https://api.github.com/repos/antonocik/ANAv/releases/latest", {
    headers: { Accept: "application/vnd.github+json" },
  })
    .then((response) => {
      if (!response.ok) throw new Error("release feed unavailable");
      return response.json();
    })
    .then((release) => {
      releaseVersion.textContent = release.tag_name || "v1.0.6.1";
      releaseState.textContent = release.prerelease ? t("Pre-release") : isAndroid ? t("Android build") : t("Latest stable");
      releasePublishedAt = release.published_at || null;
      if (releasePublishedAt) releaseDate.textContent = formatReleaseDate(releasePublishedAt);
      if (!isAndroid) downloadTop.href = release.html_url || downloadTop.href;
      if (!isAndroid) downloadInstaller.href = release.html_url || downloadInstaller.href;
      renderAssets(release.assets || []);
    })
    .catch(() => {
      /* Static release values remain the graceful fallback. */
    });

  /* Android companion shell */
  function applyPlatform() {
    if (!isAndroid) return;
    const deployEyebrow = $(".deploy-panel .eyebrow");
    const deployTitle = $(".deploy-panel h2");
    const deployCopy = $(".deploy-panel > p");
    const deployLink = $("#downloadInstaller");
    const topLink = $("#downloadTop");
    if (deployEyebrow) deployEyebrow.textContent = t("Deploy / Android");
    if (deployTitle) deployTitle.innerHTML = t("Put the perimeter<br>in your pocket.");
    if (deployCopy) deployCopy.textContent = t("A companion security console for Android. The dashboard ships inside the app; release data and updates come from GitHub.");
    if (deployLink) $("span", deployLink).textContent = t("Download APK");
    if (topLink) $("span", topLink).textContent = t("Get APK");
    if (releaseState) releaseState.textContent = t("Android build");
    assetList.innerHTML = `<a href="https://github.com/antonocik/ANAv/releases/download/v1.0.4/AnAV-1.1.0-android.apk" target="_blank" rel="noreferrer"><span>AnAV-1.1.0-android.apk</span><span class="mono">APK</span><svg class="icon" aria-hidden="true"><use href="#i-arrow"></use></svg></a>`;

    const specTag = $(".spec-panel .panel-head > .mono");
    if (specTag) specTag.textContent = "arm64-v8a";
    const specRows = $$(".spec-panel .spec-list > div");
    const spec = [
      ["Runtime", "Android 7.0+ · WebView"],
      ["Detection", "Embedded dashboard · YARA / PE reference"],
      ["Intelligence", "GitHub Releases API · signed APK"],
      ["Response", "External links · download manager"],
      ["Storage", "Local assets · offline shell"],
    ];
    specRows.forEach((row, index) => {
      if (!spec[index]) return;
      const dt = $("dt", row);
      const dd = $("dd", row);
      if (dt) dt.textContent = spec[index][0];
      if (dd) dd.textContent = spec[index][1];
    });
    const bridgeTitle = $(".spec-panel .bridge-note strong");
    const bridgeCopy = $(".spec-panel .bridge-note span:not(.status-dot)");
    if (bridgeTitle) bridgeTitle.textContent = t("Companion app");
    if (bridgeCopy) bridgeCopy.textContent = t("Dashboard bundled in APK; telemetry remains simulated.");
    const footerMid = $(".footer-mid");
    if (footerMid) footerMid.textContent = t("Android companion — telemetry is simulated. Desktop agent required for live data.");
  }

  /* Language changes */
  window.addEventListener("anav:language", () => {
    const active = navLinks.find((link) => link.classList.contains("is-active"));
    if (active) crumbLabel.textContent = active.getAttribute("aria-label");
    refreshShieldState();
    const activeRange = rangeButtons.find((button) => button.classList.contains("is-active"));
    renderChart(activeRange ? activeRange.dataset.range : "24h");
    if (releasePublishedAt) releaseDate.textContent = formatReleaseDate(releasePublishedAt);
    scanLabel.textContent = scanTimer ? t("Quick scan · in progress") : t("Quick scan · memory, startup, downloads");
    if (scanTimer) {
      scanStatus.textContent = t("Inspecting memory, startup and download roots…");
    } else if (scanValue >= 100) {
      scanStatus.textContent = t("Complete · no threats found");
    } else if (scanValue > 0) {
      scanStatus.textContent = t("Stopped at {percent}%", { percent: Math.round(scanValue) });
    } else {
      scanStatus.textContent = t("Ready when you are.");
    }
  });

  /* Initial state */
  applyPlatform();
  refreshShieldState();
  setScan(0);
  scanStatus.textContent = t("Ready when you are.");
})();
