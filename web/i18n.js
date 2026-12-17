(() => {
  "use strict";

  const STORAGE_KEY = "anav-lang";
  const translations = {
    "An AV — Security Operations": "An AV — Operasi Keamanan",
    "An AV home": "Beranda An AV",
    "Dashboard sections": "Bagian dasbor",
    "Overview": "Ringkasan",
    "Screens": "Tangkapan Layar",
    "Shields": "Perisai",
    "Telemetry": "Telemetri",
    "Quarantine": "Karantina",
    "Network": "Jaringan",
    "Database": "Basis Data",
    "Deploy": "Distribusi",
    "ARMED": "SIAGA",
    "Open navigation": "Buka navigasi",
    "Security operations": "Operasi keamanan",
    "Demo telemetry": "Telemetri demo",
    "Source": "Sumber",
    "Get An AV": "Dapatkan An AV",
    "Endpoint security / live posture": "Keamanan endpoint / postur langsung",
    "Your perimeter,": "Perimeter Anda,",
    "observed.": "terpantau.",
    "One control surface for signatures, behaviour, network and recovery. An AV keeps the quiet layers visible — so the loud ones never get a head start.": "Satu permukaan kendali untuk signatur, perilaku, jaringan, dan pemulihan. An AV menjaga lapisan senyap tetap terlihat — agar ancaman yang berisik tidak pernah lebih dulu bergerak.",
    "Run quick scan": "Jalankan pemindaian cepat",
    "Inspect shields": "Periksa perisai",
    "See the desktop app": "Lihat aplikasi desktop",
    "Quick scan · memory, startup, downloads": "Pemindaian cepat · memori, startup, unduhan",
    "Ready when you are.": "Siap saat Anda siap.",
    "Stop": "Hentikan",
    "Protection score 98 out of 100": "Skor perlindungan 98 dari 100",
    "posture score": "skor postur",
    "No active threats": "Tidak ada ancaman aktif",
    "All seven shields reporting": "Ketujuh perisai melapor",
    "Threats blocked": "Ancaman diblokir",
    "+18 this week": "+18 minggu ini",
    "Files scanned": "File dipindai",
    "since install": "sejak instalasi",
    "In quarantine": "Di karantina",
    "3 awaiting review": "3 menunggu tinjauan",
    "Signatures": "Signatur",
    "ClamAV synced": "ClamAV tersinkron",
    "Product / why An AV": "Produk / mengapa An AV",
    "One agent. Seven layers.": "Satu agen. Tujuh lapisan.",
    "Designed to stay explainable.": "Dirancang agar tetap bisa dijelaskan.",
    "An AV is a modular endpoint security suite for Windows, with a full fallback for Linux and macOS. It combines hash signatures, static file analysis, YARA rules, live file monitoring, behaviour guards and a reversible quarantine vault inside one desktop agent.": "An AV adalah rangkaian keamanan endpoint modular untuk Windows, dengan fallback penuh untuk Linux dan macOS. An AV menggabungkan signatur hash, analisis file statis, aturan YARA, pemantauan file langsung, penjaga perilaku, dan brankas karantina yang dapat dipulihkan dalam satu agen desktop.",
    "Each layer reports independently and writes to the same local SQLite store. That gives you one timeline for detections, exclusions, scheduled scans, cloud lookups and recovery — while keeping the default path local and inspectable.": "Setiap lapisan melapor secara independen dan menulis ke penyimpanan SQLite lokal yang sama. Hasilnya, Anda punya satu linimasa untuk deteksi, pengecualian, pemindaian terjadwal, pencarian cloud, dan pemulihan — sambil menjaga jalur default tetap lokal dan dapat diperiksa.",
    "Core capabilities": "Kemampuan inti",
    "PE import analysis": "Analisis impor PE",
    "Encrypted quarantine": "Karantina terenkripsi",
    "VirusTotal opt-in": "VirusTotal opsional",
    "Local SQLite": "SQLite lokal",
    "An AV at a glance": "An AV sekilas",
    "independent shields": "perisai independen",
    "OS targets": "target OS",
    "kernel drivers required": "driver kernel diperlukan",
    "local state by default": "status lokal secara default",
    "Defense in depth, not one engine": "Pertahanan berlapis, bukan satu mesin",
    "Real-time guard, USB guard, ransomware canaries, persistence, hosts, privacy and network monitors run as separate modules. One layer can fail without silently taking the rest down.": "Penjaga real-time, penjaga USB, canary ransomware, persistensi, hosts, privasi, dan pemantau jaringan berjalan sebagai modul terpisah. Satu lapisan bisa gagal tanpa diam-diam menjatuhkan lapisan lainnya.",
    "Verdicts you can inspect": "Vonis yang bisa Anda periksa",
    "Detections combine hash matches, YARA rules, PE imports such as ": "Deteksi menggabungkan kecocokan hash, aturan YARA, impor PE seperti ",
    ", section permissions, entropy and double-extension checks — with a score and a reason, not just a red dot.": ", izin seksi, entropi, dan pemeriksaan ekstensi ganda — dengan skor dan alasan, bukan sekadar titik merah.",
    "Local-first privacy": "Privasi lokal yang utama",
    "Signatures, logs, schedules, whitelist and quarantine live in a local SQLite database. VirusTotal lookup is optional and hash-only by default; file upload stays an explicit opt-in.": "Signatur, log, jadwal, whitelist, dan karantina tersimpan di basis data SQLite lokal. Pencarian VirusTotal bersifat opsional dan hanya hash secara default; unggahan file tetap memerlukan persetujuan eksplisit.",
    "Reversible response": "Respons yang dapat dibalik",
    "Quarantined files are isolated in an encrypted container with HMAC verification. You can restore a false positive or delete it permanently, instead of choosing between “ignore” and “lose the file”.": "File yang dikarantina diisolasi dalam kontainer terenkripsi dengan verifikasi HMAC. Anda dapat memulihkan false positive atau menghapusnya permanen, bukan memilih antara “abaikan” dan “kehilangan file”.",
    "Windows-deep, portable elsewhere": "Dalam di Windows, portabel di OS lain",
    "Registry Run/RunOnce, Startup folders, hosts file, camera/microphone consent and removable drives are covered on Windows. Linux and macOS keep the scanner, real-time guard, network and quarantine paths working.": "Registry Run/RunOnce, folder Startup, file hosts, izin kamera/mikrofon, dan drive removable tercakup di Windows. Linux dan macOS tetap menjalankan scanner, penjaga real-time, jaringan, dan jalur karantina.",
    "Transparent and modular": "Transparan dan modular",
    "Python modules, readable YARA/JSON feeds and a token-authenticated local bridge keep the stack auditable. Scheduled scans, signature updates, shredder and junk cleaner are built in, not bolted on.": "Modul Python, umpan YARA/JSON yang mudah dibaca, dan jembatan lokal dengan autentikasi token membuat stack dapat diaudit. Pemindaian terjadwal, pembaruan signatur, shredder, dan pembersih sampah sudah terpasang, bukan tambahan tempelan.",
    "Coverage": "Cakupan",
    "Signature": "Signatur",
    "PE heuristics": "Heuristik PE",
    "Real-time": "Real-time",
    "Ransomware": "Ransomware",
    "Persistence": "Persistensi",
    "Hosts": "Hosts",
    "Privacy": "Privasi",
    "Scheduler": "Penjadwal",
    "Tools": "Alat",
    "Honest scope:": "Ruang lingkup jujur:",
    "An AV is an educational and operational layer, not a kernel-mode replacement for a commercial antivirus. It does not claim 100% detection. Use it alongside OS updates, backups and a commercial AV where policy requires one.": "An AV adalah lapisan edukasional dan operasional, bukan pengganti antivirus komersial berbasis kernel-mode. An AV tidak mengklaim deteksi 100%. Gunakan bersama pembaruan OS, backup, dan antivirus komersial jika kebijakan mewajibkannya.",
    "Product / desktop client": "Produk / klien desktop",
    "Inside the desktop app.": "Di dalam aplikasi desktop.",
    "6 real captures · v1.0.6.1": "6 tangkapan asli · v1.0.6.1",
    "Open gallery": "Buka galeri",
    "Captured from the CustomTkinter client with all seven shields active. Click any frame to open the full-resolution image.": "Diambil dari klien CustomTkinter dengan ketujuh perisai aktif. Klik bingkai mana pun untuk membuka gambar resolusi penuh.",
    "An AV dashboard showing Fully protected status, threat counters and quick actions": "Dasbor An AV yang menampilkan status Fully protected, penghitung ancaman, dan aksi cepat",
    "Dashboard": "Dasbor",
    "Posture, counters and quick actions in one view.": "Postur, penghitung, dan aksi cepat dalam satu tampilan.",
    "Quick scan running with progress, file count, ETA and detection table": "Pemindaian cepat berjalan dengan progres, jumlah file, ETA, dan tabel deteksi",
    "Scanning": "Pemindaian",
    "Quick, full, custom and boot scans with live progress.": "Pemindaian cepat, penuh, kustom, dan boot dengan progres langsung.",
    "Engine": "Mesin",
    "Protection Shields page with seven active defence layers": "Halaman Protection Shields dengan tujuh lapisan pertahanan aktif",
    "Protection Shields": "Perisai Perlindungan",
    "Seven layers, each with its own live status.": "Tujuh lapisan, masing-masing dengan status langsung.",
    "Defense": "Pertahanan",
    "Security Tools page with file shredder and junk cleaner": "Halaman Security Tools dengan shredder file dan pembersih sampah",
    "Security Tools": "Alat Keamanan",
    "Multi-pass shredder and reclaimable junk scan.": "Shredder multi-pass dan pemindaian sampah yang bisa diklaim kembali.",
    "Utilities": "Utilitas",
    "Database and Updates page showing signature counts, ClamAV state and update controls": "Halaman Database and Updates yang menampilkan jumlah signatur, status ClamAV, dan kontrol pembaruan",
    "Database & Updates": "Basis Data & Pembaruan",
    "Local hashes, YARA rules and ClamAV intelligence.": "Hash lokal, aturan YARA, dan intelijen ClamAV.",
    "Intel": "Intelijen",
    "Settings page with VirusTotal integration, scan engine and update options": "Halaman Settings dengan integrasi VirusTotal, mesin pemindaian, dan opsi pembaruan",
    "Settings": "Pengaturan",
    "VirusTotal, scan tuning, feeds and exceptions.": "VirusTotal, penyetelan pemindaian, umpan, dan pengecualian.",
    "Control": "Kontrol",
    "Defense in depth": "Pertahanan berlapis",
    "Seven layers. One posture.": "Tujuh lapisan. Satu postur.",
    "/ 7 online": "/ 7 aktif",
    "Disable all": "Nonaktifkan semua",
    "Enable all": "Aktifkan semua",
    "Active": "Aktif",
    "Paused": "Dijeda",
    "Real-time guard": "Penjaga real-time",
    "Watches downloads, desktop, documents, temp and startup for new or modified files.": "Mengawasi unduhan, desktop, dokumen, temp, dan startup untuk file baru atau yang dimodifikasi.",
    "watchdog · 6 roots": "watchdog · 6 akar",
    "Toggle real-time guard": "Aktifkan/nonaktifkan penjaga real-time",
    "Ransomware shield": "Perisai ransomware",
    "Canary files detect burst encryption and isolate the process before the damage spreads.": "File canary mendeteksi enkripsi massal dan mengisolasi proses sebelum kerusakan menyebar.",
    "honeypot · 4 canaries": "honeypot · 4 canary",
    "Toggle ransomware shield": "Aktifkan/nonaktifkan perisai ransomware",
    "USB guard": "Penjaga USB",
    "Scans removable drives on arrival and blocks autorun and suspicious shortcut payloads.": "Memindai drive removable saat terpasang dan memblokir autorun serta payload shortcut yang mencurigakan.",
    "removable · auto-scan": "removable · pindai otomatis",
    "Toggle USB guard": "Aktifkan/nonaktifkan penjaga USB",
    "Network watch": "Pemantau jaringan",
    "Maps active connections to processes and flags destinations on the local IP blacklist.": "Memetakan koneksi aktif ke proses dan menandai tujuan yang ada di daftar hitam IP lokal.",
    "psutil · blacklist": "psutil · daftar hitam",
    "Toggle network watch": "Aktifkan/nonaktifkan pemantau jaringan",
    "Persistence guard": "Penjaga persistensi",
    "Watches Run/RunOnce keys and Startup folders for quiet changes at logon.": "Mengawasi kunci Run/RunOnce dan folder Startup untuk perubahan senyap saat logon.",
    "registry · startup": "registry · startup",
    "Toggle persistence guard": "Aktifkan/nonaktifkan penjaga persistensi",
    "Hosts shield": "Perisai hosts",
    "Detects DNS hijack entries in the system hosts file and restores the known-good baseline.": "Mendeteksi entri pembajakan DNS di file hosts sistem dan memulihkan baseline yang diketahui baik.",
    "dns · baseline": "dns · baseline",
    "Toggle hosts shield": "Aktifkan/nonaktifkan perisai hosts",
    "Privacy monitor": "Pemantau privasi",
    "Surfaces camera and microphone access by background processes before they become habits.": "Menampilkan akses kamera dan mikrofon oleh proses latar belakang sebelum menjadi kebiasaan.",
    "device consent · audit": "izin perangkat · audit",
    "Toggle privacy monitor": "Aktifkan/nonaktifkan pemantau privasi",
    "Signal / activity": "Sinyal / aktivitas",
    "What the perimeter saw": "Apa yang dilihat perimeter",
    "Activity range": "Rentang aktivitas",
    "files observed": "file diamati",
    "threats intercepted": "ancaman dicegat",
    "scanned": "dipindai",
    "flagged": "ditandai",
    "Scan activity chart": "Grafik aktivitas pemindaian",
    "sampled every 30s · demo feed": "sampel tiap 30 dtk · umpan demo",
    "Refresh": "Segarkan",
    "Signal / detections": "Sinyal / deteksi",
    "Threat feed": "Umpan ancaman",
    "14 today": "14 hari ini",
    "Filter by file, verdict, action…": "Filter berdasarkan file, vonis, tindakan…",
    "Filter threat feed": "Filter umpan ancaman",
    "Downloads · double extension": "Unduhan · ekstensi ganda",
    "Quarantined": "Dikarantina",
    "Temp · PE import anomaly": "Temp · anomali impor PE",
    "Blocked": "Diblokir",
    "USB E: · removable payload": "USB E: · payload removable",
    "Removed": "Dihapus",
    "Startup · hidden target": "Startup · target tersembunyi",
    "Outbound · blacklist match": "Keluar · cocok daftar hitam",
    "Severed": "Dipotong",
    "No detections match that filter.": "Tidak ada deteksi yang cocok dengan filter itu.",
    "retention 30 days": "retensi 30 hari",
    "Inspect source": "Periksa sumber",
    "Intelligence / ClamAV": "Intelijen / ClamAV",
    "Signature database": "Basis data signatur",
    "Healthy": "Sehat",
    "signatures": "signatur",
    "ClamAV · ready": "ClamAV · siap",
    "Last sync": "Sinkron terakhir",
    "6 minutes ago": "6 menit lalu",
    "Feed": "Umpan",
    "daily.cvd + local": "daily.cvd + lokal",
    "Update database": "Perbarui basis data",
    "Signal / network": "Sinyal / jaringan",
    "Live connections": "Koneksi langsung",
    "12 open": "12 terbuka",
    "Allowed": "Diizinkan",
    "Blacklist match": "Cocok daftar hitam",
    "· outbound connection severed and process isolated.": "· koneksi keluar diputus dan proses diisolasi.",
    "psutil · 12 sockets": "psutil · 12 soket",
    "Rescan": "Pindai ulang",
    "Recovery / vault": "Pemulihan / brankas",
    "AES-style container · HMAC verified": "Kontainer gaya AES · terverifikasi HMAC",
    "7 files": "7 file",
    "File": "File",
    "Origin": "Asal",
    "Verdict": "Vonis",
    "Isolated": "Diisolasi",
    "Action": "Tindakan",
    "Downloads": "Unduhan",
    "2m ago": "2m lalu",
    "Restore": "Pulihkan",
    "Delete": "Hapus",
    "11m ago": "11m lalu",
    "48m ago": "48m lalu",
    "Documents": "Dokumen",
    "1h ago": "1j lalu",
    "4 of 7 visible · encrypted at rest": "4 dari 7 terlihat · terenkripsi saat disimpan",
    "Review all": "Tinjau semua",
    "Deploy / Windows": "Distribusi / Windows",
    "Put the perimeter": "Pasang perimeter",
    "on your machine.": "di mesin Anda.",
    "Portable EXE, machine-wide Program Files installer, and a signed release trail. Start with the installer; keep the source close.": "EXE portabel, installer Program Files untuk seluruh mesin, dan jejak rilis bertanda tangan. Mulai dengan installer; simpan sumbernya tetap dekat.",
    "Download installer": "Unduh installer",
    "All releases": "Semua rilis",
    "Latest stable": "Stabil terbaru",
    "17 Dec 2026": "17 Des 2026",
    "checksums": "checksum",
    "Build / spec": "Build / spesifikasi",
    "What is inside": "Apa isinya",
    "Runtime": "Runtime",
    "Detection": "Deteksi",
    "Intelligence": "Intelijen",
    "Response": "Respons",
    "Bridge": "Jembatan",
    "Local bridge": "Jembatan lokal",
    "Desktop agent required for live telemetry": "Agen desktop diperlukan untuk telemetri langsung",
    "An AV · layered endpoint security": "An AV · keamanan endpoint berlapis",
    "Interface preview — screenshots are real captures; dashboard telemetry is simulated.": "Pratinjau antarmuka — tangkapan layar asli; telemetri dasbor disimulasikan.",
    "Releases": "Rilis",
    "Pre-release": "Pra-rilis",
    "Android build": "Build Android",
    "Shield": "Perisai",
    "{name} enabled": "{name} diaktifkan",
    "{name} paused": "{name} dijeda",
    "Layer is back on watch.": "Lapisan kembali mengawasi.",
    "Traffic is passing without this layer.": "Lalu lintas lewat tanpa lapisan ini.",
    "All shields enabled": "Semua perisai diaktifkan",
    "All shields paused": "Semua perisai dijeda",
    "Full defense-in-depth restored.": "Pertahanan berlapis penuh dipulihkan.",
    "Telemetry remains visible while shields rest.": "Telemetri tetap terlihat saat perisai beristirahat.",
    "Quick scan complete": "Pemindaian cepat selesai",
    "4,812 objects checked. No active threats.": "4.812 objek diperiksa. Tidak ada ancaman aktif.",
    "Stopped at {percent}%": "Dihentikan pada {percent}%",
    "Scan stopped": "Pemindaian dihentikan",
    "Partial results retained in the activity log.": "Hasil sebagian disimpan di log aktivitas.",
    "Inspecting memory, startup and download roots…": "Memeriksa memori, startup, dan akar unduhan…",
    "Quick scan · in progress": "Pemindaian cepat · berlangsung",
    "Complete · no threats found": "Selesai · tidak ada ancaman ditemukan",
    "Telemetry refreshed": "Telemetri disegarkan",
    "Sampling window re-read from the local cache.": "Jendela sampel dibaca ulang dari cache lokal.",
    "freshclam · checking feed…": "freshclam · memeriksa umpan…",
    "Database update started": "Pembaruan basis data dimulai",
    "Checking main.cvd, daily.cvd and local YARA rules.": "Memeriksa main.cvd, daily.cvd, dan aturan YARA lokal.",
    "just now": "baru saja",
    "Signatures updated": "Signatur diperbarui",
    "128 new definitions imported. Engine is healthy.": "128 definisi baru diimpor. Mesin sehat.",
    "Network sweep complete": "Pemindaian jaringan selesai",
    "12 sockets mapped to local processes. No new blacklist matches.": "12 soket dipetakan ke proses lokal. Tidak ada kecocokan daftar hitam baru.",
    "File restored": "File dipulihkan",
    "File deleted permanently": "File dihapus permanen",
    "{file} · returned to origin after verification.": "{file} · dikembalikan ke asal setelah verifikasi.",
    "{file} · overwritten and removed from the vault.": "{file} · ditimpa dan dihapus dari brankas.",
    "Vault summary": "Ringkasan brankas",
    "7 items total · 4 shown in this preview · encrypted at rest.": "Total 7 item · 4 ditampilkan di pratinjau ini · terenkripsi saat disimpan.",
    "{count} files": "{count} file",
    "{axis} · {value} files · {flag} flagged": "{axis} · {value} file · {flag} ditandai",
    "Deploy / Android": "Distribusi / Android",
    "Put the perimeter<br>in your pocket.": "Bawa perimeter<br>ke saku Anda.",
    "A companion security console for Android. The dashboard ships inside the app; release data and updates come from GitHub.": "Konsol keamanan pendamping untuk Android. Dasbor dikemas di dalam aplikasi; data rilis dan pembaruan berasal dari GitHub.",
    "Download APK": "Unduh APK",
    "Get APK": "Dapatkan APK",
    "Companion app": "Aplikasi pendamping",
    "Dashboard bundled in APK; telemetry remains simulated.": "Dasbor dibundel dalam APK; telemetri tetap disimulasikan.",
    "Android companion — telemetry is simulated. Desktop agent required for live data.": "Pendamping Android — telemetri disimulasikan. Agen desktop diperlukan untuk data langsung.",
    "Embedded dashboard · YARA / PE reference": "Dasbor tertanam · referensi YARA / PE",
    "GitHub Releases API · signed APK": "API GitHub Releases · APK bertanda tangan",
    "External links · download manager": "Tautan eksternal · manajer unduhan",
    "Storage": "Penyimpanan",
    "Local assets · offline shell": "Aset lokal · shell offline",
    "Quarantine vault · process kill · network block": "Brankas karantina · matikan proses · blokir jaringan",
    "127.0.0.1 · token-authenticated HTTP": "127.0.0.1 · HTTP dengan autentikasi token",
    "MON": "SEN",
    "TUE": "SEL",
    "WED": "RAB",
    "THU": "KAM",
    "FRI": "JUM",
    "SAT": "SAB",
    "SUN": "MIN"
  };

  let lang = localStorage.getItem(STORAGE_KEY) === "id" ? "id" : "en";
  const textOriginals = new WeakMap();
  const attrOriginals = new WeakMap();
  const skipSelector = "[data-no-i18n], script, style, svg, .sprite";
  let translating = false;

  function t(key, vars = {}) {
    const template = lang === "id" ? (translations[key] || key) : key;
    return String(template).replace(/\{(\w+)\}/g, (_, name) => vars[name] != null ? String(vars[name]) : `{${name}}`);
  }

  function withWhitespace(original, value) {
    const lead = original.match(/^\s*/)[0];
    const trail = original.match(/\s*$/)[0];
    return `${lead}${value}${trail}`;
  }

  function translateTextNode(node) {
    const parent = node.parentElement;
    if (!parent || parent.closest(skipSelector)) return;
    const current = node.nodeValue;
    const key = current.trim();
    if (!key) return;

    if (lang === "en") {
      if (textOriginals.has(node)) {
        const original = textOriginals.get(node);
        if (original !== current) node.nodeValue = original;
      }
      return;
    }

    const translated = translations[key];
    if (!translated) return;
    if (!textOriginals.has(node) || textOriginals.get(node).trim() !== key) {
      textOriginals.set(node, current);
    }
    if (current === translated) return;
    node.nodeValue = withWhitespace(current, translated);
  }

  function translateAttribute(element, attr) {
    if (!element || element.closest(skipSelector)) return;
    const current = element.getAttribute(attr);
    if (!current) return;
    const key = current.trim();
    if (!key) return;

    let originals = attrOriginals.get(element);
    if (!originals) {
      originals = {};
      attrOriginals.set(element, originals);
    }

    if (lang === "en") {
      if (originals[attr] != null) element.setAttribute(attr, originals[attr]);
      return;
    }

    const translated = translations[key];
    if (!translated) return;
    if (originals[attr] == null || originals[attr].trim() !== key) originals[attr] = current;
    if (current === translated) return;
    element.setAttribute(attr, withWhitespace(current, translated));
  }

  function translateAttributes(root) {
    const elements = root.querySelectorAll ? root.querySelectorAll("[aria-label], [title], [placeholder], [alt]") : [];
    elements.forEach((element) => {
      ["aria-label", "title", "placeholder", "alt"].forEach((attr) => translateAttribute(element, attr));
    });
  }

  function translateDom(root = document) {
    translating = true;
    try {
      if (root.nodeType === Node.TEXT_NODE) {
        translateTextNode(root);
      } else {
        const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        while (walker.nextNode()) translateTextNode(walker.currentNode);
        translateAttributes(root);
      }
    } finally {
      translating = false;
    }
  }

  function updateSwitcher() {
    document.querySelectorAll("[data-lang]").forEach((button) => {
      const active = button.dataset.lang === lang;
      button.classList.toggle("is-active", active);
      button.setAttribute("aria-pressed", String(active));
    });
  }

  function setLanguage(next, persist = true) {
    lang = next === "id" ? "id" : "en";
    document.documentElement.lang = lang;
    if (persist) localStorage.setItem(STORAGE_KEY, lang);
    document.title = t("An AV — Security Operations");
    translateDom(document);
    updateSwitcher();
    window.dispatchEvent(new CustomEvent("anav:language", { detail: { lang } }));
  }

  const observer = new MutationObserver((mutations) => {
    if (translating || lang !== "id") return;
    mutations.forEach((mutation) => {
      if (mutation.type === "characterData") {
        translateTextNode(mutation.target);
        return;
      }
      mutation.addedNodes.forEach((node) => {
        if (node.nodeType === Node.TEXT_NODE) translateTextNode(node);
        else if (node.nodeType === Node.ELEMENT_NODE) translateDom(node);
      });
    });
  });

  observer.observe(document.documentElement, { subtree: true, childList: true, characterData: true });

  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-lang]");
    if (!button) return;
    setLanguage(button.dataset.lang);
  });

  window.AnAVi18n = {
    t,
    setLanguage,
    translateDom,
    get lang() { return lang; },
  };

  setLanguage(lang, false);
})();
