# An AV AI Sentinel

Lapisan **AI anti-serangan** untuk telemetri web, autentikasi, dan berkas.
Modul ini melengkapi shield endpoint An AV (signature, YARA, ransomware,
network monitor) dengan analisis perilaku: mengenali **pola serangan** —
SQLi, XSS, path traversal, brute force, DDoS, beacon C2, eksfiltrasi,
ransomware — menjelaskan alasannya, lalu merespons otomatis.

An AV yang ada memeriksa **berkas** di mesin. Sentinel memeriksa **trafik** yang
masuk ke layanan Anda, sehingga keduanya menutup dua sisi serangan yang berbeda.

> Seluruh data contoh berasal dari simulator bawaan atau log yang Anda tempel
> sendiri. Alamat penyerang memakai rentang dokumentasi RFC 5737
> (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

![Dashboard AI Sentinel](../docs/screenshots/ai-sentinel.png)

---

## Menjalankan

| Cara | Perintah | Catatan |
|---|---|---|
| Modul Python | `python -m sentinel --port 8770` | dari source, butuh `requirements-sentinel.txt` |
| Entry point An AV | `python main.py --sentinel` | mode yang sama, memakai `config.py` |
| Windows EXE | `AnAV-Sentinel.exe` | dipasang installer 1.0.10, shortcut Start Menu |
| Android | tab **Sentinel** di aplikasi 1.1.1 | penampil; mesin tetap di server |

```bash
pip install -r requirements-sentinel.txt
python -m sentinel --port 8770          # http://127.0.0.1:8770
python -m sentinel --host 0.0.0.0 --port 8770   # akses dari mesin lain
```

Port default **8770** dipilih agar tidak bentrok dengan bridge VB6 (8765).
EXE dikemas dengan PyInstaller (`sentinel_app.py`, `--collect-all sentinel`
agar dashboard ikut terbawa) dan berjalan sebagai console app supaya log
terlihat.

Aplikasi Android hanya membaca API-nya. Karena `usesCleartextTraffic` dimatikan,
pakai HTTPS untuk host LAN; HTTP polos hanya diizinkan untuk `10.0.2.2`,
`127.0.0.1`, dan `localhost`.

## Dashboard

Dashboard adalah satu halaman dengan lima bagian, tanpa build step dan tanpa
CDN — asetnya dilayani dari `sentinel/web/`.

| Bagian | Isi |
|---|---|
| Ringkasan | status perlindungan, 4 KPI, grafik event/ancaman 30 menit, penyerang teratas, deteksi terbaru, sebaran verdict, bobot model |
| Deteksi | tabel yang bisa disaring severity dan dicari; klik baris membuka panel analisis |
| Blokir | daftar IP aktif, blokir manual, jejak audit, ekspor nginx/daftar IP |
| Aturan & MITRE | 17 aturan dengan severity + matriks teknik ATT&CK yang teramati |
| Uji & setelan | ingest log, simulasi serangan, ambang blokir/alert |

Detail deteksi menampilkan skor risiko/model/aturan, narasi AI, rekomendasi
tindakan, aturan yang cocok beserta teknik MITRE, kontribusi tiap fitur, dan
tombol blokir / konfirmasi / false positive.

Hal-hal yang membuatnya nyaman dipakai harian:

- **Tema gelap dan terang**, tersimpan di `localStorage`.
- **Pembaruan otomatis 4 detik** dengan tombol Live untuk menjeda; polling
  berhenti saat tab tidak aktif.
- **Pintasan papan tombol**: `g`+`1`–`5` pindah bagian, `/` cari, `j`/`k`
  navigasi baris, `Enter` buka detail, `b` blokir, `c` konfirmasi,
  `x` false positive, `r` muat ulang, `t` tema, `?` daftar pintasan.
- **Responsif sampai 360 px**; di layar sempit navigasi menjadi bar bawah
  (dipakai juga oleh WebView Android).
- Empty state dan toast berbahasa Indonesia, fokus keyboard terlihat, dan
  animasi dimatikan bila `prefers-reduced-motion` aktif.

## Akselerator Rust

`sentinel-core/` berisi modul PyO3 bernama `anav_core` yang menangani dua
pekerjaan mekanis di jalur panas: memecah baris log menjadi field terstruktur
dan menghitung entropi payload. Python tetap memegang aturan, model, API, dan
seluruh keputusan.

```bash
pip install maturin
maturin build --release --manifest-path sentinel-core/Cargo.toml --out dist-wheels
pip install dist-wheels/*.whl
python -c "import anav_core; print(anav_core.__version__)"
```

Tanpa modul itu semuanya tetap berjalan: `sentinel/ingest.py` dan
`features.py` memakai `try: import anav_core` lalu jatuh ke implementasi
Python. Pada 4.800 baris log campuran, parser Rust ±3,8× lebih cepat
(12 ms vs 48 ms). `tests/test_rust_parity.py` memastikan kedua jalur
menghasilkan event yang identik, dan CI Windows membangun modul sebelum
mengemas `AnAV-Sentinel.exe`.

## Cara AI memutuskan

```
risiko = clamp(0.40 × P(model) + 0.45 × skor_aturan + 0.15 × skor_anomali)
```

- **P(model)** — regresi logistik 12 fitur perilaku (laju permintaan, rasio
  error, keragaman path, entropi payload, indikator payload berbahaya, ukuran
  payload, User-Agent baru, jam tidak wajar, target sensitif, volume keluar,
  risiko metode HTTP, reputasi IP). Dilatih saat start dari 3.000 sampel
  sintetis, lalu **belajar online** setiap ada umpan balik analis.
- **skor_aturan** — gabungan probabilistik-OR bobot 17 aturan
  (`1 − Π(1 − w)`), sehingga beberapa sinyal sedang bisa menumpuk.
- **skor_anomali** — rata-rata z-score tertinggi dari baseline EWMA per IP.

Guardrail: aturan `critical` memberi lantai risiko 0.93, `high` 0.78,
`medium` 0.58; dua aturan kuat sekaligus menaikkan lantai ke 0.85. Tanpa
guardrail, model yang belum terkalibrasi bisa menenggelamkan bukti pasti.

Setiap deteksi menyimpan penjelasan: kontribusi tiap fitur (`w × z`), bukti
aturan, narasi, dan rekomendasi tindakan.

## Aturan & MITRE ATT&CK

| ID | Deteksi | Severity | Teknik |
|---|---|---|---|
| WEB-001 | SQL Injection | critical | T1190 |
| WEB-002 | Cross-Site Scripting | medium | T1059.007 |
| WEB-003 | Path Traversal | high | T1083, T1005 |
| WEB-004 | Command Injection | critical | T1059 |
| WEB-005 | Log4Shell | critical | T1190 |
| WEB-006 | SSRF | high | T1190 |
| WEB-007 | Webshell Upload | critical | T1505.003 |
| END-001 | Privilege Escalation | high | T1068, T1548 |
| REC-001 | Port/path scanning | medium | T1595, T1046 |
| CRD-001 | Brute force autentikasi | high | T1110 |
| CRD-002 | Credential stuffing | critical | T1110.004 |
| DOS-001 | Flood / DDoS | high | T1498 |
| DOS-002 | Burst permintaan abnormal | high | T1498 |
| C2-001 | Beacon C2 berkala | high | T1071, T1571 |
| EXF-001 | Eksfiltrasi data | critical | T1041, T1567 |
| RAN-001 | Pola ransomware | critical | T1486, T1490 |
| PRO-001 | Akses berkas/endpoint sensitif | high | T1552.001, T1083 |

## API

| Metode | Path | Fungsi |
|---|---|---|
| `GET` | `/` | Dashboard |
| `GET` | `/api/overview` | Statistik, timeline, status model & perlindungan |
| `GET` | `/api/detections?limit&min_risk` | Deteksi + penjelasan |
| `GET` | `/api/events?limit` | Event mentah |
| `POST` | `/api/ingest` | Kirim log mentah atau objek event |
| `POST` | `/api/feedback` | `confirmed` / `false_positive` → model belajar |
| `POST` | `/api/block`, `/api/unblock` | Kendali blokir manual |
| `GET` | `/api/blocklist.txt?format=nginx\|plain` | Daftar blokir untuk firewall |
| `POST` | `/api/simulate`, `/api/simulate/stop` | Kendali kampanye serangan |
| `POST` | `/api/config` | Ambang dan mode blokir |
| `GET` | `/api/report` | Laporan insiden Markdown |
| `GET` | `/api/mitre`, `/api/rules` | Cakupan ATT&CK dan katalog aturan |

Menilai log nyata:

```bash
curl -s localhost:8770/api/ingest -H 'Content-Type: application/json' -d '{
  "lines": "203.0.113.9 - - [12/May/2026:10:22:31 +0000] \"GET /.env HTTP/1.1\" 200 512 \"-\" \"curl/8.4\""
}'
```

Parser menerima format nginx/Apache combined, baris `sshd` (gagal login,
invalid user), `sudo`, dan JSON per baris.

## Penegakan blokir

Sentinel memutuskan siapa yang diblokir; penegakan ada di infrastruktur Anda.
Ekspor daftar siap pakai:

```bash
curl -s localhost:8770/api/blocklist.txt > /etc/nginx/sentinel_deny.conf
# isi: deny 198.51.100.201;
nginx -s reload
```

Untuk firewall host, gunakan `?format=plain` (satu IP per baris) dan masukkan
ke `ipset`/`nftables` sesuai kebijakan Anda.

## Konfigurasi

| Variabel | Default | Arti |
|---|---|---|
| `SENTINEL_AUTO_BLOCK` | `true` | Blokir otomatis saat risiko ≥ ambang |
| `SENTINEL_BLOCK_THRESHOLD` | `0.85` | Ambang blokir |
| `SENTINEL_ALERT_THRESHOLD` | `0.55` | Ambang alert/deteksi |
| `SENTINEL_BLOCK_MINUTES` | `15` | Durasi blokir otomatis |
| `SENTINEL_LEARNING_RATE` | `0.05` | Laju belajar umpan balik |
| `SENTINEL_SIMULATOR` | `true` | Simulator trafik untuk demo/uji |
| `SENTINEL_DB` | `%LOCALAPPDATA%\AnAV\sentinel.db` | Lokasi SQLite (Linux/macOS: `~/.local/share/anav/`) |
| `SENTINEL_DATA_DIR` | — | Folder state alternatif bila `SENTINEL_DB` tidak diset |

## Tes

```bash
python -m pytest tests -q                      # semua
python -m pytest tests -q -k "not rust"        # tanpa toolchain Rust
```

98 tes: deteksi SQLi/brute force/eksfiltrasi/ransomware, **nol alarm palsu**
pada trafik normal, guardrail aturan, pembelajaran online, baseline anomali,
parser log, seluruh endpoint API, kontrak dashboard (bagian wajib, aset,
header cache), dan paritas parser Rust vs Python.

## Jika `AnAV-Sentinel.exe` gagal start

Versi 1.0.8 menyimpan SQLite di `data/sentinel.db` relatif terhadap working
directory. Karena installer memasang ke `C:\Program Files\An AV` dan shortcut
Start Menu memakai folder itu sebagai working directory, `os.makedirs("data")`
gagal untuk user biasa dan proses mati sebelum melayani HTTP. Sejak 1.0.9
state disimpan di `%LOCALAPPDATA%\AnAV\sentinel.db`, dan `Store` tetap hidup
dengan database cadangan di folder temp bila path utama tidak bisa ditulis.

Langkah diagnosa:

```bat
rem jalankan dari cmd agar pesan error tidak hilang bersama jendela
"C:\Program Files\An AV\AnAV-Sentinel.exe" --port 8770
```

| Gejala | Penyebab | Tindakan |
|---|---|---|
| `Error loading ASGI app. Could not import module "sentinel.main"` | EXE 1.0.9 dan sebelumnya tidak membundel paket `sentinel` | perbarui ke 1.0.10 |
| `PermissionError: [Errno 13] ... 'data'` | versi lama, folder read-only | perbarui ke 1.0.10 atau set `SENTINEL_DB=%LOCALAPPDATA%\AnAV\sentinel.db` |
| `error while attempting to bind on address` | port 8770 dipakai proses lain | tutup instance sebelumnya atau `--port 8771` |
| Jendela langsung menutup tanpa pesan | crash saat start | jalankan dari `cmd`; sejak 1.0.9 pesan fatal berhenti dan menunggu Enter |
| Windows SmartScreen / antivirus memblokir | EXE belum ditandatangani | More info → Run anyway, atau pakai installer bertanda tangan |

## Batasan

- Model dilatih dari data sintetis; akurasi holdout ±85% dan perlu dikalibrasi
  dengan log produksi Anda lewat umpan balik analis.
- Bukan IPS kernel. Ia menganalisis telemetri dan mengelola daftar blokir;
  penegakan tetap di reverse proxy/firewall.
- Deteksi berbasis pola dapat dikalahkan obfuscation. Pakai bersama WAF, EDR,
  dan review manusia.
- Simulator hanya menguji pipeline, bukan ketahanan sistem nyata.
