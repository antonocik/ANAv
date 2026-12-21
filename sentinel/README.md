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
| Windows EXE | `AnAV-Sentinel.exe` | dipasang installer 1.0.8, shortcut Start Menu |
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
| `SENTINEL_DB` | `data/sentinel.db` | Lokasi SQLite |

## Tes

```bash
python -m pytest tests/test_sentinel_engine.py tests/test_sentinel_api.py \
                 tests/test_sentinel_enforcement.py -q
```

31 tes: deteksi SQLi/brute force/eksfiltrasi/ransomware, **nol alarm palsu**
pada trafik normal, guardrail aturan, pembelajaran online, baseline anomali,
parser log, dan seluruh endpoint API.

## Batasan

- Model dilatih dari data sintetis; akurasi holdout ±85% dan perlu dikalibrasi
  dengan log produksi Anda lewat umpan balik analis.
- Bukan IPS kernel. Ia menganalisis telemetri dan mengelola daftar blokir;
  penegakan tetap di reverse proxy/firewall.
- Deteksi berbasis pola dapat dikalahkan obfuscation. Pakai bersama WAF, EDR,
  dan review manusia.
- Simulator hanya menguji pipeline, bukan ketahanan sistem nyata.
