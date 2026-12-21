# An AV

Aplikasi antivirus desktop modular dengan pertahanan berlapis (*defense-in-depth*)
untuk Windows, dengan fallback penuh untuk Linux dan macOS. Dibangun dengan
Python 3.11+, CustomTkinter, SQLite, YARA, pefile, watchdog, psutil, dan
VirusTotal API v3.

> **Dashboard web:** [antonocik.github.io/ANAv](https://antonocik.github.io/ANAv/) — preview antarmuka, status rilis, dan unduhan terbaru.

> **Android APK:** [AnAV-1.1.0-android.apk](https://github.com/antonocik/ANAv/releases/download/v1.0.4/AnAV-1.1.0-android.apk) — dashboard companion untuk Android 7.0+.


---

## Apa yang baru di 1.0.10

- **`AnAV-Sentinel.exe` hasil build sekarang benar-benar jalan.** Build
  Windows memanggil `pyinstaller` lewat console script, sehingga direktori repo
  tidak ada di `sys.path` dan `--collect-all sentinel` dilewati dengan
  peringatan `not a package`. Akibatnya paket `sentinel` tidak ikut dibundel dan
  uvicorn gagal dengan `Error loading ASGI app. Could not import module
  "sentinel.main"`. Entry point kini mengimpor objek `app` secara langsung
  (PyInstaller menelusurinya lewat analisis statis), build menambahkan
  `--paths .` dan `--add-data "sentinel/web;sentinel/web"`, dan workflow
  menjalankan EXE hasil build lalu memeriksa `/api/health` serta dashboard
  sebelum installer dibuat.
- **Pesan kegagalan start dibedakan.** Exit code 3 (aplikasi gagal dimuat) tidak
  lagi disarankan "coba `--port` lain"; kasus itu menampilkan traceback impor.
- **Dashboard aman bila asetnya hilang.** `/static` hanya di-mount saat folder
  `sentinel/web` ada, dan `/` mengembalikan 503 dengan lokasi yang dicari
  alih-alih gagal saat impor.
- Versi aplikasi dan installer naik ke **1.0.10**.

## Apa yang baru di 1.0.9

- **Dashboard Sentinel didesain ulang.** Satu konsol dengan lima bagian
  (Ringkasan, Deteksi, Blokir, Aturan & MITRE, Uji & setelan), tema gelap dan
  terang, grafik trafik 30 menit dengan tooltip, panel analisis per deteksi
  (skor, narasi, MITRE, kontribusi fitur), toast, empty state, dan pintasan
  papan tombol. Tata letak responsif sampai 360 px sehingga nyaman dipakai di
  WebView Android.
- **Akselerator Rust untuk jalur ingest.** `sentinel-core/` (PyO3, modul
  `anav_core`) memecah baris log dan menghitung entropi payload; pada 4.800
  baris campuran hasilnya ±3,8× lebih cepat (12 ms vs 48 ms). Bila modul belum
  dibangun, Sentinel otomatis memakai jalur Python; paritas keduanya diuji.
- **Rilis lebih cepat terlihat.** Dashboard dan asetnya dikirim dengan
  `Cache-Control: no-cache` agar pembaruan UI tidak tertahan cache browser, dan
  `/api/simulate` kini mengirim katalog skenario supaya dashboard tidak
  menebak nama skenario.
- **Perbaikan `AnAV-Sentinel.exe` yang gagal start setelah dipasang.** Database
  dulu `data/sentinel.db` relatif; karena installer memasang ke
  `C:\Program Files\An AV` dan shortcut memakai folder itu sebagai working
  directory, pembuatan folder gagal untuk user biasa. State kini disimpan di
  `%LOCALAPPDATA%\AnAV`, dengan cadangan otomatis di folder temp bila path
  utama tidak bisa ditulis. Pesan gagal bind port juga lebih jelas dan jendela
  console tidak langsung menutup saat error.
- Versi aplikasi dan installer naik ke **1.0.9**.

## Apa yang baru di 1.0.8

- **AI Sentinel ikut dikirim sebagai `AnAV-Sentinel.exe`.** Installer 1.0.8
  memasang executable kedua (port 8770) dan shortcut Start Menu
  **An AV AI Sentinel**. Dari source: `python main.py --sentinel`.
- **Aplikasi Android 1.1.1 mendapat tab Sentinel.** Tab baru menghubungkan HP
  ke instance Sentinel (HTTPS) dan menampilkan status perlindungan, jumlah
  event/ancaman/blokir, akurasi model, penyerang teratas, dan deteksi terbaru.
- Tes AI Sentinel dijalankan di CI sebelum EXE dibangun, dan `pyflakes` kini
  juga memeriksa paket `sentinel`.

## Apa yang baru di 1.0.7

- Tangkapan layar desktop diperbarui untuk antarmuka 1.0.6.1, termasuk kartu
  Smadav pada halaman Database.
- Metadata versi aplikasi, installer, frontend VB6, dan situs diselaraskan
  untuk rilis 1.0.7.

## Apa yang baru di 1.0.6.1

- Integrasi **Smadav**: halaman Database mendeteksi instalasi Smadav,
  membaca metadata `Smadav.loov`, dan menampilkan jumlah definisi.
- Impor **hash list Smadav** (JSON/CSV/TXT) ke tabel signature SQLite dengan
  sumber `smadav`; tersedia lewat GUI, CLI, dan bridge VB6.
- `Smadav.loov` **tidak** dipakai sebagai daftar hash karena formatnya adalah
  database terenkripsi khusus engine Smadav. An AV menampilkan penjelasan ini
  di UI agar tidak menyesatkan.

## Apa yang baru di 1.0.6

- Memperbaiki crash saat startup GUI karena konstanta warna sidebar belum
  diimpor.
- Sidebar sekarang benar-benar responsif: ribbon dekoratif tidak lagi memaksa
  lebar melebihi panel, dan tombol Quick scan/Update app tidak terpotong.
- Diuji pada ukuran minimum 1080×680: footer proteksi, Quick scan, dan
  Update app tetap terlihat.

## Apa yang baru di 1.0.5

- Tombol **Update app** di sidebar, Dashboard, Settings, dan tray: cek rilis
  GitHub, unduh installer Windows, verifikasi SHA-256, lalu jalankan installer.
- Sidebar kini memakai navigation rail yang dapat di-scroll; kartu status
  proteksi dan tombol Quick scan/Update app tetap terlihat pada window kecil
  dan layar high-DPI.
- Workflow rilis Windows sekarang menghasilkan dan melampirkan
  `SHA256SUMS.txt` bersama `AnAV.exe` dan installer.

---

## Tangkapan Layar

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/dashboard.png" alt="Dashboard An AV dengan status Fully protected dan statistik ancaman">
      <br><sub><b>Dashboard</b> — status perlindungan, statistik, dan quick actions.</sub>
    </td>
    <td width="50%">
      <img src="docs/screenshots/scan.png" alt="Quick scan berjalan dengan progress bar dan daftar deteksi">
      <br><sub><b>Scanning</b> — quick, full, custom, dan boot scan dengan progress real-time.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/shields.png" alt="Halaman Protection Shields dengan tujuh modul pertahanan aktif">
      <br><sub><b>Protection Shields</b> — tujuh lapisan pertahanan dan statusnya.</sub>
    </td>
    <td width="50%">
      <img src="docs/screenshots/tools.png" alt="Security Tools dengan file shredder dan junk cleaner">
      <br><sub><b>Security Tools</b> — file shredder dan pembersih file sampah.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/database.png" alt="Halaman Database and Updates dengan signature lokal, ClamAV, dan Smadav">
      <br><sub><b>Database &amp; Updates</b> — signature lokal, YARA, dan ClamAV intelligence.</sub>
    </td>
    <td width="50%">
      <img src="docs/screenshots/settings.png" alt="Halaman Settings dengan VirusTotal dan scan engine">
      <br><sub><b>Settings</b> — VirusTotal, scan engine, update, dan pengecualian.</sub>
    </td>
  </tr>
</table>

---

## An AV untuk Android (native APK)

Versi Android adalah antivirus native, bukan WebView. Mesin hash SHA-256, heuristik file, analisis APK/DEX, signature
JSON/ClamAV, karantina AES-GCM, real-time guard, scan media/USB, scan terjadwal,
VirusTotal hash lookup, shredder, dan cleaner berjalan di dalam APK.

- Kode dan panduan build: [`android/README.md`](android/README.md)
- APK rilis: aset `AnAV-1.1.1-android.apk` pada halaman Releases
- Tab **Sentinel** (baru di 1.1.1): penampil untuk instance AI Sentinel di PC/LAN
- Pengujian aman: gunakan file EICAR, bukan malware nyata
- Batasan: Android tidak memberi akses registry, hosts, webcam, atau kill proses
  aplikasi lain; fitur yang tidak mungkin tidak ditampilkan sebagai tombol palsu

---

## AI Sentinel — lapisan AI anti-serangan (opsional)

Shield di atas memeriksa **berkas** di mesin. `sentinel/` menambahkan lapisan
yang memeriksa **trafik** yang masuk ke layanan Anda: server FastAPI dengan
dashboard yang menilai log web/autentikasi memakai tiga sinyal sekaligus —
model regresi logistik 12 fitur perilaku, 17 aturan serangan, dan baseline
anomali per IP — lalu merespons otomatis.

```bash
pip install -r requirements-sentinel.txt
python -m sentinel --port 8770     # http://127.0.0.1:8770
python main.py --sentinel          # jalur yang sama lewat entry point An AV
```

Di Windows, installer memasang `AnAV-Sentinel.exe` di folder yang sama dengan
`AnAV.exe`, dengan shortcut Start Menu tersendiri.

Yang bisa langsung dipakai:

- **Ingesti log nyata**: nginx/Apache combined, `sshd` gagal login, `sudo`,
  JSON per baris.
- **Deteksi + penjelasan**: setiap temuan menyertakan kontribusi tiap fitur,
  bukti aturan, narasi, rekomendasi tindakan, dan teknik MITRE ATT&CK.
- **Belajar dari analis**: tombol *Konfirmasi ancaman* / *Tandai false positive*
  melatih ulang model secara online.
- **Respons otomatis**: blokir IP di atas ambang dengan audit trail dan
  kedaluwarsa; `GET /api/blocklist.txt` menghasilkan `deny <ip>;` siap dimuat
  ke nginx, atau daftar IP mentah untuk `ipset`/`nftables`.
- **Simulator 9 skenario** untuk menguji pipeline tanpa menyerang sistem nyata.

Detail arsitektur, tabel aturan, API, dan batasan ada di
[`sentinel/README.md`](sentinel/README.md).

---

## 1. Fitur

| Modul | Kemampuan |
|---|---|
| Dashboard & System Tray | Status real-time, statistik ancaman, toggle semua shield, toast notification, minimize ke tray |
| Scanning Engine | Quick, Full, Custom, dan Boot (logon-time) scan; multi-thread; progress, ETA, pause/resume/stop |
| Deteksi multi-layer | SHA-256/MD5/SHA1 signature, YARA, heuristik nama file, ekstensi ganda, mismatch ekstensi/isi, entropi, analisis PE (import berbahaya, section W+X, packer, entry point), pola script, LNK, autorun |
| Database & Updates | Halaman khusus untuk update signature JSON, YARA, dan database ClamAV; status engine, sumber signature, ukuran DB, dan pemeliharaan SQLite |
| Application Update | Tombol **Update app** di sidebar, Settings, dan tray; cek GitHub Releases, bandingkan versi, unduh installer Windows, verifikasi SHA-256 dari `SHA256SUMS.txt`, lalu jalankan installer |
| ClamAV Intelligence | Dukungan `freshclam`/`clamscan` bila terpasang, atau unduh `main.cvd`/`daily.cvd` resmi via HTTPS lalu impor hash MD5/SHA1 ke SQLite; impor CVD/CLD lokal dan purge hash |
| Smadav Integration | Deteksi instalasi Smadav, baca metadata `Smadav.loov` (jumlah definisi/nama), impor hash list Smadav JSON/CSV/TXT ke SQLite dengan sumber `smadav`, plus status lewat GUI/CLI/bridge |
| UI baru + ikon | Tema aqua-glass terang, efek air animasi, sidebar rail, hero status perlindungan, kartu statistik, ikon aplikasi PNG/ICO untuk window, tray, EXE, dan installer |
| Real-time & Download Guard | watchdog pada Downloads, Desktop, Documents, Temp, Startup, dan folder kustom |
| Quarantine | Container terenkripsi (XOR keystream + HMAC-SHA256), restore terverifikasi, hapus permanen |
| VirusTotal | Hash lookup API v3, cache SQLite, rate limiting, upload opsional (opt-in) |
| USB Guard | Deteksi removable drive, pop-up scan, blokir `autorun.inf` dan shortcut berbahaya |
| Ransomware Shield | Canary file tersembunyi, deteksi burst, identifikasi proses via open handles, `process.kill()` |
| Persistence Guard | Registry Run/RunOnce (HKCU/HKLM), Startup folder, dialog Allow/Block |
| Hosts Shield | Deteksi DNS hijack domain perbankan/keamanan, restore baseline, accept current |
| Privacy Guard | Consent store webcam/mikrofon di Windows, `/dev/video*` dan `/dev/snd` di Linux |
| Network Monitor | `psutil.net_connections`, pemetaan PID, blacklist IP/CIDR, kill process |
| Scheduler | Scan harian/mingguan/bulanan, update signature berkala, UI manajemen jadwal |
| Tools | File shredder multi-pass, pembersih Temp/cache sistem |
| AI Sentinel | Lapisan AI anti-serangan untuk trafik: model logistik 12 fitur + baseline anomali per-IP, 17 aturan (SQLi, XSS, traversal, brute force, DDoS, beacon C2, eksfiltrasi, ransomware), pemetaan MITRE ATT&CK, auto-block, dan ekspor daftar blokir untuk nginx/firewall |
| Whitelist | Hash atau path yang dikecualikan dari deteksi |

---

## 2. Struktur Proyek

```text
ANAv/
├── main.py                  # Entry point: GUI, CLI headless, tray, boot scan
├── bridge_server.py         # HTTP bridge lokal untuk front-end VB6
├── requirements.txt
├── requirements-sentinel.txt  # Dependensi opsional AI Sentinel (FastAPI/uvicorn)
├── config.py                # Path, konstanta, default config, helper platform
├── README.md
├── core/
│   ├── scanner.py           # Quick/Full/Custom scan, thread pool, pause/stop, boot scan
│   ├── detector.py          # Hash, YARA, heuristik, PE inspection
│   ├── cloud_lookup.py      # VirusTotal API v3 + cache + rate limit
│   ├── realtime.py          # watchdog real-time + download guard
│   ├── usb_guard.py         # Deteksi & scan removable drive
│   ├── ransomware_shield.py # Canary files & behavior blocker
│   ├── persistence_guard.py # Registry/Startup + Hosts shield
│   ├── privacy_guard.py     # Webcam/microphone monitor
│   ├── network_monitor.py   # Koneksi jaringan + blacklist
│   ├── scheduler.py         # Penjadwalan scan & update
│   ├── tools.py             # Shredder & junk cleaner
│   ├── quarantine.py        # Enkripsi, restore, delete
│   ├── smadav.py            # Metadata .loov & impor hash list Smadav
│   ├── updater.py           # Update signature/YARA dari file atau URL
│   └── app_update.py        # Cek release GitHub + unduh installer terverifikasi
├── database/
│   └── db_manager.py        # SQLite: signature, cache, log, karantina, jadwal, whitelist
├── ui/
│   ├── app_window.py        # Window utama, sidebar rail, tray, alert routing, ikon
│   ├── views.py             # Dashboard, Scan, Quarantine, Shields, Network, Database, Tools, Logs, Settings
│   └── components.py        # Kartu kaca, tabel, toggle, progress bar air, tema aqua-glass
├── assets/
│   ├── anav.png             # Ikon aplikasi 512x512
│   └── anav.ico             # Ikon Windows multi-resolusi
├── installer/
│   ├── AnAV.iss             # Inno Setup: installer EXE Windows
│   ├── version_info.txt     # Metadata publisher/company/versi untuk AnAV.exe
│   └── sign-windows.ps1     # Authenticode signing EXE + installer (opsional)
├── data/
│   ├── signatures.json      # Signature awal (termasuk EICAR)
│   ├── ip_blacklist.txt     # Contoh blacklist IP/CIDR
│   └── rules.yar            # Aturan YARA
├── sentinel_app.py          # Entry point AnAV-Sentinel.exe (PyInstaller)
├── sentinel/                # AI Sentinel: deteksi & respons serangan trafik
│   ├── main.py              # REST API + dashboard (FastAPI)
│   ├── engine/              # Fitur, aturan, model logistik, anomali, MITRE, responder
│   ├── ingest.py            # Parser log nginx/sshd/sudo/JSON (Rust, fallback Python)
│   ├── simulator.py         # Kampanye serangan sintetis
│   ├── store.py             # Buffer, agregasi, persistensi SQLite
│   └── web/                 # Dashboard (HTML/CSS/JS, tanpa CDN)
├── sentinel-core/           # Akselerator Rust (PyO3): parser log + entropi
│   └── src/lib.rs           # Modul anav_core untuk sentinel/ingest.py
├── vb6_frontend/            # Klien native VB6 (opsional)
└── tests/
    ├── test_core.py         # 44 tes fungsional
    ├── test_sentinel_engine.py
    ├── test_sentinel_api.py
    ├── test_sentinel_enforcement.py
    ├── test_dashboard_ui.py     # Kontrak dashboard: bagian, aset, cache, API
    └── test_rust_parity.py      # Rust vs Python (dilewati tanpa anav_core)
```

Catatan: `core/updater.py` menangani update signature/YARA, sedangkan
`core/app_update.py` menangani update aplikasi (release GitHub dan installer).
Keduanya dipisahkan agar logika update tidak tercampur ke UI atau database.

---

## 3. Instalasi

### Prasyarat
- Python **3.11+**
- Windows 10/11, Linux (X11/Wayland dengan XWayland), atau macOS
- Disarankan menjalankan sebagai **Administrator** di Windows untuk fitur
  registry HKLM, restore hosts, dan detail jaringan.

### Langkah

```bash
cd ANAv
python -m venv .venv

# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt

# Opsional: lapisan AI anti-serangan (FastAPI + dashboard)
pip install -r requirements-sentinel.txt
```

Linux juga membutuhkan Tk dan (untuk tray) `python-xlib`:

```bash
sudo apt update && sudo apt install -y python3-tk
# python-xlib sudah ada di requirements.txt
```

macOS: `brew install python-tk` bila Tk belum tersedia. Backend tray macOS
menggunakan `pyobjc` (sudah ada di requirements untuk platform Darwin).

### Menjalankan

```bash
# GUI
python main.py

# Mulai tersembunyi di tray
python main.py --minimized

# Scan headless (tanpa GUI)
python main.py --cli --scan quick
python main.py --cli --scan full --quiet
python main.py --cli --scan custom --paths "C:\Users\Saya\Downloads" /home/saya/tmp

# Update signature + YARA dari sumber bawaan
python main.py --update
# Update database ClamAV (freshclam bila ada, atau unduh CVD resmi)
python main.py --update-clamav
# Update signature dari file/URL tertentu
python main.py --update --source "https://contoh.com/signatures.json"

# Scan saat logon (dijalankan oleh entri startup)
python main.py --boot-scan
```

Exit code mode CLI: `0` bersih, `1` ada ancaman, `2` tidak ada path / argumen salah.

---

## 4. Konfigurasi VirusTotal

1. Buat akun di <https://www.virustotal.com/> dan ambil API key dari profil.
2. Buka aplikasi → **Settings** → **VirusTotal integration**.
3. Tempel API key, aktifkan **Enable cloud lookups**, klik **Save key**.
4. Klik **Test** (menggunakan hash EICAR, aman dan tidak mengunggah file).

Alternatif manual pada `config.json`:

```json
{
  "cloud": {
    "virustotal_enabled": true,
    "virustotal_api_key": "ISI_API_KEY_ANDA",
    "requests_per_minute": 4,
    "cache_ttl_days": 7,
    "vt_upload_unknown": false
  }
}
```

Catatan privasi:
- Lookup hanya mengirim **hash SHA-256**, bukan isi file.
- Upload file hanya terjadi jika `vt_upload_unknown` diaktifkan **dan** file sudah
  diklasifikasikan mencurigakan secara lokal. Default: mati.
- Rate limit default 4 permintaan/menit (sesuai free tier). Respons 429 akan
  memblokir request selama 60 detik.
- Hasil disimpan di SQLite (`vt_cache`) selama 7 hari.
- Update signature/YARA dari URL mewajibkan HTTPS; HTTP hanya diizinkan untuk
  loopback (`127.0.0.1`, `::1`, `localhost`) saat pengujian lokal.

---

## 5. Lokasi Data

| Platform | Folder data |
|---|---|
| Windows | `%APPDATA%\AnAV\` |
| ClamAV | `%APPDATA%\AnAV\clamav\` (CVD/CLD dan hash lokal) |
| Linux | `~/.local/share/an_av/` |
| macOS | `~/Library/Application Support/AnAV/` |

Isi:
- `config.json` — pengaturan pengguna
- `antivirus.db` — signature, cache VT, log deteksi, karantina, jadwal, whitelist
- `quarantine/` — container terenkripsi (`.qtn`)
- `logs/antivirus.log` — log rotasi 5 MB × 3
- `rules.yar` — salinan aturan YARA terbaru (jika pernah update)
- `hosts.baseline` — baseline hosts file

Bila home directory tidak writable, aplikasi otomatis memakai
`<temp>/AnAV`.

---

## 6. Arsitektur Deteksi

Urutan pemeriksaan setiap file:

1. **Exclusion & whitelist** — path/hash tepercaya langsung `clean`.
2. **Batas ukuran** — default 256 MB (dapat diubah).
3. **Hash SHA-256 + MD5** — satu kali baca, chunk 1 MB.
4. **Signature DB** — exact match → `malicious`, skor 100.
5. **YARA** — aturan `data/rules.yar` atau versi terbaru di folder data.
6. **Heuristik**:
   - ekstensi ganda (`.pdf.exe`), trailing space, karakter RTL override
   - nama ransom note, filename acak, `autorun.inf`
   - executable di folder Temp/Startup, atribut hidden
   - mismatch ekstensi vs magic bytes (MZ/ELF di dalam `.jpg`/`.pdf`)
   - entropi tinggi (≥ 7.2 / 7.6)
   - analisis PE: import berbahaya, kombinasi injeksi proses, section W+X,
     packer (`UPX0`, `.aspack`, dll.), entry point di section terakhir,
     import sangat sedikit, digital signature (mengurangi skor)
   - pola script: PowerShell encoded, `FromBase64String`, `IEX`,
     `mshta http`, `certutil -urlcache`, `vssadmin delete shadows`,
     `bcdedit recoveryenabled no`, dsb.
   - shortcut `.lnk` dan `autorun.inf`
7. **Verdict**: `suspicious` ≥ 40, `malicious` ≥ 70 (dapat dikonfigurasi).
8. **Cloud (opsional)** — hanya untuk hasil non-clean tanpa signature lokal.
   VT ≥ 3 engine → `malicious`.

Semua hasil ancaman dicatat ke `detections`; file `malicious` otomatis
dikarantina bila `scan.auto_quarantine` aktif.

---

## 7. Panduan Pengujian Aman per Modul

Gunakan **EICAR** (`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`).
File ini tidak berbahaya dan merupakan standar industri untuk menguji antivirus.

### 7.1 Signature & scan
```bash
mkdir -p /tmp/av-test
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/av-test/eicar.com
python main.py --cli --scan custom --paths /tmp/av-test
```
Harapan: `EICAR-Test-File`, verdict `malicious`, exit code `1`, file hilang dari
folder dan muncul di halaman **Quarantine**.

Windows PowerShell:
```powershell
'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' |
  Set-Content "$env:TEMP\eicar.com" -NoNewline -Encoding ascii
python main.py --cli --scan custom --paths "$env:TEMP"
```

### 7.2 Heuristik ekstensi ganda
```bash
printf 'MZ' > /tmp/av-test/invoice.pdf.exe
python main.py --cli --scan custom --paths /tmp/av-test
```
Harapan: `Heuristic.DoubleExtension` dengan skor tinggi.

### 7.3 YARA
Buat ulang file EICAR (file pada langkah 7.1 sudah dikarantina), lalu hapus
signature EICAR dari DB agar YARA yang mendeteksi:
```bash
python -c "from database.db_manager import DatabaseManager; db=DatabaseManager(); [db.delete_signature(h) for h in ('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f','44d88612fea8a8f36de82e1278abb02f')]; print('deleted')"
python main.py --cli --scan custom --paths /tmp/av-test
```
Harapan: alasan `YARA rule matched: EICAR_Test_File`.
Pulihkan dengan `python main.py --update`.

### 7.4 Real-time & browser download guard
1. Aktifkan **Real-time protection**.
2. Buat ulang `eicar.com` lalu salin ke folder Downloads.
3. Harapan: toast “Threat detected (download)”, file langsung dikarantina,
   entri muncul di **Logs**.

### 7.5 Quarantine restore/delete
Buka **Quarantine** → pilih entri → **Restore selected** (hash diverifikasi) →
file kembali. Ulangi dengan **Delete permanently** → container dihapus dan
tidak dapat dipulihkan.

### 7.6 VirusTotal
**Settings → VirusTotal** → isi API key → **Test**. Harapan: pesan “Connected”
dan jumlah engine yang menandai EICAR.

### 7.7 USB Guard
- Windows: colok flashdisk → pop-up “Removable drive detected” → **Yes**.
- Linux: mount drive ke `/media/...` atau `/run/media/...`.
- Uji blokir autorun: buat `autorun.inf` berisi `open=payload.exe` di root drive.
Harapan: file diblokir/dikarantina dan ringkasan scan muncul.

### 7.8 Ransomware canary
Buka **Shields → Anti-ransomware canaries → Simulate tamper**. Harapan: alert
kritis, canary dipulihkan otomatis, dan proses yang memegang handle canary
dihentikan (jika `kill_process` aktif). Aplikasi sendiri dikecualikan dari
pembunuhan proses agar pengujian aman.

### 7.9 Persistence Guard
Windows (Command Prompt):
```cmd
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v AVTest /t REG_SZ /d "notepad.exe" /f
```
Linux:
```bash
mkdir -p ~/.config/autostart
printf '[Desktop Entry]\nType=Application\nName=AVTest\nExec=/bin/true\n' > ~/.config/autostart/avtest.desktop
```
Harapan: dialog Allow/Block. **Block** menghapus nilai registry / memindahkan
file startup ke karantina.

### 7.10 Hosts Shield
Windows (PowerShell sebagai Admin):
```powershell
Add-Content C:\Windows\System32\drivers\etc\hosts "203.0.113.5 bca.co.id"
```
Linux:
```bash
echo "203.0.113.5 bca.co.id" | sudo tee -a /etc/hosts
```
Harapan: alert “Hosts file modified”, temuan DNS hijack, dan restore baseline
(jika berjalan sebagai Admin/root). Jika bukan Admin, muncul pesan halus bahwa
fitur membutuhkan hak akses.

### 7.11 Privacy Guard
- Windows: buka aplikasi Camera, lalu lihat **Shields → Camera & microphone**.
- Linux: akses kamera, mis. `ffmpeg -f v4l2 -i /dev/video0 -t 5 /tmp/test.mp4`.
Harapan: aplikasi muncul sebagai pengguna aktif; tombol **Trust selected**
menambahkan ke daftar tepercaya.

### 7.12 Network Monitor
Uji aman tanpa IP eksternal:
1. Tambahkan `127.0.0.1` ke `data/ip_blacklist.txt`.
2. Jalankan server lokal: `python -m http.server 8000`.
3. Buka `http://127.0.0.1:8000` lalu buka **Network** → **Refresh now**.
Harapan: koneksi ditandai `BLACKLISTED`, toast kritis, dan **Kill selected
process** tersedia.

### 7.13 Scheduler
**Settings → Scheduled scans** → isi nama, pilih Quick/Full, frekuensi, jam
`HH:MM`, lalu **Add**. Gunakan **Run now** untuk menguji segera. Jadwal default
“Daily quick scan 02:00” dibuat otomatis saat pertama kali scheduler aktif.
Scan berjalan di background meski window ditutup.

### 7.14 File Shredder
```bash
printf 'rahasia' > /tmp/av-test/secret.txt
```
**Tools → File shredder** → pilih file → 3 pass → **Shred permanently**.
Harapan: file hilang dan tidak dapat dipulihkan dari Recycle Bin/Trash.

### 7.15 Junk Cleaner
**Tools → Junk & temp cleaner → Scan for junk** → pilih kategori → **Clean
selected**. Hanya file lebih tua dari batas usia yang dihapus; file yang sedang
dipakai dilewati.

---

## 8. Referensi Konfigurasi Penting

| Key | Default | Keterangan |
|---|---|---|
| `scan.worker_threads` | 8 | Jumlah thread scanner |
| `scan.deep_scan` | true | Aktifkan heuristik/YARA/PE |
| `scan.max_file_size_mb` | 256 | File lebih besar dilewati |
| `scan.auto_quarantine` | true | Karantina otomatis file malicious |
| `scan.exclusions` | [] | Path/glob yang dilewati |
| `cloud.virustotal_enabled` | false | Aktifkan lookup VT |
| `cloud.requests_per_minute` | 4 | Rate limit VT |
| `realtime.watch_paths` | [] | Folder tambahan real-time |
| `realtime.debounce_seconds` | 1.5 | Jeda event per file |
| `usb.auto_scan` | true | Scan otomatis drive baru |
| `usb.block_autorun` | true | Blokir autorun.inf berbahaya |
| `ransomware.burst_threshold` | 3 | Jumlah event canary sebelum alert |
| `ransomware.burst_window_seconds` | 10 | Jendela deteksi burst |
| `ransomware.kill_process` | true | Matikan proses terindikasi |
| `persistence.auto_block_unknown` | false | Blokir otomatis tanpa dialog |
| `hosts.restore_on_change` | true | Restore hosts otomatis |
| `network.blacklist_file` | `data/ip_blacklist.txt` | Sumber blacklist |
| `scheduler.enabled` | true | Aktifkan scheduler |
| `scheduler.signature_update_enabled` | false | Update signature otomatis |
| `smadav.hash_list_url` | "" | URL hash list Smadav untuk update otomatis |
| `smadav.auto_update` | false | Ikutkan Smadav pada update terjadwal |
| `quarantine.encrypt` | true | Enkripsi container |
| `quarantine.keep_days` | 30 | Retensi karantina |

---

## 9. Keamanan & Batasan

- **Bukan driver kernel.** Malware dengan hak kernel/root dapat memblokir atau
  melewati monitoring user-space.
- **Canary heuristics** dapat menghasilkan false positive pada proses backup
  atau sinkronisasi yang menulis massal. Tinjau alert sebelum menghapus data.
- **File shredder** tidak menjamin penghapusan fisik pada SSD, SMR HDD, atau
  filesystem copy-on-write (Btrfs/ZFS/APFS) karena wear-leveling dan snapshot.
- **Quarantine** memakai XOR keystream SHA-256 + HMAC, bukan AES. Ini mencegah
  eksekusi tidak sengaja dan mendeteksi modifikasi, tetapi bukan perlindungan
  kriptografis tingkat militer. Kunci disimpan di `antivirus.db`; jika database
  dihapus, file karantina tidak dapat dipulihkan.
- **Hosts restore**, **HKLM registry**, dan **full network listing** membutuhkan
  Administrator/root. Aplikasi tetap berjalan tanpa hak tersebut dan menampilkan
  peringatan halus.
- **Logon scan** berjalan saat logon (RunOnce/autostart), bukan sebelum Windows
  boot. Untuk pre-boot scanning diperlukan driver/PE.
- **VirusTotal** mengirim hash ke pihak ketiga. Jangan aktifkan bila kebijakan
  privasi melarangnya.
- **USB Guard** memindai hingga `usb.max_files` file (default 5000) agar tidak
  memblokir UI terlalu lama.
- Aplikasi tidak memasang dirinya ke startup secara otomatis kecuali Anda
  menekan tombol **Schedule at next logon**.

---

## 10. Troubleshooting

| Gejala | Solusi |
|---|---|
| `ModuleNotFoundError: customtkinter` | `pip install -r requirements.txt` di venv yang benar |
| GUI gagal, `libtk8.6.so` tidak ditemukan (Linux) | `sudo apt install python3-tk` |
| Tray tidak muncul di Linux | Pastikan `python-xlib` terpasang dan desktop memiliki system tray |
| Tray macOS tidak muncul | pystray pada macOS membutuhkan main thread; tutup jendela akan menghentikan aplikasi bila tray tidak tersedia |
| `yara-python` gagal build | Gunakan Python 3.11/3.12 64-bit dengan wheel resmi, atau install build tools |
| Fitur registry/hosts ditolak | Jalankan **Run as Administrator** / `sudo` |
| Network hanya menampilkan proses sendiri | Jalankan sebagai Administrator/root |
| Scan terasa lambat | Turunkan `scan.worker_threads`, tambahkan exclusion, atau nonaktifkan deep scan sementara |
| Jendela Windows sering “Not Responding” | Versi 1.0.4 memindahkan start shield, scan, dan update ke worker thread. Jika masih terjadi, tutup aplikasi lain yang berat, lalu pastikan `ui.refresh_interval_ms` minimal 3000 dan `scan.worker_threads` tidak lebih dari jumlah core CPU |
| Aplikasi terasa berat saat idle | Nonaktifkan shield yang tidak dipakai (mis. Network atau Privacy) dari Dashboard; polling network minimal 8 detik dan privacy minimal 5 detik |
| False positive | Tambahkan file ke whitelist di **Settings → Whitelist** |

---

## 11. Menjalankan Tes Otomatis

```bash
pip install pytest
python -m pytest tests -q
```

Tes AI Sentinel ikut berjalan di perintah yang sama. Untuk hanya menjalankan
lapisan trafik:

```bash
python -m pytest tests/test_sentinel_engine.py tests/test_sentinel_api.py \
                 tests/test_sentinel_enforcement.py -q
```

Cakupan: signature/EICAR, heuristik ekstensi ganda, executable menyamar,
whitelist, YARA, quarantine round-trip + deteksi tamper, shredder, cleaner,
blacklist jaringan, logika scheduler, persistence snapshot, hosts hijack &
restore, canary deployment & trigger, USB autorun blocking, scan end-to-end,
updater lokal, serta parser metadata `.loov` dan impor hash list Smadav
(JSON/CSV/TXT).

Tes GUI (opsional, Linux headless):

```bash
sudo apt install xvfb
xvfb-run -a python - <<'PY'
import config
config.CONFIG.update({"shields": {"realtime": False}, "scheduler": {"enabled": False}})
from ui.app_window import AntivirusApp
app = AntivirusApp(); app.update()
for name in ("scan", "quarantine", "shields", "network", "database",
             "tools", "logs", "settings", "dashboard"):
    app.show_view(name); app.update()
app.shutdown(); print("GUI OK")
PY
```

---

## 12. Build Windows EXE

Workflow GitHub Actions `.github/workflows/build-windows.yml` membangun
`AnAV.exe` pada Windows Server, lalu mengunggahnya sebagai artifact dan sebagai
asset release saat tag `v*` di-push. Build manual di Windows:

```bat
python -m venv .venv
.venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt pyinstaller

pyinstaller --noconfirm --clean --onefile --windowed --name AnAV ^
  --icon "assets\anav.ico" ^
  --version-file "installer\version_info.txt" ^
  --collect-all customtkinter --collect-all pystray --collect-all PIL ^
  --collect-all watchdog --hidden-import yara --hidden-import pefile ^
  --add-data "data;data" --add-data "assets;assets" main.py
```

EXE kedua membungkus server Sentinel (console build, log terlihat):

```bat
pip install -r requirements-sentinel.txt
pyinstaller --noconfirm --clean --onefile --console --name AnAV-Sentinel ^
  --icon "assets\anav.ico" ^
  --collect-all fastapi --collect-all starlette --collect-all uvicorn ^
  --collect-all sentinel sentinel_app.py
```

`--collect-all sentinel` wajib: ia membawa `sentinel/web` (dashboard) ke dalam
EXE. Hasil: `dist\AnAV-Sentinel.exe`, dijalankan tanpa argumen dan mendengarkan
`127.0.0.1:8770`; pakai `--host 0.0.0.0` bila perlu diakses dari perangkat lain.

Flag `--version-file` penting: tanpa flag itu EXE tidak membawa metadata
publisher, company, copyright, dan versi produk. Hasil ada di `dist\AnAV.exe`.
Untuk membuat installer Windows:

```bat
choco install innosetup -y
"C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\AnAV.iss
```

Installer per-machine dibuat di `dist-installer\AnAV-Setup-1.0.10.exe` dengan
shortcut Start Menu, opsi shortcut Desktop, dan opsi start dengan Windows.
Secara default installer menaruh aplikasi di `C:\Program Files\An AV`
(`{autopf}\An AV`) dan meminta hak administrator. State aplikasi yang dapat
berubah tetap disimpan di `%APPDATA%\AnAV`, bukan di folder Program Files.

### Publisher dan code signing

Metadata publisher untuk `AnAV.exe` ada di `installer\version_info.txt`:
`CompanyName` dan `Publisher` diisi `An AV Security`, bersama
`FileDescription`, `LegalCopyright`, dan versi produk. Di Windows, nilai ini
terlihat lewat **Properties > Details > Company name**. Untuk klien VB6,
metadata yang sama diisi dari `VersionCompanyName`, `VersionFileDescription`,
dan `VersionProductName` di `vb6_frontend\AnAV.vbp`.

Kolom **Publisher** pada prompt UAC/SmartScreen bukan metadata VERSIONINFO,
melainkan identitas Authenticode. Agar Windows menampilkan `An AV Security`
sebagai publisher tepercaya, tanda tangani EXE dan installer dengan
code-signing certificate yang dipercaya:

```powershell
$env:WINDOWS_SIGNING_PFX_BASE64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes("C:\certs\anav.pfx"))
$env:WINDOWS_SIGNING_PFX_PASSWORD = "isi-password-pfx"
pwsh .\installer\sign-windows.ps1 `
  -Path "dist\AnAV.exe" `
  -PfxBase64 $env:WINDOWS_SIGNING_PFX_BASE64 `
  -PfxPassword $env:WINDOWS_SIGNING_PFX_PASSWORD
```

Workflow GitHub Actions otomatis menandatangani `AnAV.exe` dan installer jika
repository secrets `WINDOWS_SIGNING_PFX_BASE64` dan
`WINDOWS_SIGNING_PFX_PASSWORD` tersedia. Tanpa certificate, EXE tetap memiliki
metadata publisher, tetapi UAC/SmartScreen dapat menampilkan
`Unknown publisher` karena binary belum ditandatangani.

### Update aplikasi dari UI

Tombol **Update app** tersedia di footer sidebar, halaman **Settings >
Application updates**, dan menu tray **Check for updates**. Alurnya:

1. Ambil release terbaru dari GitHub Releases API.
2. Bandingkan tag versi dengan `config.APP_VERSION`.
3. Jika ada versi Windows yang lebih baru, tawarkan unduh installer.
4. Unduh hanya melalui HTTPS GitHub, lalu cocokkan SHA-256 dengan asset
   `SHA256SUMS.txt` sebelum installer dijalankan.
5. Di Linux/macOS, tombol membuka halaman release karena installer Windows
   tidak dapat dijalankan.

Pengaturan opsional ada di `config.json`:

```json
"update": {
  "repository": "antonocik/ANAv",
  "allow_prerelease": false,
  "timeout_seconds": 15
}
```

Endpoint bridge untuk front-end VB6: `GET /api/app/update/check` (token
`X-AV-Token` wajib). Respons berisi `ok`, `current`, `latest`, `available`,
`release_url`, dan `installer_url`.

### Performa Windows (1.0.4)

Perbaikan agar UI tidak sering “Not Responding” dan lebih ringan:

- Dashboard dibangun lebih dulu; halaman lain dibuat saat pertama dibuka
  (lazy loading), bukan seluruh Treeview sekaligus saat startup.
- Start/stop shield berjalan di worker thread. Switch langsung berubah, lalu
  status dikonfirmasi lewat toast.
- Scan berjalan di thread pool; hasil dikirim ke UI lewat queue dan
  dikoalesensikan agar ribuan file tidak membanjiri Tk.
- Query statistik SQLite (signature, deteksi, karantina) memakai cache singkat
  dan otomatis invalid saat ada write.
- Network monitor memakai cache nama proses; tabel koneksi diperbarui tiap
  8 detik, bukan tiap tick.
- Polling shield diperlambat: network minimal 8 detik, privacy 10 detik,
  persistence 10 detik, hosts 5 detik, USB 5 detik.
- Bridge VB6 membuka listener HTTP lebih dulu, lalu menyalakan shield di
  background; klien VB6 memakai polling bergantian dengan timeout 2 detik.
- Scan junk di bridge berjalan di background. Halaman Tools tidak lagi
  menunggu 60 detik dengan jendela “Not Responding”; hasil muncul saat poll
  berikutnya.

### Database ClamAV

Halaman **Database** menyediakan:

1. **Update ClamAV database** — memakai `freshclam` jika ditemukan di PATH
   atau folder instalasi ClamAV; jika tidak, mengunduh `main.cvd` dan
   `daily.cvd` resmi dari `https://database.clamav.net` melalui HTTPS.
2. **Import ClamAV CVD** — memilih file `.cvd`, `.cld`, `.hdb`, `.hsb`,
   `.mdb`, `.msb`, `.hdu`, atau `.hsu` secara lokal.
3. **Purge ClamAV hashes** — menghapus hash hasil impor tanpa menghapus file
   CVD yang tersimpan.
4. **Update feeds** — mengatur URL signature JSON, YARA, URL ClamAV, dan
   auto-refresh ClamAV bersama jadwal update.

Hash ClamAV (MD5/SHA1) dimasukkan ke tabel `signatures` SQLite sehingga
scanner multi-thread tetap cepat. `freshclam`/`clamscan` bersifat opsional;
jalur unduh dan impor CVD tetap berfungsi tanpa instalasi ClamAV.

### Database Smadav

Smadav menyimpan definisi di `Smadav.loov`. Format tersebut **bukan** daftar
hash SHA-256: isinya adalah container terenkripsi dengan tabel record dan
decision forest yang hanya bisa dipakai oleh engine Smadav. Karena itu An AV:

1. **Mendeteksi instalasi Smadav** di `Program Files\Smadav`,
   `Program Files (x86)\Smadav`, atau `C:\Smadav`, lalu membaca metadata
   `.loov` (jumlah record, nama, ukuran, tanggal) untuk ditampilkan di halaman
   **Database**.
2. **Mengimpor hash list Smadav** yang Anda miliki/ekspor sendiri dalam format
   JSON, CSV, atau TXT. Hash SHA-256, SHA-1, dan MD5 diterima dan disimpan
   dengan sumber `smadav`, sehingga scanner dan real-time guard langsung
   memakainya.
3. **Tidak menyalin atau mendistribusikan** file `.loov` maupun definisi
   Smadav. File `.loov` yang dipilih sebagai hash list akan ditolak dengan
   penjelasan, bukan dipaksakan menjadi signature yang salah.

Contoh format hash list:

```json
{"signatures": [
  {"sha256": "<64 hex>", "name": "Smadav.Example", "severity": "malicious"}
]}
```

```csv
hash,name,severity
<64 hex>,Smadav.Example,malicious
```

```text
<64 hex>	Smadav.Example
```

Perintah CLI:

```bash
python main.py --smadav-status
python main.py --import-smadav C:\path\smadav-hashes.csv
```

Jika ingin deteksi penuh dengan engine dan definisi Smadav, pasang Smadav
sebagai scanner pendamping; An AV tetap menjadi lapisan pertama. Jangan
mengandalkan impor `.loov` sebagai pengganti engine Smadav.

Untuk klien VB6, buka `vb6_frontend\AnAV.vbp`, kompilasi
`AnAVVB6.exe`, dan letakkan `vb6_frontend\vb6_config.ini` di samping executable.
Detail ada di `vb6_frontend/README_VB6.md`.

Untuk rilis produksi, tanda tangani binary dengan code-signing certificate
(lihat bagian **Publisher dan code signing**) dan verifikasi hash SHA-256 asset
release sebelum distribusi.

---

## 13. Lisensi

Kode disediakan apa adanya untuk tujuan pertahanan dan pembelajaran. Anda
bertanggung jawab mematuhi hukum dan kebijakan organisasi saat menggunakan alat
ini. EICAR adalah file uji standar yang tidak berbahaya.


## VB6 front-end (native Windows client)

The repository also contains a Visual Basic 6 client in `vb6_frontend/`. VB6
cannot load YARA, `pefile`, `psutil` or `watchdog` directly, so the client is a
native Win32 shell that starts the Python engine through `bridge_server.py` on
`127.0.0.1` with a random per-session token. All scanning, quarantine, shield and
threat-intelligence logic stays in the tested Python modules.

Quick start:

```bat
pip install -r requirements.txt
```

Open `vb6_frontend\AnAV.vbp` in VB6 and press F5, or compile
`AnAVVB6.exe`. Keep `vb6_frontend\vb6_config.ini` next to the
executable. If the Python engine is not found, set `[engine] python` and
`[engine] script` to absolute paths.

See `vb6_frontend/README_VB6.md` for the architecture, build steps, feature map,
safe test procedures (EICAR, canary tamper, hosts shield, USB guard), security
notes and troubleshooting.
