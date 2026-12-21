# An AV for Android

Aplikasi antivirus native Android. Mesin pemindaian berjalan langsung di
perangkat, bukan WebView. Semua layar, pemindaian, karantina, dan proteksi
real-time dijalankan oleh kode Java di dalam APK.

## Spesifikasi

| Item | Nilai |
|---|---|
| Package | `io.github.antonocik.anav` |
| Versi | `1.1.1` (`versionCode 5`) |
| Min SDK | 24 (Android 7.0) |
| Target SDK | 35 |
| UI | Native Android view, tema gelap, tanpa WebView |
| Mesin | Hash SHA-256, heuristik file, analisis APK/DEX, signature JSON, ClamAV hash DB |
| Penyimpanan | SQLite lokal + SharedPreferences |

## Tab Sentinel (penampil, bukan mesin)

Tab **Sentinel** menghubungkan aplikasi ke instance AI Sentinel yang berjalan di
PC/server (`sentinel/` di repo ini, atau `AnAV-Sentinel.exe`). Tab ini hanya
membaca REST API-nya: status perlindungan, jumlah event/ancaman/blokir, akurasi
model, penyerang teratas, dan deteksi terbaru beserta nama aturan.

- URL disimpan di `SharedPreferences` (`sentinel_url`), default kosong.
- Mesin deteksi tetap di sisi server; APK tidak menjalankan model Python.
- `usesCleartextTraffic` tetap `false`. HTTP polos hanya diizinkan untuk
  `10.0.2.2`, `127.0.0.1`, dan `localhost` lewat
  `res/xml/network_security_config.xml`. Untuk host LAN, jalankan Sentinel
  dengan TLS (`uvicorn --ssl-keyfile ...`) atau tambahkan host tersebut ke file
  itu secara sadar.
- Port Sentinel default 8770; jangan diekspos ke internet publik.

## Fitur yang berjalan di perangkat

- **Quick, full, custom, dan installed-app scan.** Empat worker thread, progress
  real-time, pause, stop, dan hasil per temuan.
- **Signature engine.** Database SHA-256 di SQLite, termasuk hash EICAR untuk
  pengujian aman. Update dari URL JSON atau impor database hash ClamAV
  `.hdb`, `.mdb`, dan `.hsb`.
- **Heuristik file.** Ekstensi ganda (`.pdf.exe`), nama berbahaya, file
  tersembunyi di Download, ukuran tidak wajar, dan indikator dropper umum.
- **Analisis APK.** Hash APK, permission berisiko, accessibility service,
  device-admin, boot receiver, dan status sideload/debuggable. Aplikasi sistem
  tidak dimasukkan sebagai temuan agar hasil tidak penuh false positive.
- **Real-time guard.** Foreground service + `FileObserver` memantau folder
  Download dan folder bersama. File yang selesai ditulis langsung diperiksa.
  File malicious dapat dikarantina otomatis.
- **Quarantine terenkripsi.** AES-GCM dengan kunci Android Keystore. Mendukung
  restore dan hapus permanen.
- **Canary anti-ransomware.** File umpan tersembunyi di folder pengguna. Jika
  banyak canary berubah dalam waktu singkat, guard memberi peringatan darurat
  dan menonaktifkan proteksi yang sedang berjalan agar tidak memperparah keadaan.
- **USB / removable media.** `MEDIA_MOUNTED` memicu pemindaian otomatis hanya
  untuk volume removable; file `autorun.inf` dan shortcut mencurigakan
  dilaporkan.
- **Pemindaian terjadwal.** Daily/weekly melalui `AlarmManager`, plus scan saat
  boot dan scan media.
- **Cloud lookup opsional.** Hash SHA-256 dapat dikirim ke VirusTotal API v3;
  isi file tidak pernah diunggah. Hasil di-cache di SQLite dan dibatasi agar
  sesuai kuota API.
- **Tools.** File shredder multi-pass dan pembersih cache/Temp aplikasi.
- **Notifikasi.** Kanal notifikasi untuk scan, temuan, dan status proteksi.

## Batasan Android yang ditampilkan secara jujur

Android tidak mengizinkan aplikasi biasa memantau registry, hosts file, webcam,
mikrofon, atau mematikan proses aplikasi lain seperti antivirus desktop.
Karena itu aplikasi ini tidak menampilkan tombol palsu untuk fitur tersebut.
Yang tersedia adalah audit permission/aplikasi, pemindaian file, proteksi
real-time pada folder yang dapat diakses, karantina, dan pemantauan media.

## Build

Prasyarat: JDK 17 atau lebih baru, Android SDK platform 35, build-tools 35.0.0,
dan Gradle 8.9.

```bash
export JAVA_HOME=/path/to/jdk
export ANDROID_SDK_ROOT=/path/to/android-sdk
cd android
./gradlew :app:assembleDebug
```

APK debug:

```text
android/app/build/outputs/apk/debug/app-debug.apk
```

Build release:

```bash
export ANAV_KEYSTORE=/absolute/path/anav-release.jks
export ANAV_KEYSTORE_PASSWORD='...'
export ANAV_KEY_ALIAS='anav'
export ANAV_KEY_PASSWORD='...'
./gradlew :app:assembleRelease
```

APK release:

```text
android/app/build/outputs/apk/release/app-release.apk
```

Jangan commit keystore atau password. File tersebut sudah dikecualikan oleh
`.gitignore`. Jika variabel signing tidak tersedia, Gradle memakai debug signing
agar APK tetap dapat dipasang untuk pengujian; gunakan keystore produksi untuk
distribusi.

### Penandatanganan di CI

Workflow `android-build.yml` membaca keystore dari **secret** dan menerima dua
format:

- path file di runner, atau
- isi keystore **base64** (cara yang dipakai GitHub Secrets):

```bash
base64 -w0 anav-release.jks   # tempel hasilnya ke secret ANAV_KEYSTORE
```

Secret yang dibutuhkan: `ANAV_KEYSTORE` (base64), `ANAV_KEYSTORE_PASSWORD`,
`ANAV_KEY_ALIAS`, `ANAV_KEY_PASSWORD`.

Workflow memverifikasi hasilnya dengan `apksigner`. Kalau APK ternyata memakai
sertifikat `CN=Android Debug` padahal secret sudah diisi, build **gagal** —
supaya APK debug tidak pernah lagi terbit dengan nama rilis. Kalau secret belum
diisi, hanya `AnAV-<versi>-debug.apk` yang diunggah ke release.

Sertifikat harus sama dengan rilis sebelumnya (`CN=An AV`); APK dengan
sertifikat berbeda tidak bisa menimpa aplikasi yang sudah terpasang.

## Instalasi

```bash
adb install -r app-release.apk
```

Atau buka APK di perangkat dan izinkan pemasangan dari sumber yang dikenal.
Build debug memakai package `io.github.antonocik.anav.debug`, sehingga dapat
dipasang berdampingan dengan build release.

Saat pertama dibuka, aplikasi meminta:

1. Izin notifikasi (Android 13+).
2. Akses semua file, agar folder Download dan media dapat dipindai.
3. Pengecualian optimasi baterai, agar foreground guard tidak cepat dimatikan.

Jika izin akses semua file ditolak, pemindaian tetap berjalan pada folder yang
bisa dibaca aplikasi. Layar Scan menampilkan tombol untuk membuka pengaturan
izin tersebut.

## Pengujian aman

Gunakan file EICAR standar, bukan malware nyata:

```bash
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.com
adb push eicar.com /sdcard/Download/eicar.com
```

Yang harus terjadi:

1. Real-time guard mendeteksi `eicar.com` sebagai `EICAR-Test-File`.
2. Karena auto-quarantine aktif, file dipindahkan ke vault terenkripsi.
3. Dashboard menampilkan jumlah temuan dan karantina bertambah.
4. Dari tab Threats, `Restore` mengembalikan file; `Delete` menghapus permanen.

Uji heuristik ekstensi ganda:

```bash
printf 'MZ' > /tmp/invoice.pdf.exe
adb push /tmp/invoice.pdf.exe /sdcard/Download/invoice.pdf.exe
```

File harus muncul sebagai `Double-extension masquerade`. File dengan ekstensi
ganda bersifat `SUSPICIOUS`, jadi tidak otomatis dikarantina kecuali kebijakan
diubah.

Uji scan manual:

1. Buka tab **Scan**.
2. Pilih **Quick**, lalu **Start scan**.
3. Pastikan progress berjalan, file hasil muncul, dan **Pause/Stop** bereaksi.
4. Pilih **Scan installed apps** untuk audit permission dan persistence.

Uji ClamAV hash DB:

1. Siapkan file teks `.hsb` atau `.hdb` berisi baris
   `hash:size:nama` (hash 32 atau 64 karakter heksadesimal).
2. Buka **Settings → Signature database → Import JSON / ClamAV**.
3. Pilih file; jumlah signature dan versi harus berubah.

## Struktur

```text
android/
├── app/src/main/
│   ├── AndroidManifest.xml
│   ├── assets/signatures.json
│   ├── java/io/github/antonocik/anav/
│   │   ├── MainActivity.java
│   │   ├── core/                  # scanner, detector, DB, quarantine, guard, tools
│   │   └── ui/                    # dashboard, scan, threats, settings, theme
│   └── res/                       # tema, warna, ikon
├── app/build.gradle
├── build.gradle
└── settings.gradle
```

## Catatan keamanan

- Signature dan aturan bersifat edukatif; tidak ada driver kernel dan tidak ada
  jaminan deteksi 100%.
- VirusTotal hanya menerima hash, bukan file.
- Karantina memakai kunci yang tidak dapat diekspor dari Android Keystore.
- Folder `data/` di repositori berisi contoh signature, blacklist IP, dan aturan
  YARA untuk referensi; aplikasi Android memakai asset `signatures.json`.
