# An AV for Android

APK companion untuk dashboard An AV. Aplikasi membawa dashboard web secara lokal
di dalam APK, sehingga halaman utama tetap terbuka tanpa koneksi internet.
Metadata rilis dan tautan unduhan diambil dari GitHub Releases API saat tersedia.

## Spesifikasi

| Item | Nilai |
|---|---|
| Package | `io.github.antonocik.anav` |
| Versi | `1.0.3` (`versionCode 3`) |
| Min SDK | 24 (Android 7.0) |
| Target SDK | 35 |
| UI | WebView lokal + splash screen native |
| Izin | `INTERNET` |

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

Untuk build release bertanda tangan, siapkan keystore dan ekspor variabel berikut:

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

Jangan commit keystore atau password ke repositori. File tersebut sudah
dikecualikan oleh `.gitignore`.

## Instalasi

```bash
adb install -r app-release.apk
```

Atau buka APK langsung di perangkat Android dan izinkan pemasangan dari sumber
yang dikenal. Package debug memakai ID `io.github.antonocik.anav.debug`, sehingga
bisa dipasang berdampingan dengan build release.

## Struktur

```text
android/
├── app/src/main/
│   ├── AndroidManifest.xml
│   ├── assets/                 # dashboard lokal (HTML, CSS, JS)
│   ├── java/.../MainActivity.java
│   └── res/                    # tema, warna, ikon
├── app/build.gradle
├── build.gradle
└── settings.gradle
```

## Catatan

- Dashboard adalah tampilan operasional. Telemetry di dalamnya bersifat simulasi;
  data live memerlukan desktop agent dan bridge lokal.
- Tautan eksternal seperti GitHub Releases dibuka melalui browser perangkat.
- WebView tidak mengizinkan mixed content dan tidak mengaktifkan debugging konten.
- Halaman `Deploy` otomatis berubah menjadi unduhan APK ketika dibuka dari aplikasi Android.
