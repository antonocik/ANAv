# AGENTS.md

Panduan singkat untuk agen/kontributor yang bekerja di repositori ini.

## Struktur penting

- `main.py` — entry point GUI/CLI An AV (CustomTkinter).
- `ui/` — tampilan desktop (CustomTkinter). Perubahan di sini butuh verifikasi visual manual.
- `sentinel/` — layanan AI Sentinel (FastAPI) + dashboard web di `sentinel/web/`.
- `sentinel-core/` — akselerator Rust (PyO3, modul `anav_core`) untuk parser log dan entropi.
- `tests/` — pytest; `tests/test_rust_parity.py` butuh `anav_core`, selain itu dilewati.

## Perintah

```bash
pip install -r requirements.txt -r requirements-sentinel.txt
python -m sentinel --port 8770            # dashboard: http://127.0.0.1:8770
python -m pytest tests -q                 # seluruh suite
python -m pyflakes main.py sentinel sentinel_app.py ui
```

Membangun akselerator Rust (opsional, Sentinel tetap jalan tanpanya):

```bash
pip install maturin
maturin build --release --manifest-path sentinel-core/Cargo.toml --out dist-wheels
pip install dist-wheels/*.whl
```

## Konvensi

- Kode, komentar, dokumentasi, dan pesan commit memakai bahasa Indonesia;
  istilah teknis dibiarkan apa adanya.
- Dashboard tanpa build step dan tanpa CDN: HTML/CSS/JS langsung di `sentinel/web/`.
  Naikkan query `?v=` pada `index.html` bila mengubah aset, karena browser
  menyimpan salinan lama.
- Setiap perubahan perilaku butuh tes di `tests/`. Untuk UI, uji kontrak
  (bagian wajib, aset, header cache) seperti di `tests/test_dashboard_ui.py`.
- Angka versi ada di `config.py`, `installer/AnAV.iss`, dan
  `installer/version_info*.txt`; ubah bersamaan.
- Jangan pernah menaruh token, kunci penandatanganan, atau APK debug di repositori.
