# anav-core

Modul Rust (PyO3) untuk jalur panas **AI Sentinel**: memecah baris log menjadi
field terstruktur dan menghitung entropi Shannon payload.

Python tetap memegang aturan, model, API, dan semua keputusan. Modul ini hanya
mempercepat dua pekerjaan mekanis yang paling sering dipanggil saat log masuk.

## Kapan dipakai

`sentinel/ingest.py` dan `sentinel/engine/features.py` mencoba
`import anav_core` saat modul dimuat. Bila modul tidak ada, keduanya memakai
implementasi Python — fitur tidak berkurang, hanya lebih lambat.

## Bangun

```bash
pip install maturin
maturin build --release --manifest-path sentinel-core/Cargo.toml --out dist-wheels
pip install dist-wheels/*.whl
```

Untuk pengembangan cepat tanpa wheel:

```bash
cargo build --release --manifest-path sentinel-core/Cargo.toml
cp sentinel-core/target/release/libanav_core.so /tmp/rustmod/anav_core.so
PYTHONPATH=/tmp/rustmod python -m sentinel --port 8770
```

Di Windows berkas hasilnya `anav_core.pyd`; PyInstaller membawanya ke
`AnAV-Sentinel.exe` lewat `--hidden-import anav_core`.

## API

| Fungsi | Keterangan |
|---|---|
| `parse_lines(text, source="log") -> (list[dict], skipped)` | Record `kind` = `http`, `auth`, `sudo`, `plain`, atau `json` (diteruskan ke Python) |
| `shannon_entropy(text) -> float` | Entropi per karakter, sama dengan versi Python |

## Menjaga paritas

`tests/test_rust_parity.py` membandingkan event, timestamp, jumlah baris
dilewati, dan nilai entropi antara kedua jalur. Tes dilewati bila modul belum
dibangun, jadi kontributor tanpa toolchain Rust tetap bisa menjalankan suite.

Pada 4.800 baris log campuran (nginx, sshd, sudo, JSON, sampah):

| Jalur | Waktu |
|---|---|
| `anav_core.parse_lines` | ±12 ms |
| `sentinel.ingest.parse_line` per baris | ±48 ms |

Angka aktual dicetak oleh tes `test_rust_parser_is_faster_on_bulk_logs`.
