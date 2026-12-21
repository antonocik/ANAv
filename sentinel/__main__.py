"""Jalankan server AI Sentinel: ``python -m sentinel --port 8770``."""

from __future__ import annotations

import argparse
import os
import sys
import traceback

import uvicorn

from .config import settings


def _pause_before_close() -> None:
    """EXE console ditutup seketika saat double-click; beri kesempatan membaca."""
    if os.name != "nt":
        return
    try:
        if sys.stdin and sys.stdin.isatty():
            input("\nTekan Enter untuk menutup…")
    except (EOFError, KeyboardInterrupt):
        pass


def _report_startup_failure(host: str, port: int, code: int, error: object) -> None:
    if code == 3:
        print(f"\n[sentinel] aplikasi gagal dimuat ({error}).", file=sys.stderr)
        print("[sentinel] pastikan paket sentinel ikut terpasang; detail ada pada "
              "traceback di atas.", file=sys.stderr)
    else:
        print(f"\n[sentinel] gagal membuka http://{host}:{port} — {error}", file=sys.stderr)
        print(f"[sentinel] kemungkinan port sudah dipakai instance lain. "
              f"Coba: AnAV-Sentinel.exe --port {port + 1}", file=sys.stderr)
    _pause_before_close()


def _load_app() -> object:
    from .main import app

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="An AV AI Sentinel - server deteksi & respons")
    parser.add_argument("--host", default="127.0.0.1", help="alamat bind (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8770, help="port HTTP (default 8770)")
    parser.add_argument("--reload", action="store_true", help="auto-reload untuk pengembangan")
    args = parser.parse_args()

    print(f"[sentinel] data: {settings.database_path}", flush=True)
    print(f"[sentinel] dashboard: http://{args.host}:{args.port}", flush=True)

    # Objek app diimpor langsung: PyInstaller ikut membawa seluruh paket, dan
    # kegagalan impor tampil sebagai traceback alih-alih pesan uvicorn yang samar.
    target: object = "sentinel.main:app"
    if not args.reload:
        try:
            target = _load_app()
        except Exception:
            print("\n[sentinel] gagal memuat sentinel.main:", file=sys.stderr)
            traceback.print_exc()
            _pause_before_close()
            raise SystemExit(1)

    try:
        uvicorn.run(target, host=args.host, port=args.port, reload=args.reload)
    except OSError as error:
        _report_startup_failure(args.host, args.port, 1, error)
        raise SystemExit(1) from error
    except SystemExit as error:
        if error.code:
            _report_startup_failure(args.host, args.port, int(error.code), error)
        raise
    except KeyboardInterrupt:
        print("\n[sentinel] dihentikan")


if __name__ == "__main__":
    main()
