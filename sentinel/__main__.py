"""Jalankan server AI Sentinel: ``python -m sentinel --port 8770``."""

from __future__ import annotations

import argparse

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(description="An AV AI Sentinel - server deteksi & respons")
    parser.add_argument("--host", default="127.0.0.1", help="alamat bind (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8770, help="port HTTP (default 8770)")
    parser.add_argument("--reload", action="store_true", help="auto-reload untuk pengembangan")
    args = parser.parse_args()
    uvicorn.run("sentinel.main:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
