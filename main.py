#!/usr/bin/env python3
"""An AV - application entry point.

Modes
-----
GUI (default)      : python main.py
Headless scan      : python main.py --cli --scan quick
Custom path scan   : python main.py --cli --scan custom --paths /path/to/target
Logon scan         : python main.py --boot-scan
Signature update   : python main.py --update [--source URL_OR_FILE]
AI Sentinel server : python main.py --sentinel [--sentinel-port 8770]
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import threading
import time
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional

import config

# A PyInstaller --windowed build has no console streams. Boot scans and CLI
# helpers still call print(), so route them to the null device instead of
# crashing on a None stream.
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

LOGGER = logging.getLogger("antivirus")


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
def setup_logging(verbose: bool = False) -> None:
    try:
        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        log_file = config.LOG_DIR / "antivirus.log"
        try:
            max_mb = max(1, int(config.CONFIG.get("logging.max_log_mb", 5)))
        except (TypeError, ValueError):
            max_mb = 5
        handlers: List[logging.Handler] = [
            RotatingFileHandler(log_file, maxBytes=max_mb * 1024 * 1024,
                                backupCount=3, encoding="utf-8")
        ]
    except OSError:
        handlers = []
    if sys.stderr is not None and sys.stderr.isatty():
        handlers.append(logging.StreamHandler())
    level = logging.DEBUG if verbose else getattr(
        logging, str(config.CONFIG.get("logging.level", "INFO")).upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )
    logging.getLogger("watchdog").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)


def _excepthook(exc_type, exc_value, exc_tb) -> None:
    if issubclass(exc_type, KeyboardInterrupt):
        return
    LOGGER.critical("Unhandled exception", exc_info=(exc_type, exc_value, exc_tb))
    if sys.stderr is not None:
        try:
            traceback.print_exception(exc_type, exc_value, exc_tb, file=sys.stderr)
        except Exception:
            pass


sys.excepthook = _excepthook


# ---------------------------------------------------------------------------
# Engine bootstrap shared by CLI and GUI
# ---------------------------------------------------------------------------
def build_engines():
    from core.cloud_lookup import CloudLookup
    from core.detector import Detector
    from core.quarantine import QuarantineManager
    from core.scanner import ScanEngine
    from core.updater import SignatureUpdater
    from database.db_manager import DatabaseManager

    db = DatabaseManager()
    updater = SignatureUpdater(db, config.CONFIG)
    updater.import_bundled()
    cloud = CloudLookup(db, config.CONFIG)
    detector = Detector(db, config.CONFIG, cloud=cloud)
    quarantine = QuarantineManager(db, config.CONFIG)
    scanner = ScanEngine(db, detector, config.CONFIG, quarantine)
    return db, updater, cloud, detector, quarantine, scanner


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def run_cli_scan(scan_type: str, paths: Optional[List[str]] = None,
                 quiet: bool = False) -> int:
    db, updater, cloud, detector, quarantine, scanner = build_engines()
    finished = threading.Event()
    summary: Dict[str, Any] = {}
    detections: List[Dict[str, Any]] = []

    def on_finished(info: Dict[str, Any]) -> None:
        summary.update(info)
        finished.set()

    def on_detection(payload: Dict[str, Any]) -> None:
        detections.append(payload)
        if not quiet:
            print(f"\n[{payload.get('verdict', '').upper()}] "
                  f"{payload.get('path')} :: {payload.get('threat_name')} "
                  f"(score {payload.get('score')})")

    scanner.on_finished = on_finished
    scanner.on_detection = on_detection

    if not scanner.start(scan_type=scan_type, paths=paths):
        print("No scannable paths were found.", file=sys.stderr)
        db.close_all()
        return 2

    last_line = 0.0
    try:
        while not finished.wait(0.5):
            if quiet:
                continue
            info = scanner.current_progress
            now = time.monotonic()
            if now - last_line > 0.5:
                last_line = now
                line = (f"\r{info['status']:<10} {info['scanned']:,}/"
                        f"{info['total']:,} files | {info['threats']} threats | "
                        f"{info['percent']:.0f}%")
                print(line[:140].ljust(140), end="", flush=True)
    except KeyboardInterrupt:
        scanner.stop()
        finished.wait(10)
        print("\nScan interrupted by user.", file=sys.stderr)

    if not quiet:
        print()
    info = summary or scanner.current_progress
    print(f"Scan {info.get('status', 'finished')}: {info.get('scanned', 0):,} files, "
          f"{info.get('threats', 0)} malicious, {info.get('suspicious', 0)} suspicious, "
          f"{info.get('errors', 0)} errors in {info.get('elapsed_text', '?')}.")
    for detection in detections:
        print(f"  - {detection.get('verdict')}: {detection.get('path')} "
              f"({detection.get('threat_name')})")
    db.close_all()
    return 1 if int(info.get("threats", 0)) > 0 else 0


def run_boot_scan() -> int:
    from core.scanner import unregister_boot_scan

    LOGGER.info("Starting logon-time scan")
    code = run_cli_scan("boot")
    ok, message = unregister_boot_scan()
    LOGGER.info("Boot scan cleanup: %s", message)
    return code


def run_update(source: Optional[str] = None, clamav: bool = False) -> int:
    from core.clamav import ClamAVManager

    db, updater, cloud, detector, quarantine, scanner = build_engines()
    if clamav:
        result = ClamAVManager(db, config.CONFIG, detector).update()
    else:
        result = (updater.update_all() if source is None
                  else updater.update_signatures(source))
    print(result.get("message", "Update finished"))
    db.close_all()
    return 0 if result.get("ok") else 1


def run_smadav_status() -> int:
    from core.smadav import SmadavManager

    db, updater, cloud, detector, quarantine, scanner = build_engines()
    status = SmadavManager(db, config.CONFIG).status()
    print(f"Smadav installed : {'yes' if status['installed'] else 'no'}")
    if status["directory"]:
        print(f"Folder           : {status['directory']}")
    if status["database"]:
        print(f"Database         : {status['database']}")
        print(f"Definitions      : {status['definitions']:,} records")
        print(f"Hash records     : {status['hash_records']:,}")
        print(f"Modified         : {status['modified']}")
    print(f"Imported hashes  : {status['imported']:,}")
    print(f"Last import      : {status['last_import'] or 'never'}")
    if status["error"]:
        print(f"Error            : {status['error']}")
    print(status["note"])
    db.close_all()
    return 0


def run_smadav_import(path: str) -> int:
    from core.smadav import SmadavManager

    db, updater, cloud, detector, quarantine, scanner = build_engines()
    result = SmadavManager(db, config.CONFIG).import_hash_list(Path(path))
    print(result.get("message", "Smadav import finished"))
    db.close_all()
    return 0 if result.get("ok") else 1


# ---------------------------------------------------------------------------
# System tray
# ---------------------------------------------------------------------------
def build_tray_image(size: int = 64):
    from PIL import Image, ImageDraw

    if config.ICON_PNG.exists():
        try:
            with Image.open(config.ICON_PNG) as icon:
                return icon.convert("RGBA").resize((size, size), Image.LANCZOS)
        except Exception:
            LOGGER.debug("Could not load application icon for tray", exc_info=True)

    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    margin = size * 0.12
    top = margin
    bottom = size - margin
    left = margin
    right = size - margin
    shield = [
        (left, top + size * 0.06),
        (size / 2, top),
        (right, top + size * 0.06),
        (right, bottom - size * 0.28),
        (size / 2, bottom),
        (left, bottom - size * 0.28),
    ]
    draw.polygon(shield, fill=(59, 130, 246, 255))
    check = [
        (size * 0.30, size * 0.52),
        (size * 0.45, size * 0.66),
        (size * 0.72, size * 0.34),
    ]
    draw.line(check, fill=(255, 255, 255, 255), width=max(3, size // 14), joint="curve")
    return image


def create_tray(app) -> Optional[Any]:
    try:
        import pystray
    except Exception as exc:
        LOGGER.warning("pystray is unavailable (%s); tray icon disabled", exc)
        return None
    try:
        image = build_tray_image()
    except Exception as exc:
        LOGGER.warning("Could not build tray icon: %s", exc)
        return None

    def show_dashboard(icon=None, item=None) -> None:
        app.ui_call(app.show_from_tray)

    def quick_scan(icon=None, item=None) -> None:
        app.ui_call(lambda: app.start_scan("quick"))

    def toggle_realtime(icon=None, item=None) -> None:
        app.ui_call(lambda: app.set_shield("realtime", not app.shield_state("realtime")))

    def check_updates(icon=None, item=None) -> None:
        app.ui_call(app.check_app_update)

    def exit_app(icon=None, item=None) -> None:
        app.ui_call(app.shutdown)

    menu = pystray.Menu(
        pystray.MenuItem("Open dashboard", show_dashboard, default=True),
        pystray.MenuItem("Quick scan", quick_scan),
        pystray.MenuItem("Toggle real-time protection", toggle_realtime),
        pystray.MenuItem("Check for updates", check_updates),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Exit", exit_app),
    )
    try:
        icon = pystray.Icon("an_av", image,
                            f"{config.APP_NAME} {config.APP_VERSION}", menu)
        thread = threading.Thread(target=icon.run, name="TrayIcon", daemon=True)
        thread.start()
        return icon
    except Exception as exc:
        LOGGER.warning("Could not start tray icon: %s", exc)
        return None


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
def launch_gui(start_minimized: bool = False) -> int:
    try:
        from ui.app_window import AntivirusApp
    except Exception as exc:
        print(f"GUI could not start: {exc}", file=sys.stderr)
        print("Install dependencies: pip install -r requirements.txt", file=sys.stderr)
        print("Linux users also need Tk: sudo apt install python3-tk", file=sys.stderr)
        print("Headless mode: python main.py --cli --scan quick", file=sys.stderr)
        return 1
    try:
        app = AntivirusApp(start_minimized=start_minimized)
    except Exception as exc:
        LOGGER.exception("Failed to initialise the application window")
        print(f"Failed to initialise the application: {exc}", file=sys.stderr)
        return 1
    tray = create_tray(app)
    if tray is not None:
        app.set_tray(tray)
    elif start_minimized:
        app.deiconify()
    try:
        app.mainloop()
    except KeyboardInterrupt:
        app.shutdown()
    return 0


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="an-av",
        description="Modular antivirus with multi-layer detection and shields.")
    parser.add_argument("--cli", action="store_true",
                        help="run a headless scan instead of opening the GUI")
    parser.add_argument("--scan", choices=["quick", "full", "custom", "boot"],
                        help="scan profile to use in headless mode")
    parser.add_argument("--paths", nargs="*", default=None,
                        help="paths for a custom scan")
    parser.add_argument("--boot-scan", action="store_true",
                        help="run the logon-time scan and unregister it")
    parser.add_argument("--update", action="store_true",
                        help="update signatures and YARA rules, then exit")
    parser.add_argument("--update-clamav", action="store_true",
                        help="update the ClamAV database, then exit")
    parser.add_argument("--smadav-status", action="store_true",
                        help="show detected Smadav database metadata, then exit")
    parser.add_argument("--import-smadav", metavar="PATH",
                        help="import a Smadav hash list (JSON/CSV/TXT), then exit")
    parser.add_argument("--source", default=None,
                        help="local path or URL for --update")
    parser.add_argument("--minimized", action="store_true",
                        help="start the GUI hidden in the system tray")
    parser.add_argument("--quiet", action="store_true",
                        help="suppress per-file progress in headless mode")
    parser.add_argument("--sentinel", action="store_true",
                        help="jalankan server AI Sentinel (deteksi serangan trafik)")
    parser.add_argument("--sentinel-host", default="127.0.0.1",
                        help="alamat bind AI Sentinel (default 127.0.0.1)")
    parser.add_argument("--sentinel-port", type=int, default=8770,
                        help="port AI Sentinel (default 8770)")
    parser.add_argument("--verbose", action="store_true", help="enable debug logging")
    parser.add_argument("--version", action="version",
                        version=f"{config.APP_NAME} {config.APP_VERSION}")
    return parser.parse_args(argv)


def run_sentinel(host: str, port: int) -> int:
    """Jalankan server AI Sentinel (butuh requirements-sentinel.txt)."""
    try:
        import uvicorn
    except ImportError:
        print("AI Sentinel membutuhkan dependensi opsional: "
              "pip install -r requirements-sentinel.txt")
        return 2
    from sentinel.main import app

    uvicorn.run(app, host=host, port=port)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    setup_logging(args.verbose)

    if sys.platform.startswith("win"):
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(  # type: ignore
                "AnAV.Security.1")
        except Exception:
            pass

    if args.smadav_status:
        return run_smadav_status()
    if args.import_smadav:
        return run_smadav_import(args.import_smadav)
    if args.boot_scan:
        return run_boot_scan()
    if args.update or args.update_clamav:
        return run_update(args.source, clamav=args.update_clamav)
    if args.sentinel:
        return run_sentinel(args.sentinel_host, args.sentinel_port)
    if args.cli or args.scan:
        scan_type = args.scan or "quick"
        if scan_type == "custom" and not args.paths:
            print("--scan custom requires --paths", file=sys.stderr)
            return 2
        return run_cli_scan(scan_type, args.paths, quiet=args.quiet)
    return launch_gui(start_minimized=args.minimized)


if __name__ == "__main__":
    raise SystemExit(main())
