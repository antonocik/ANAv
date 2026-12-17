"""Main application window, navigation, tray integration and alert routing."""

from __future__ import annotations

import logging
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional

import customtkinter as ctk

import config
from core.app_update import AppUpdater
from core.clamav import ClamAVManager
from core.cloud_lookup import CloudLookup
from core.detector import Detector
from core.network_monitor import NetworkMonitor
from core.persistence_guard import HostsShield, PersistenceGuard
from core.privacy_guard import PrivacyGuard
from core.quarantine import QuarantineManager
from core.ransomware_shield import RansomwareShield
from core.realtime import RealtimeMonitor
from core.scanner import ScanEngine
from core.scheduler import ScanScheduler
from core.smadav import SmadavManager
from core.tools import FileShredder, SystemCleaner
from core.updater import SignatureUpdater
from core.usb_guard import USBGuard
from database.db_manager import DatabaseManager
from ui.components import (
    ACCENT, ACCENT_BRIGHT, ACCENT_HOVER, ACCENT_SOFT, AMBER, BG, BORDER,
    DANGER_HOVER, DANGER_SOFT, GLASS_BORDER, GREEN, MUTED, ON_ACCENT, RED,
    SIDEBAR, SUCCESS_HOVER, SUCCESS_SOFT, SURFACE, SURFACE_ALT, SURFACE_HOVER,
    TEXT, WaterBackdrop, WaterRibbon, configure_styles, font,
)
from ui.views import (
    DashboardView, DatabaseView, LogsView, NetworkView, QuarantineView, ScanView,
    SettingsView, ShieldsView, ToolsView,
)

LOGGER = logging.getLogger(__name__)

SHIELD_DEFINITIONS = {
    "realtime": ("shields.realtime", "Real-time protection"),
    "usb_guard": ("shields.usb_guard", "USB guard"),
    "ransomware_shield": ("shields.ransomware_shield", "Ransomware shield"),
    "persistence_guard": ("shields.persistence_guard", "Persistence guard"),
    "hosts_shield": ("shields.hosts_shield", "Hosts shield"),
    "privacy_guard": ("shields.privacy_guard", "Privacy guard"),
    "network_monitor": ("shields.network_monitor", "Network monitor"),
}

NAV_ITEMS = [
    ("dashboard", "Dashboard", "\u25C8"),
    ("scan", "Scan", "\u25CE"),
    ("quarantine", "Quarantine", "\u25A3"),
    ("shields", "Shields", "\u25C6"),
    ("network", "Network", "\u21C4"),
    ("database", "Database", "\u25A4"),
    ("tools", "Tools", "\u2726"),
    ("logs", "Logs", "\u2261"),
    ("settings", "Settings", "\u25C9"),
]

VIEW_CLASSES = {
    "dashboard": DashboardView,
    "scan": ScanView,
    "quarantine": QuarantineView,
    "shields": ShieldsView,
    "network": NetworkView,
    "database": DatabaseView,
    "tools": ToolsView,
    "logs": LogsView,
    "settings": SettingsView,
}


class AntivirusApp(ctk.CTk):
    def __init__(self, start_minimized: bool = False):
        ctk.set_appearance_mode("light")
        super().__init__()
        self.cfg = config.CONFIG
        self.tray = None
        self._closing = False
        self._dashboard_dirty = False
        self._shields_ready = False
        self._event_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=500)
        self._ui_queue: "queue.Queue[tuple]" = queue.Queue(maxsize=2000)
        self._toasts: List[tk.Toplevel] = []
        self._open_dialogs: set = set()

        configure_styles(self)
        self._set_window_icon()
        self._init_engines()
        self._build_ui()
        self.after(80, self._set_light_titlebar)
        self._wire_callbacks()
        # Paint the window first, then start watches in the background. Starting
        # seven shields synchronously here made Windows mark the window as
        # "Not Responding" on slower machines.
        self.after(180, self._start_shields_async)
        if self.cfg.get("scheduler.enabled", True):
            self.scheduler.start()

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(100, self._poll_queues)
        self.after(self._refresh_interval(), self._tick)
        if start_minimized or self.cfg.get("ui.start_minimized", False):
            self.withdraw()
        self.show_view("dashboard")

    # ------------------------------------------------------------------
    # Branding / window icon
    # ------------------------------------------------------------------
    def _set_window_icon(self) -> None:
        try:
            if config.ICON_ICO.exists() and config.IS_WINDOWS:
                self.iconbitmap(default=str(config.ICON_ICO))
        except (tk.TclError, OSError):
            pass
        try:
            if config.ICON_PNG.exists():
                self._window_icon_photo = tk.PhotoImage(file=str(config.ICON_PNG))
                self.iconphoto(True, self._window_icon_photo)
        except (tk.TclError, OSError):
            self._window_icon_photo = None

    def _set_light_titlebar(self) -> None:
        """Ask Windows to use a light title bar so the frame matches the glass UI."""
        if not config.IS_WINDOWS:
            return
        try:
            import ctypes

            self.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id())  # type: ignore[attr-defined]
            value = ctypes.c_int(0)
            for attribute in (20, 19):
                ctypes.windll.dwmapi.DwmSetWindowAttribute(  # type: ignore[attr-defined]
                    hwnd, attribute, ctypes.byref(value), ctypes.sizeof(value))
        except Exception:
            LOGGER.debug("Could not set light title bar", exc_info=True)

    def _icon_image(self, size: int = 34):
        try:
            from PIL import Image
            import customtkinter as ctk_module

            if not config.ICON_PNG.exists():
                return None
            image = Image.open(config.ICON_PNG).convert("RGBA")
            return ctk_module.CTkImage(light_image=image, dark_image=image,
                                       size=(size, size))
        except Exception:
            return None

    # ------------------------------------------------------------------
    # Engine wiring
    # ------------------------------------------------------------------
    def _init_engines(self) -> None:
        self.db = DatabaseManager()
        try:
            self.db.purge_old_logs(int(self.cfg.get("logging.keep_days", 60)))
        except Exception:
            LOGGER.debug("Log purge failed", exc_info=True)
        self.updater = SignatureUpdater(self.db, self.cfg)
        self.app_updater = AppUpdater(self.cfg)
        imported = self.updater.import_bundled()
        if imported:
            LOGGER.info("Seeded %s bundled signatures", imported)
        self.detector = Detector(self.db, self.cfg)
        self.cloud = CloudLookup(self.db, self.cfg)
        self.detector.cloud = self.cloud
        self.clamav = ClamAVManager(self.db, self.cfg, detector=self.detector)
        self.smadav = SmadavManager(self.db, self.cfg)
        self.quarantine = QuarantineManager(self.db, self.cfg)
        self.scanner = ScanEngine(self.db, self.detector, self.cfg, self.quarantine)
        self.realtime = RealtimeMonitor(self.db, self.detector, self.cfg,
                                        self.quarantine, on_event=self._on_component_event)
        self.usb_guard = USBGuard(self.db, self.detector, self.cfg,
                                  self.quarantine, on_event=self._on_component_event)
        self.ransomware = RansomwareShield(self.db, self.cfg,
                                           on_event=self._on_component_event)
        self.persistence = PersistenceGuard(self.db, self.cfg,
                                            on_event=self._on_component_event,
                                            quarantine=self.quarantine)
        self.hosts_shield = HostsShield(self.db, self.cfg,
                                        on_event=self._on_component_event)
        self.privacy = PrivacyGuard(self.db, self.cfg,
                                    on_event=self._on_component_event)
        self.network = NetworkMonitor(self.db, self.cfg,
                                      on_event=self._on_component_event)
        self.scheduler = ScanScheduler(self.db, self.cfg, self.scanner, self.updater,
                                       on_event=self._on_component_event,
                                       clamav=self.clamav)
        self.tools = SimpleNamespace(shredder=FileShredder(self.cfg),
                                     cleaner=SystemCleaner(self.cfg))
        self.components = {
            "realtime": self.realtime,
            "usb_guard": self.usb_guard,
            "ransomware_shield": self.ransomware,
            "persistence_guard": self.persistence,
            "hosts_shield": self.hosts_shield,
            "privacy_guard": self.privacy,
            "network_monitor": self.network,
        }

    def _start_shields_async(self) -> None:
        """Start configured shields off the Tk thread.

        Some Windows probes (registry, drives, process handles) take seconds.
        Running them on the UI thread is what caused the window to stop
        repainting during startup.
        """
        if self._closing:
            return

        def worker() -> None:
            for name, (cfg_key, label) in SHIELD_DEFINITIONS.items():
                if self._closing:
                    return
                if not self.cfg.get(cfg_key, False):
                    continue
                component = self.components[name]
                try:
                    started = component.start()
                except Exception:
                    LOGGER.exception("Failed to start %s", label)
                    started = False
                self._ui_queue.put(("shield_started", (name, started, label)))
            self._ui_queue.put(("shields_ready", None))

        threading.Thread(target=worker, name="ShieldStartup", daemon=True).start()

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        self.title(f"{config.APP_NAME}  |  {config.APP_TAGLINE}")
        self.geometry("1280x840")
        self.minsize(1080, 680)
        self.configure(fg_color=BG)
        self._center_window()
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Ambient water behind the glass margins. The sidebar and page surface
        # sit above it, so the effect stays cheap and never steals clicks.
        self._water_backdrop = WaterBackdrop(self)
        self._water_backdrop.place(x=0, y=0, relwidth=1, relheight=1)
        self._water_backdrop.tk.call("lower", self._water_backdrop._w)

        sidebar = ctk.CTkFrame(self, width=258, fg_color=SIDEBAR,
                               corner_radius=0, border_width=1,
                               border_color=GLASS_BORDER)
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.grid_propagate(False)
        sidebar.grid_columnconfigure(0, weight=1)
        # Keep the footer visible even on small or high-DPI screens. Only the
        # navigation rail scrolls; the protection status card stays pinned.
        sidebar.grid_rowconfigure(1, weight=1)

        logo = ctk.CTkFrame(sidebar, fg_color="transparent")
        logo.grid(row=0, column=0, sticky="ew", padx=18, pady=(22, 16))
        logo.grid_columnconfigure(1, weight=1)
        logo_image = self._icon_image(40)
        if logo_image is not None:
            ctk.CTkLabel(logo, text="", image=logo_image).grid(
                row=0, column=0, rowspan=2, padx=(0, 10))
        else:
            ctk.CTkLabel(logo, text="\u26E8", font=font(30, "bold"),
                         text_color=ACCENT_BRIGHT).grid(
                row=0, column=0, rowspan=2, padx=(0, 8))
        ctk.CTkLabel(logo, text="AN AV", font=font(18, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=1, sticky="w")
        ctk.CTkLabel(logo, text="SECURITY SUITE", font=font(8, "bold"),
                     text_color=ACCENT_BRIGHT, anchor="w").grid(
            row=1, column=1, sticky="w")

        self.nav_buttons: Dict[str, ctk.CTkButton] = {}
        nav_scroll = ctk.CTkScrollableFrame(
            sidebar, fg_color="transparent", corner_radius=0,
            scrollbar_button_color=SURFACE_ALT,
            scrollbar_button_hover_color=SURFACE_HOVER)
        nav_scroll.grid(row=1, column=0, sticky="nsew")
        nav_scroll.grid_columnconfigure(0, weight=1)
        for index, (key, label, glyph) in enumerate(NAV_ITEMS):
            button = ctk.CTkButton(
                nav_scroll, text=f"  {glyph}   {label}", anchor="w", height=40,
                corner_radius=10, fg_color="transparent", hover_color=SURFACE_ALT,
                text_color=MUTED, font=font(11, "bold"),
                command=lambda name=key: self.show_view(name))
            button.grid(row=index, column=0, sticky="ew", padx=12, pady=2)
            self.nav_buttons[key] = button

        self.sidebar_water = WaterRibbon(sidebar, width=1, height=52,
                                         background=SIDEBAR)
        self.sidebar_water.grid(row=2, column=0, sticky="ew", padx=12,
                                pady=(4, 0))

        footer = ctk.CTkFrame(sidebar, fg_color=SURFACE, corner_radius=16,
                              border_width=1, border_color=BORDER)
        footer.grid(row=3, column=0, sticky="ew", padx=12, pady=(6, 10))
        footer.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(footer, text="PROTECTION STATUS", font=font(8, "bold"),
                     text_color=MUTED, anchor="w").grid(
            row=0, column=0, sticky="w", padx=12, pady=(8, 2))
        self.sidebar_status = ctk.CTkLabel(footer, text="\u25CF  Starting...",
                                           font=font(10, "bold"), text_color=AMBER,
                                           anchor="w")
        self.sidebar_status.grid(row=1, column=0, sticky="w", padx=12)
        ctk.CTkLabel(footer, text=f"Version {config.APP_VERSION}", font=font(9),
                     text_color=MUTED, anchor="w").grid(
            row=2, column=0, sticky="w", padx=12)
        self.sidebar_admin = ctk.CTkLabel(
            footer, text="Administrator" if config.is_admin() else "Standard user",
            font=font(9), text_color=GREEN if config.is_admin() else AMBER, anchor="w")
        self.sidebar_admin.grid(row=3, column=0, sticky="w", padx=12)
        footer_actions = ctk.CTkFrame(footer, fg_color="transparent")
        footer_actions.grid(row=4, column=0, sticky="ew", padx=12, pady=(8, 8))
        footer_actions.grid_columnconfigure(0, weight=1, uniform="footer")
        footer_actions.grid_columnconfigure(1, weight=1, uniform="footer")
        ctk.CTkButton(footer_actions, text="Quick scan", width=72, height=28,
                      corner_radius=9, fg_color=ACCENT,
                      hover_color=ACCENT_HOVER, text_color=ON_ACCENT,
                      font=font(10, "bold"),
                      command=lambda: self.start_scan("quick")).grid(
            row=0, column=0, sticky="ew", padx=(0, 4))
        ctk.CTkButton(footer_actions, text="Update app", width=72, height=28,
                      corner_radius=9, fg_color=SURFACE_ALT,
                      hover_color=SURFACE_HOVER, text_color=ACCENT_BRIGHT,
                      font=font(10, "bold"),
                      command=self.check_app_update).grid(
            row=0, column=1, sticky="ew", padx=(4, 0))

        self.page_container = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.page_container.grid(row=0, column=1, sticky="nsew", padx=18, pady=18)
        self.page_container.grid_rowconfigure(0, weight=1)
        self.page_container.grid_columnconfigure(0, weight=1)

        # Build pages on first use. Creating all nine pages up front is costly
        # in CustomTkinter and delays the first paint by several seconds.
        self.views: Dict[str, Any] = {}
        self._view_classes = VIEW_CLASSES
        self.current_view = "dashboard"
        self._ensure_view("dashboard")

    def _ensure_view(self, name: str) -> Any:
        view = self.views.get(name)
        if view is not None:
            return view
        view_class = self._view_classes.get(name)
        if view_class is None:
            raise KeyError(name)
        view = view_class(self.page_container, self)
        view.grid(row=0, column=0, sticky="nsew")
        self.views[name] = view
        try:
            view.sync_shields(self.shield_states())
        except Exception:
            LOGGER.exception("Shield sync failed for %s", name)
        return view

    def _center_window(self) -> None:
        try:
            width, height = 1280, 840
            screen_w = self.winfo_screenwidth()
            screen_h = self.winfo_screenheight()
            x = max(0, (screen_w - width) // 2)
            y = max(0, (screen_h - height) // 2 - 20)
            self.geometry(f"{width}x{height}+{x}+{y}")
        except tk.TclError:
            pass

    def show_view(self, name: str) -> None:
        if name not in self._view_classes:
            return
        view = self._ensure_view(name)
        self.current_view = name
        view.tkraise()
        for key, button in self.nav_buttons.items():
            if key == name:
                button.configure(fg_color=ACCENT_SOFT, text_color=ACCENT_BRIGHT)
            else:
                button.configure(fg_color="transparent", text_color=MUTED)
        try:
            view.refresh()
        except Exception:
            LOGGER.exception("Failed to refresh view %s", name)

    # ------------------------------------------------------------------
    # Shield management
    # ------------------------------------------------------------------
    def shield_state(self, name: str) -> bool:
        definition = SHIELD_DEFINITIONS.get(name)
        return bool(self.cfg.get(definition[0], False)) if definition else False

    def shield_states(self) -> Dict[str, bool]:
        return {name: self.shield_state(name) for name in SHIELD_DEFINITIONS}

    def set_shield(self, name: str, enabled: bool) -> bool:
        definition = SHIELD_DEFINITIONS.get(name)
        if not definition:
            return False
        cfg_key, label = definition
        component = self.components[name]

        def refresh_state() -> None:
            self._sync_shields()
            self._update_sidebar_status()

        if enabled:
            if getattr(component, "is_running", False):
                self.cfg.set(cfg_key, True)
                return True
            # Optimistic switch state; the worker confirms it shortly. Starting
            # registry, watchdog and process probes on the Tk thread could
            # block painting for several seconds.
            self.cfg.set(cfg_key, True)
            self.toast(label, f"Starting {label.lower()}...", "info")

            def started(ok: Any) -> None:
                if not ok:
                    self.cfg.set(cfg_key, False)
                    self.toast(label, f"{label} could not start. "
                                      "Check folder and registry permissions.",
                               "error")
                else:
                    self.toast(label, f"{label} enabled.", "success")
                refresh_state()

            def start_failed(exc: Exception) -> None:
                self.cfg.set(cfg_key, False)
                self.toast(label, f"Could not start: {exc}", "error")
                refresh_state()

            self.run_background(component.start, on_success=started,
                                on_error=start_failed)
            refresh_state()
            return True

        self.cfg.set(cfg_key, False)
        self.toast(label, f"{label} disabled.", "warning")
        refresh_state()
        self.run_background(component.stop)
        return True

    def _sync_shields(self) -> None:
        states = self.shield_states()
        for view in list(self.views.values()):
            try:
                view.sync_shields(states)
            except Exception:
                LOGGER.exception("Shield sync failed for %s", type(view).__name__)

    def reload_realtime(self) -> bool:
        if self.realtime.is_running:
            self.realtime.stop()
        started = self.realtime.start()
        self.cfg.set("shields.realtime", started)
        if not started:
            self.toast("Real-time protection",
                       "Watchers could not be started; check folder permissions.",
                       "error")
        self._sync_shields()
        self._update_sidebar_status()
        return started

    def _update_sidebar_status(self) -> None:
        if not self._shields_ready:
            self.sidebar_status.configure(text="\u25CF  Starting...",
                                          text_color=AMBER)
            return
        states = self.shield_states()
        active = sum(1 for value in states.values() if value)
        total = len(states)
        if active == total:
            self.sidebar_status.configure(text="\u25CF  Fully protected", text_color=GREEN)
        elif active:
            self.sidebar_status.configure(text=f"\u25CF  {active}/{total} shields active",
                                          text_color=AMBER)
        else:
            self.sidebar_status.configure(text="\u25CF  Protection disabled", text_color=RED)

    # ------------------------------------------------------------------
    # Callback wiring
    # ------------------------------------------------------------------
    def _wire_callbacks(self) -> None:
        self.scanner.on_progress = lambda info: self._ui_queue.put(("progress", info))
        self.scanner.on_detection = lambda payload: self._ui_queue.put(("detection", payload))
        self.scanner.on_finished = lambda info: self._ui_queue.put(("finished", info))
        self.scanner.on_log = lambda message: LOGGER.info("scanner: %s", message)

    def set_tray(self, tray: Any) -> None:
        self.tray = tray

    def _on_component_event(self, payload: Dict[str, Any]) -> None:
        try:
            self._event_queue.put_nowait(payload)
        except queue.Full:
            LOGGER.warning("Event queue full, dropping %s", payload.get("type"))

    # ------------------------------------------------------------------
    # Main-thread pump
    # ------------------------------------------------------------------
    def _poll_queues(self) -> None:
        if self._closing:
            return
        latest_progress: Optional[Dict[str, Any]] = None
        processed = 0
        while processed < 250:
            try:
                kind, payload = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            processed += 1
            if kind == "progress":
                # Keep only the newest progress sample. Draining a backlog of
                # per-file updates in one Tk callback makes the window freeze.
                latest_progress = payload
                continue
            try:
                if kind == "detection":
                    self._on_detection(payload)
                elif kind == "finished":
                    self._ensure_view("scan").scan_finished(payload)
                    if self.current_view == "dashboard":
                        self._dashboard_dirty = True
                elif kind == "callback":
                    callback, result = payload
                    if callback:
                        callback(result)
                elif kind == "callback_error":
                    callback, exc = payload
                    if callback:
                        callback(exc)
                    else:
                        self.toast("Background task failed", str(exc), "error")
                elif kind == "toast":
                    self.toast(*payload)
                elif kind == "shield_started":
                    name, started, label = payload
                    if not started:
                        definition = SHIELD_DEFINITIONS.get(name)
                        if definition:
                            self.cfg.set(definition[0], False)
                        LOGGER.warning("%s could not start; disabled", label)
                    self._sync_shields()
                    self._update_sidebar_status()
                elif kind == "shields_ready":
                    self._shields_ready = True
                    self._sync_shields()
                    self._update_sidebar_status()
            except Exception:
                LOGGER.exception("UI queue item failed: %s", kind)
        if latest_progress is not None:
            try:
                self._ensure_view("scan").on_progress(latest_progress)
            except Exception:
                LOGGER.exception("Progress UI update failed")
        processed = 0
        while processed < 100:
            try:
                event = self._event_queue.get_nowait()
            except queue.Empty:
                break
            processed += 1
            try:
                self._handle_event(event)
            except Exception:
                LOGGER.exception("UI event handler failed")
        backlog = (not self._ui_queue.empty()) or (not self._event_queue.empty())
        self.after(40 if backlog else 120, self._poll_queues)

    def _tick(self) -> None:
        if self._closing:
            return
        try:
            # A hidden tray window does not need repainting or database polls.
            if self.winfo_viewable() and self.current_view in (
                    "dashboard", "shields", "network", "database"):
                self._ensure_view(self.current_view).refresh()
                if self.current_view == "dashboard":
                    self._dashboard_dirty = False
            self._update_sidebar_status()
        except Exception:
            LOGGER.exception("Periodic refresh failed")
        self.after(self._refresh_interval(), self._tick)

    def _refresh_interval(self) -> int:
        try:
            return max(250, int(self.cfg.get("ui.refresh_interval_ms", 2000)))
        except (TypeError, ValueError):
            return 2000

    # ------------------------------------------------------------------
    # Event handling
    # ------------------------------------------------------------------
    def _handle_event(self, event: Dict[str, Any]) -> None:
        event_type = str(event.get("type", ""))
        if event_type == "file_threat":
            self._on_detection(event)
            where = "download" if event.get("download") else "file"
            level = "error" if event.get("verdict") == "malicious" else "warning"
            self.toast(f"Threat detected ({where})",
                       f"{event.get('threat_name') or 'Suspicious file'} \u2014 "
                       f"{event.get('path')}", level)
        elif event_type == "usb_detected":
            self._handle_usb(event)
        elif event_type == "usb_scan_finished":
            summary = event.get("summary", {})
            self.toast("USB scan complete",
                       f"{summary.get('files', 0)} files, {summary.get('threats', 0)} "
                       f"threats blocked.", "warning" if summary.get("threats") else "success")
            if self.current_view == "shields":
                self.views["shields"].refresh()
        elif event_type == "ransomware_detected":
            self._handle_ransomware(event)
        elif event_type == "startup_new":
            self._ask_startup(event.get("entry") or {})
        elif event_type == "hosts_modified":
            alert = event.get("alert") or {}
            findings = alert.get("findings") or []
            message = event.get("message", "Hosts file modified")
            if findings:
                message += "\n\n" + "\n".join(findings[:5])
            self.toast("Hosts file alert", message,
                       "critical" if findings else "warning")
        elif event_type == "privacy_access":
            entry = event.get("entry") or {}
            self.toast("Camera / microphone access",
                       f"{entry.get('name')} is using the {entry.get('device')}.",
                       "warning")
        elif event_type == "network_blacklist":
            self.toast("Blacklisted connection", event.get("message", ""), "critical")
        elif event_type == "scheduled_scan_started":
            self.toast("Scheduled scan", event.get("message", ""), "info")
        elif event_type == "signature_update_finished":
            result = event.get("result") or {}
            self.toast("Signature update", result.get("message", ""),
                       "success" if result.get("ok") else "error")
        elif event_type == "error":
            self.toast("Protection notice", event.get("message", ""), "warning")
        elif event_type in ("realtime_started", "realtime_stopped", "usb_guard_started",
                            "usb_guard_stopped", "ransomware_shield_started",
                            "ransomware_shield_stopped", "persistence_started",
                            "persistence_stopped", "hosts_started", "hosts_stopped",
                            "privacy_started", "privacy_stopped", "network_started",
                            "network_stopped", "scheduler_started", "scheduler_stopped"):
            LOGGER.debug("Component event: %s", event_type)
        else:
            LOGGER.debug("Unhandled event: %s", event)

    def _handle_usb(self, event: Dict[str, Any]) -> None:
        mount = str(event.get("mount", ""))
        if not mount:
            return
        if not self.cfg.get("usb.prompt_before_scan", True):
            return
        answer = messagebox.askyesno(
            "Removable drive detected",
            f"A new drive was detected at:\n{mount}\n\nScan it for malware now?")
        if answer:
            self.usb_guard.scan_device(mount)
        else:
            self.toast("USB guard", "Scan skipped. You can start it from the Shields page.",
                       "warning")

    def _handle_ransomware(self, event: Dict[str, Any]) -> None:
        killed = event.get("killed") or []
        culprits = event.get("culprits") or []
        lines = [event.get("message", "Ransomware behaviour detected.")]
        if culprits:
            lines.append("\nSuspected processes:")
            lines.extend(f"  \u2022 {item.get('name')} (pid {item.get('pid')})"
                         for item in culprits[:5])
        if killed:
            lines.append("\nTerminated: " + ", ".join(
                f"{item.get('name')} ({item.get('pid')})" for item in killed))
        else:
            lines.append("\nNo process could be terminated automatically. "
                         "Disconnect the network and run a full scan immediately.")
        self.toast("Ransomware activity blocked", "\n".join(lines), "critical")
        messagebox.showerror("Ransomware activity detected", "\n".join(lines), parent=self)
        if self.current_view in ("dashboard", "shields"):
            self.views[self.current_view].refresh()

    def _ask_startup(self, entry: Dict[str, Any]) -> None:
        entry_id = str(entry.get("id", ""))
        if not entry_id or entry_id in self._open_dialogs:
            return
        if not self.winfo_viewable():
            self.toast("Startup entry pending",
                       f"{entry.get('name')} awaits your Allow/Block decision in Shields.",
                       "warning")
            return
        self._open_dialogs.add(entry_id)
        dialog = ctk.CTkToplevel(self)
        dialog.title("New startup entry")
        dialog.geometry("600x330")
        dialog.configure(fg_color=BG)
        dialog.transient(self)
        dialog.grab_set()
        dialog.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(dialog, text="Startup persistence detected",
                     font=font(18, "bold"), text_color=TEXT).grid(
            row=0, column=0, sticky="w", padx=24, pady=(22, 4))
        ctk.CTkLabel(dialog,
                     text="A program wants to start automatically with Windows. "
                          "Allow it only if you recognise it.",
                     font=font(11), text_color=MUTED, justify="left",
                     wraplength=540).grid(row=1, column=0, sticky="w", padx=24)
        details = ctk.CTkTextbox(dialog, height=110, fg_color=SURFACE_ALT,
                                 border_color=BORDER, border_width=1, font=font(10),
                                 text_color=TEXT)
        details.grid(row=2, column=0, sticky="ew", padx=24, pady=(14, 0))
        details.insert("1.0", f"Name: {entry.get('name')}\n"
                              f"Location: {entry.get('location')}\n"
                              f"Command: {entry.get('command')}")
        details.configure(state="disabled")

        buttons = ctk.CTkFrame(dialog, fg_color="transparent")
        buttons.grid(row=3, column=0, sticky="e", padx=24, pady=18)

        def decide(decision: str) -> None:
            ok, message = self.persistence.apply_decision(entry_id, decision)
            self._open_dialogs.discard(entry_id)
            dialog.destroy()
            self.toast("Startup guard", message, "success" if ok else "error")
            if self.current_view == "shields":
                self.views["shields"].refresh()

        ctk.CTkButton(buttons, text="Block", width=110, height=34,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER, text_color=RED,
                      font=font(11, "bold"),
                      command=lambda: decide("block")).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(buttons, text="Allow", width=110, height=34,
                      fg_color=SUCCESS_SOFT, hover_color=SUCCESS_HOVER, text_color=GREEN,
                      font=font(11, "bold"),
                      command=lambda: decide("allow")).grid(row=0, column=1)

        def on_dialog_close() -> None:
            self._open_dialogs.discard(entry_id)
            dialog.destroy()

        dialog.protocol("WM_DELETE_WINDOW", on_dialog_close)
        dialog.after(120, dialog.lift)

    def _on_detection(self, payload: Dict[str, Any]) -> None:
        try:
            self._ensure_view("scan").add_detection(payload)
        except Exception:
            LOGGER.exception("Could not add detection to the scan view")
        if self.current_view == "dashboard":
            # Let the periodic tick refresh once instead of rebuilding the
            # dashboard table for every detection in a burst.
            self._dashboard_dirty = True

    # ------------------------------------------------------------------
    # Notifications
    # ------------------------------------------------------------------
    def toast(self, title: str, message: str, level: str = "info") -> None:
        if threading.current_thread() is not threading.main_thread():
            self._ui_queue.put(("toast", (title, message, level)))
            return
        if not self.winfo_viewable():
            if not self.cfg.get("ui.show_notifications", True):
                return
            if self.tray is not None:
                try:
                    self.tray.notify(message, title)
                    return
                except Exception:
                    LOGGER.debug("Tray notification failed", exc_info=True)
            return
        colors = {"info": ACCENT, "success": GREEN, "warning": AMBER,
                  "error": RED, "critical": RED}
        color = colors.get(level, ACCENT)
        toast = tk.Toplevel(self)
        toast.overrideredirect(True)
        toast.attributes("-topmost", True)
        try:
            toast.attributes("-alpha", 0.97)
        except tk.TclError:
            pass
        frame = tk.Frame(toast, bg=SURFACE, highlightbackground=color,
                         highlightthickness=1)
        frame.pack(fill="both", expand=True)
        tk.Frame(frame, bg=color, width=4).pack(side="left", fill="y")
        body = tk.Frame(frame, bg=SURFACE)
        body.pack(side="left", fill="both", expand=True, padx=12, pady=10)
        tk.Label(body, text=title, bg=SURFACE, fg=TEXT,
                 font=(font(11).cget("family"), 11, "bold"),
                 anchor="w", justify="left").pack(fill="x")
        tk.Label(body, text=message[:400], bg=SURFACE, fg=MUTED,
                 font=(font(10).cget("family"), 9), anchor="w", justify="left",
                 wraplength=330).pack(fill="x", pady=(3, 0))
        toast.update_idletasks()
        width = 380
        height = max(80, toast.winfo_reqheight())
        index = len(self._toasts)
        x = max(10, self.winfo_screenwidth() - width - 24)
        y = max(10, self.winfo_screenheight() - height - 70 - index * (height + 10))
        toast.geometry(f"{width}x{height}+{x}+{y}")
        self._toasts.append(toast)
        timeout = 15000 if level in ("critical", "error") else 7000

        def dismiss() -> None:
            if toast in self._toasts:
                self._toasts.remove(toast)
            try:
                toast.destroy()
            except tk.TclError:
                pass
            self._reflow_toasts()

        toast.after(timeout, dismiss)
        toast.bind("<Button-1>", lambda _event: dismiss())

    def _reflow_toasts(self) -> None:
        for index, toast in enumerate(self._toasts):
            try:
                height = toast.winfo_height() or 90
                x = max(10, self.winfo_screenwidth() - 404)
                y = max(10, self.winfo_screenheight() - height - 70 - index * (height + 10))
                toast.geometry(f"+{x}+{y}")
            except tk.TclError:
                continue

    # ------------------------------------------------------------------
    # Actions used by the views
    # ------------------------------------------------------------------
    def start_scan(self, scan_type: str = "quick",
                   paths: Optional[List[str]] = None) -> bool:
        if self.scanner.is_running:
            self.toast("Scan in progress", "Stop the current scan first.", "warning")
            return False
        started = self.scanner.start(scan_type=scan_type, paths=paths)
        if started:
            self.show_view("scan")
            self.toast("Scan started", f"{scan_type.capitalize()} scan is running.",
                       "info")
        else:
            self.toast("Scan", "No scannable paths were found.", "warning")
        return started

    def run_signature_update(self, source: Optional[str] = None) -> None:
        self.toast("Signature update", "Checking the signature feed...", "info")
        self.run_background(lambda: self.updater.update_signatures(source),
                            on_success=self._update_finished)

    def run_yara_update(self, source: Optional[str] = None) -> None:
        self.toast("YARA update", "Checking the YARA rule feed...", "info")
        self.run_background(lambda: self.updater.update_yara(source),
                            on_success=self._yara_finished)

    def import_signatures(self, path: str) -> None:
        self.run_background(lambda: self.updater.update_signatures(path),
                            on_success=self._update_finished)

    def import_smadav_dialog(self) -> None:
        path = filedialog.askopenfilename(
            title="Import Smadav hash list",
            filetypes=[("Smadav hash lists", "*.json *.csv *.txt *.hash *.md5 *.sha1 *.sha256"),
                       ("Smadav database", "*.loov"),
                       ("All files", "*.*")])
        if path:
            self.import_smadav(path)

    def import_smadav(self, path: str) -> None:
        self.toast("Smadav", f"Importing {Path(path).name}...", "info")
        self.run_background(lambda: self.smadav.import_hash_list(Path(path)),
                            on_success=self._smadav_finished)

    def _smadav_finished(self, result: Dict[str, Any]) -> None:
        self.toast("Smadav", result.get("message", ""),
                   "success" if result.get("ok") else "error")
        if self.current_view in ("dashboard", "database"):
            self.views[self.current_view].refresh()

    def _update_finished(self, result: Dict[str, Any]) -> None:
        self.toast("Signature update", result.get("message", ""),
                   "success" if result.get("ok") else "error")
        if self.current_view in ("dashboard", "database"):
            self.views[self.current_view].refresh()

    def _yara_finished(self, result: Dict[str, Any]) -> None:
        self.toast("YARA update", result.get("message", ""),
                   "success" if result.get("ok") else "error")
        if self.current_view in ("dashboard", "database"):
            self.views[self.current_view].refresh()

    def run_clamav_update(self, force_download: bool = False) -> None:
        self.toast("ClamAV database",
                   "Updating ClamAV signatures. Large downloads can take several minutes.",
                   "info")
        self.run_background(lambda: self.clamav.update(force_download=force_download),
                            on_success=self._clamav_finished)

    def _clamav_finished(self, result: Dict[str, Any]) -> None:
        self.toast("ClamAV database", result.get("message", ""),
                   "success" if result.get("ok") else "error")
        if self.current_view in ("dashboard", "database"):
            self.views[self.current_view].refresh()

    def run_all_updates(self) -> None:
        self.toast("Database update", "Updating local signatures, YARA and ClamAV...",
                   "info")

        def task() -> Dict[str, Any]:
            signatures = self.updater.update_signatures()
            yara = self.updater.update_yara()
            clamav = self.clamav.update()
            ok = bool(signatures.get("ok") or yara.get("ok") or clamav.get("ok"))
            messages = [str(item.get("message", "")) for item in
                        (signatures, yara, clamav) if item.get("message")]
            return {"ok": ok, "signatures": signatures, "yara": yara,
                    "clamav": clamav,
                    "message": "; ".join(messages) or "No update completed"}

        self.run_background(task, on_success=self._all_updates_finished)

    def _all_updates_finished(self, result: Dict[str, Any]) -> None:
        self.toast("Database update", result.get("message", ""),
                   "success" if result.get("ok") else "error")
        if self.current_view in ("dashboard", "database"):
            self.views[self.current_view].refresh()

    def import_clamav_dialog(self) -> None:
        path = filedialog.askopenfilename(
            title="Import ClamAV database",
            filetypes=[("ClamAV databases", "*.cvd *.cld *.hdb *.hsb *.mdb *.msb *.hdu *.hsu"),
                       ("All files", "*.*")])
        if not path:
            return
        self.toast("ClamAV import", f"Importing {Path(path).name}...", "info")
        self.run_background(lambda: self.clamav.import_file(Path(path)),
                            on_success=self._clamav_finished)

    def purge_clamav_hashes(self) -> None:
        removed = self.clamav.purge_imported()
        self.toast("ClamAV", f"Removed {removed:,} imported hashes.", "success")
        if self.current_view in ("dashboard", "database"):
            self.views[self.current_view].refresh()

    def test_virustotal(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        def on_error(exc: Exception) -> None:
            callback({"ok": False, "message": str(exc)})

        self.run_background(self.cloud.test_connection, on_success=callback,
                            on_error=on_error)

    def run_background(self, function: Callable[[], Any],
                       on_success: Optional[Callable[[Any], None]] = None,
                       on_error: Optional[Callable[[Exception], None]] = None) -> None:
        def runner() -> None:
            try:
                result = function()
            except Exception as exc:
                LOGGER.exception("Background task failed")
                self._ui_queue.put(("callback_error", (on_error, exc)))
            else:
                self._ui_queue.put(("callback", (on_success, result)))

        threading.Thread(target=runner, name="BackgroundTask", daemon=True).start()

    def add_whitelist_path(self, path: str) -> tuple[bool, str]:
        try:
            sha256, _md5, _size = Detector.hash_file(path)
        except (OSError, PermissionError) as exc:
            return False, f"Could not read file: {exc}"
        resolved = str(Path(path).resolve())
        if self.db.add_whitelist(file_hash=sha256, path=resolved, reason="user"):
            return True, f"Whitelisted {Path(path).name}"
        return False, "Could not save whitelist entry"

    def open_path(self, path: Path) -> None:
        try:
            if config.IS_WINDOWS:
                os.startfile(str(path))  # type: ignore[attr-defined]
            elif config.IS_MACOS:
                subprocess.Popen(["open", str(path)])
            else:
                subprocess.Popen(["xdg-open", str(path)])
        except Exception as exc:
            self.toast("Open folder", str(exc), "error")

    def open_url(self, url: str) -> None:
        if not url:
            return
        try:
            webbrowser.open(url, new=2)
        except Exception as exc:
            self.toast("Open link", str(exc), "error")

    def _set_update_status(self, text: str, color: str = MUTED) -> None:
        view = self.views.get("settings")
        label = getattr(view, "app_update_status", None)
        if label is None:
            return
        try:
            label.configure(text=text, text_color=color)
        except tk.TclError:
            pass

    def check_app_update(self) -> None:
        self.toast("Application update",
                   "Checking GitHub for the latest An AV release...", "info")
        self._set_update_status("Checking GitHub releases...", AMBER)
        self.run_background(
            self.app_updater.check,
            on_success=self._app_update_checked,
            on_error=lambda exc: self.toast(
                "Application update", f"Update check failed: {exc}", "error"))

    def _app_update_checked(self, result: Dict[str, Any]) -> None:
        if not result.get("ok"):
            message = str(result.get("message", "Update check failed."))
            self._set_update_status(message, RED)
            self.toast("Application update", message, "error")
            return
        current = str(result.get("current", config.APP_VERSION))
        if not result.get("available"):
            message = f"An AV {current} is up to date."
            self._set_update_status(message, GREEN)
            self.toast("Application update", message, "success")
            return

        latest = str(result.get("latest", "new release"))
        notes = str(result.get("notes") or "").strip()
        if len(notes) > 600:
            notes = notes[:600].rstrip() + "..."
        can_install = bool(result.get("installer_url")) and config.IS_WINDOWS
        lines = [f"An AV {latest} is available.", f"Installed version: {current}"]
        if notes:
            lines.extend(["", notes])
        lines.extend(["", "Download and install the update now?" if can_install
                      else "Open the release page?"])
        self._set_update_status(f"An AV {latest} is available.", AMBER)
        if messagebox.askyesno("Application update", "\n".join(lines)):
            if can_install:
                self.download_app_update(result)
            else:
                self.open_url(self.app_updater.release_page(result))

    def download_app_update(self, info: Dict[str, Any]) -> None:
        self.toast("Application update",
                   "Downloading and verifying the installer...", "info")
        self._set_update_status("Downloading installer...", AMBER)
        self.run_background(
            lambda: self.app_updater.download_installer(info),
            on_success=self._app_update_downloaded,
            on_error=lambda exc: self.toast(
                "Application update", f"Download failed: {exc}", "error"))

    def _app_update_downloaded(self, result: Dict[str, Any]) -> None:
        if not result.get("ok"):
            message = str(result.get("message", "Download failed."))
            self._set_update_status(message, RED)
            self.toast("Application update", message, "error")
            return
        path = str(result.get("path") or "")
        digest = str(result.get("sha256") or "")
        self._set_update_status("Installer downloaded and verified.", GREEN)
        self.toast("Application update",
                   "Installer downloaded and SHA-256 verified.", "success")
        if not messagebox.askyesno(
                "Application update",
                f"Installer downloaded and verified.\n\n{path}\n\n"
                "Launch the installer now? Close An AV when the setup wizard asks."):
            return
        ok, message = self.app_updater.launch_installer(path, expected_sha256=digest)
        self.toast("Application update", message, "success" if ok else "error")
        if ok:
            self._set_update_status("Installer launched. Finish setup, then restart An AV.",
                                    GREEN)

    def restart_as_admin(self) -> None:
        if not config.IS_WINDOWS:
            self.toast("Administrator",
                       "Restart the application with sudo to gain full privileges.",
                       "info")
            return
        try:
            import ctypes

            if getattr(sys, "frozen", False):
                parameters = ""
            else:
                parameters = subprocess.list2cmdline(
                    [str(Path(config.BASE_DIR) / "main.py")])
            result = ctypes.windll.shell32.ShellExecuteW(  # type: ignore[attr-defined]
                None, "runas", sys.executable, parameters, str(config.BASE_DIR), 1)
            if int(result) <= 32:
                self.toast("Administrator", "Elevation was cancelled or failed.", "warning")
                return
            self.shutdown()
        except Exception as exc:
            self.toast("Administrator", f"Could not elevate: {exc}", "error")

    def apply_ui_settings(self) -> None:
        if self.cfg.get("ui.close_to_tray", True) and self.tray is None:
            self.toast("System tray",
                       "Tray icon is unavailable; closing the window will exit.",
                       "warning")

    # ------------------------------------------------------------------
    # Shutdown
    # ------------------------------------------------------------------
    def on_close(self) -> None:
        if self._closing:
            return
        if self.cfg.get("ui.close_to_tray", True) and self.tray is not None:
            self.withdraw()
            try:
                self.tray.notify("An AV is still protecting this computer.",
                                 "Running in the background")
            except Exception:
                LOGGER.debug("Tray notification failed", exc_info=True)
            return
        self.shutdown()

    def show_from_tray(self) -> None:
        try:
            self.deiconify()
            self.state("normal")
            self.lift()
            self.focus_force()
            self.show_view(self.current_view)
        except tk.TclError:
            pass

    def ui_call(self, function: Callable[[], None]) -> None:
        """Schedule a callable on the Tk main thread from any thread."""
        self._ui_queue.put(("callback", (lambda _result: function(), None)))

    def shutdown(self) -> None:
        if self._closing:
            return
        self._closing = True
        LOGGER.info("Shutting down An AV")
        for component in (self.scanner, self.scheduler, self.realtime, self.usb_guard,
                          self.ransomware, self.persistence, self.hosts_shield,
                          self.privacy, self.network):
            try:
                if hasattr(component, "stop"):
                    component.stop()
            except Exception:
                LOGGER.exception("Failed to stop %s", type(component).__name__)
        if self.tray is not None:
            try:
                self.tray.stop()
            except Exception:
                LOGGER.debug("Tray stop failed", exc_info=True)
        try:
            self.db.close_all()
        except Exception:
            pass
        try:
            self.destroy()
        except tk.TclError:
            pass
