"""Application pages: dashboard, scan, quarantine, shields, network, tools,
logs and settings."""

from __future__ import annotations

import csv
import os
import time
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any, Dict, List, Optional

import customtkinter as ctk

import config
from core.scanner import is_boot_scan_registered, register_boot_scan, unregister_boot_scan
from ui.components import (
    ACCENT, ACCENT_BRIGHT, ACCENT_HOVER, ACCENT_SOFT, AMBER, BORDER,
    DANGER_HOVER, DANGER_SOFT, GLASS_HIGHLIGHT, GREEN, MUTED, ON_ACCENT,
    PURPLE, RED, SUCCESS_HOVER,
    SUCCESS_SOFT, SURFACE, SURFACE_ALT, SURFACE_HOVER, TEXT, WARN_HOVER, WARN_SOFT,
    Card, DataTable, ScanProgressPanel, StatCard, StatusPill, ToggleRow,
    WaterRibbon, font, human_bytes, mono, shorten,
)


def _fmt_ts(value: Any) -> str:
    text = str(value or "")
    return text.replace("T", " ").replace("+00:00", "").replace("Z", "")[:19]


class BaseView(ctk.CTkFrame):
    title = ""
    subtitle = ""
    eyebrow = "AN AV / SECURITY"

    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        header.grid_columnconfigure(1, weight=1)
        ctk.CTkFrame(header, width=3, height=46, fg_color=ACCENT_BRIGHT,
                     corner_radius=2).grid(row=0, column=0, rowspan=3,
                                           padx=(0, 12), sticky="ns")
        ctk.CTkLabel(header, text=self.eyebrow.upper(), font=font(9, "bold"),
                     text_color=ACCENT_BRIGHT, anchor="w").grid(
            row=0, column=1, sticky="w")
        ctk.CTkLabel(header, text=self.title, font=font(25, "bold"),
                     text_color=TEXT, anchor="w").grid(row=1, column=1, sticky="w")
        ctk.CTkLabel(header, text=self.subtitle, font=font(10), text_color=MUTED,
                     anchor="w").grid(row=2, column=1, sticky="w")
        self.header_right = ctk.CTkFrame(header, fg_color="transparent")
        self.header_right.grid(row=0, column=2, rowspan=3, sticky="e", padx=(12, 0))
        self.content = ctk.CTkFrame(self, fg_color="transparent")
        self.content.grid(row=1, column=0, sticky="nsew")
        self.content.grid_columnconfigure(0, weight=1)
        self.build()

    def build(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def refresh(self) -> None:
        return None

    def sync_shields(self, states: Dict[str, bool]) -> None:
        return None


class DashboardView(BaseView):
    title = "Security Dashboard"
    subtitle = "A live view of your endpoint protection and threat intelligence"
    eyebrow = "AN AV / OVERVIEW"

    def build(self) -> None:
        self.status_pill = StatusPill(self.header_right, "Checking...", AMBER)
        self.status_pill.pack(anchor="e")

        self.content.grid_rowconfigure(0, weight=1)
        scroll = ctk.CTkScrollableFrame(self.content, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        hero = ctk.CTkFrame(scroll, fg_color=SURFACE, corner_radius=16,
                            border_width=1, border_color=BORDER)
        hero.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        hero.grid_columnconfigure(2, weight=1)

        badge = ctk.CTkFrame(hero, width=66, height=66, fg_color=ACCENT_SOFT,
                             corner_radius=18)
        badge.grid(row=0, column=0, rowspan=2, padx=(18, 14), pady=18)
        badge.grid_propagate(False)
        hero_image = self.app._icon_image(48)
        if hero_image is not None:
            self.hero_badge = ctk.CTkLabel(badge, text="", image=hero_image)
        else:
            self.hero_badge = ctk.CTkLabel(badge, text="\u25C6",
                                           font=font(30, "bold"),
                                           text_color=ACCENT_BRIGHT)
        self.hero_badge.place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkLabel(hero, text="ENDPOINT PROTECTION", font=font(9, "bold"),
                     text_color=ACCENT_BRIGHT, anchor="w").grid(
            row=0, column=2, sticky="sw", pady=(18, 0))
        self.hero_title = ctk.CTkLabel(hero, text="Protection is active",
                                       font=font(21, "bold"), text_color=TEXT,
                                       anchor="w")
        self.hero_title.grid(row=1, column=2, sticky="nw")
        self.hero_subtitle = ctk.CTkLabel(
            hero, text="All shields are ready. Run a smart scan to check this device.",
            font=font(10), text_color=MUTED, anchor="w", justify="left")
        self.hero_subtitle.grid(row=2, column=2, sticky="nw", pady=(2, 18))

        hero_actions = ctk.CTkFrame(hero, fg_color="transparent")
        hero_actions.grid(row=0, column=3, rowspan=3, sticky="e", padx=(12, 18))
        ctk.CTkButton(hero_actions, text="Smart scan", width=128, height=34,
                      corner_radius=9, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                      text_color=ON_ACCENT, font=font(11, "bold"),
                      command=lambda: self.app.start_scan("quick")).grid(
            row=0, column=0, padx=(0, 8))
        ctk.CTkButton(hero_actions, text="Update database", width=142, height=34,
                      corner_radius=9, fg_color=SURFACE_ALT,
                      hover_color=SURFACE_HOVER, text_color=TEXT,
                      font=font(11, "bold"),
                      command=lambda: self.app.show_view("database")).grid(
            row=0, column=1)
        ctk.CTkButton(hero_actions, text="Update app", width=112, height=34,
                      corner_radius=9, fg_color=SURFACE_ALT,
                      hover_color=SURFACE_HOVER, text_color=ACCENT_BRIGHT,
                      font=font(11, "bold"),
                      command=self.app.check_app_update).grid(
            row=0, column=2, padx=(8, 0))

        self.hero_water = WaterRibbon(hero, height=40, background=SURFACE)
        self.hero_water.grid(row=3, column=0, columnspan=4, sticky="ew",
                             padx=18, pady=(0, 10))

        stats = ctk.CTkFrame(scroll, fg_color="transparent")
        stats.grid(row=1, column=0, sticky="ew")
        for index in range(4):
            stats.grid_columnconfigure(index, weight=1, uniform="stats")
        self.cards = {
            "threats": StatCard(stats, "Threats blocked", "0", "0 today", RED, "\u26A0"),
            "scanned": StatCard(stats, "Files scanned", "0", "last scan", ACCENT, "\u25A3"),
            "quarantine": StatCard(stats, "In quarantine", "0", "isolated files", AMBER, "\u25A3"),
            "signatures": StatCard(stats, "Signatures", "0", "local + ClamAV", GREEN, "\u25C8"),
        }
        for index, card in enumerate(self.cards.values()):
            card.grid(row=0, column=index, sticky="nsew", padx=(0 if index == 0 else 6, 0))

        body = ctk.CTkFrame(scroll, fg_color="transparent")
        body.grid(row=2, column=0, sticky="nsew", pady=(14, 0))
        body.grid_columnconfigure(0, weight=3, uniform="body")
        body.grid_columnconfigure(1, weight=2, uniform="body")
        body.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(body, fg_color="transparent")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(1, weight=1)

        modules = Card(left, "Protection modules", "Enable or disable each defence layer")
        modules.grid(row=0, column=0, sticky="ew")
        modules.body.grid_columnconfigure(0, weight=1)
        self.toggles: Dict[str, ToggleRow] = {}
        definitions = [
            ("realtime", "Real-time protection",
             "Scans new and modified files, including browser downloads"),
            ("usb_guard", "USB & removable drives",
             "Scans flash drives and blocks autorun worms"),
            ("ransomware_shield", "Anti-ransomware canaries",
             "Honeypot files detect and stop encryption bursts"),
            ("persistence_guard", "Startup persistence guard",
             "Watches registry Run keys and Startup folders"),
            ("hosts_shield", "Hosts file & DNS shield",
             "Blocks DNS hijacking of banking and security sites"),
            ("privacy_guard", "Camera & microphone monitor",
             "Alerts when unknown apps capture audio or video"),
            ("network_monitor", "Network monitor",
             "Flags connections to blacklisted addresses"),
        ]
        for index, (name, label, description) in enumerate(definitions):
            row = ToggleRow(
                modules.body, name, label, description,
                enabled=self.app.shield_state(name),
                command=lambda value, key=name: self.app.set_shield(key, value))
            row.grid(row=index, column=0, sticky="ew")
            self.toggles[name] = row

        recent = Card(left, "Recent detections", "Latest findings across every module")
        recent.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        recent.body.grid_rowconfigure(0, weight=1)
        self.recent_table = DataTable(recent.body, [
            {"key": "time", "title": "Time", "width": 120, "stretch": False},
            {"key": "verdict", "title": "Verdict", "width": 90, "stretch": False},
            {"key": "threat", "title": "Threat", "width": 150},
            {"key": "path", "title": "File", "width": 320},
        ], height=6, tag_colors={"malicious": RED, "suspicious": AMBER})
        self.recent_table.grid(row=0, column=0, sticky="nsew")

        right = ctk.CTkFrame(body, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=1)

        actions = Card(right, "Quick actions", "Common tasks")
        actions.grid(row=0, column=0, sticky="ew")
        actions.body.grid_columnconfigure(0, weight=1)
        buttons = [
            ("Quick scan", ACCENT, ACCENT_HOVER,
             lambda: self.app.start_scan("quick")),
            ("Full system scan", SURFACE_ALT, SURFACE_HOVER, self._full_scan),
            ("Database & updates", SURFACE_ALT, SURFACE_HOVER,
             lambda: self.app.show_view("database")),
            ("Open security tools", SURFACE_ALT, SURFACE_HOVER,
             lambda: self.app.show_view("tools")),
        ]
        for index, (label, color, hover, command) in enumerate(buttons):
            ctk.CTkButton(actions.body, text=label, height=34, corner_radius=9,
                          fg_color=color, hover_color=hover,
                          text_color=ON_ACCENT if color == ACCENT else TEXT,
                          font=font(11, "bold"),
                          command=command).grid(row=index, column=0, sticky="ew", pady=4)

        system = Card(right, "System status", "Engine, intelligence and privilege information")
        system.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        system.body.grid_columnconfigure(1, weight=1)
        self.system_labels: Dict[str, ctk.CTkLabel] = {}
        rows = [
            ("platform", "Platform"), ("admin", "Privileges"), ("signatures", "Signatures"),
            ("clamav", "ClamAV DB"), ("yara", "YARA rules"), ("vt", "VirusTotal"),
            ("last_scan", "Last scan"), ("database", "Database"),
        ]
        for index, (key, label) in enumerate(rows):
            ctk.CTkLabel(system.body, text=label, font=font(10), text_color=MUTED,
                         anchor="w").grid(row=index, column=0, sticky="w", pady=3)
            value = ctk.CTkLabel(system.body, text="\u2014", font=font(10, "bold"),
                                 text_color=TEXT, anchor="e", wraplength=260,
                                 justify="right")
            value.grid(row=index, column=1, sticky="e", pady=3)
            self.system_labels[key] = value

    def _full_scan(self) -> None:
        if messagebox.askyesno("Full system scan",
                               "A full scan can take a long time. Start it now?"):
            self.app.start_scan("full")

    def refresh(self) -> None:
        stats = self.app.db.detection_stats()
        quarantine = self.app.db.quarantine_count()
        signatures = self.app.db.signature_count()
        clamav = self.app.db.signature_count("clamav")
        last_scan = self.app.db.last_scan()
        threats = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
        self.cards["threats"].update_value(threats, f"{stats.get('today', 0)} today")
        self.cards["scanned"].update_value(
            f"{int(last_scan['files']):,}" if last_scan else "0",
            f"{last_scan['scan_type']} scan" if last_scan else "no scan yet")
        self.cards["quarantine"].update_value(quarantine, "isolated files")
        self.cards["signatures"].update_value(
            f"{signatures:,}", f"{clamav:,} from ClamAV")

        rows = []
        for entry in self.app.db.list_detections(limit=8):
            reasons = entry.get("reasons") or []
            threat = reasons[0] if reasons else entry.get("engine", "Heuristic")
            rows.append({
                "time": _fmt_ts(entry.get("ts")),
                "verdict": str(entry.get("verdict", "")).upper(),
                "threat": shorten(threat, 42),
                "path": shorten(entry.get("path", ""), 60),
            })
        self.recent_table.set_rows(rows, tag_fn=lambda row: row["verdict"].lower())

        states = self.app.shield_states()
        active = sum(1 for value in states.values() if value)
        if active == len(states):
            self.status_pill.set("Fully protected", GREEN)
            self.hero_title.configure(text="Protection is active")
            self.hero_subtitle.configure(
                text="All shields are ready. Run a smart scan to check this device.")
        elif active:
            self.status_pill.set(f"{active}/{len(states)} shields active", AMBER)
            self.hero_title.configure(text="Some shields need attention")
            self.hero_subtitle.configure(
                text="Enable every protection module for complete coverage.")
        else:
            self.status_pill.set("Protection disabled", RED)
            self.hero_title.configure(text="Protection is disabled")
            self.hero_subtitle.configure(
                text="Turn on the shields below before browsing or opening files.")

        self.system_labels["platform"].configure(text=config.platform_name())
        self.system_labels["admin"].configure(
            text="Administrator" if config.is_admin() else "Standard user",
            text_color=GREEN if config.is_admin() else AMBER)
        self.system_labels["signatures"].configure(text=f"{signatures:,} hashes")
        self.system_labels["clamav"].configure(
            text=f"{clamav:,} imported" if clamav else "not imported",
            text_color=GREEN if clamav else AMBER)
        yara_status = self.app.detector.yara_status
        self.system_labels["yara"].configure(
            text=("loaded" if yara_status.get("loaded") else
                  (yara_status.get("error") or "unavailable")),
            text_color=GREEN if yara_status.get("loaded") else AMBER)
        self.system_labels["vt"].configure(
            text="enabled" if self.app.cloud.enabled else "disabled",
            text_color=GREEN if self.app.cloud.enabled else MUTED)
        self.system_labels["last_scan"].configure(
            text=(f"{last_scan['scan_type']} \u2022 {_fmt_ts(last_scan['ts'])}"
                  if last_scan else "never"))
        self.system_labels["database"].configure(text=str(config.DB_FILE))

    def sync_shields(self, states: Dict[str, bool]) -> None:
        for name, toggle in self.toggles.items():
            toggle.set(states.get(name, False), notify=False)


class ScanView(BaseView):
    title = "Scanning"
    subtitle = "Quick, full, custom and logon-time scans with live progress"

    def build(self) -> None:
        self.status_pill = StatusPill(self.header_right, "Idle", MUTED)
        self.status_pill.pack(anchor="e")
        self._session_rows: List[Dict[str, Any]] = []
        self.content.grid_rowconfigure(2, weight=1)

        options = Card(self.content, "Scan options", "Choose a scan profile and start")
        options.grid(row=0, column=0, sticky="ew")
        options.body.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(options.body, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew")
        top.grid_columnconfigure(1, weight=1)
        self.scan_type = ctk.CTkSegmentedButton(
            top, values=["Quick", "Full", "Custom", "Boot"], font=font(11, "bold"),
            selected_color=ACCENT, selected_hover_color=ACCENT_HOVER,
            unselected_color=SURFACE_ALT, unselected_hover_color=SURFACE_HOVER,
            text_color=TEXT, command=self._on_type_change)
        self.scan_type.set("Quick")
        self.scan_type.grid(row=0, column=0, sticky="w")
        self.start_button = ctk.CTkButton(top, text="Start scan", width=140, height=32,
                                          corner_radius=8, fg_color=ACCENT,
                                          hover_color=ACCENT_HOVER,
                                          font=font(12, "bold"), command=self._start)
        self.start_button.grid(row=0, column=2, padx=(10, 0))

        paths = ctk.CTkFrame(options.body, fg_color="transparent")
        paths.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        paths.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(paths, text="Custom path", font=font(10), text_color=MUTED,
                     width=80, anchor="w").grid(row=0, column=0, sticky="w")
        self.path_entry = ctk.CTkEntry(paths, placeholder_text="Select a folder or file to scan",
                                       height=32, fg_color=SURFACE_ALT,
                                       border_color=BORDER, font=font(11))
        self.path_entry.grid(row=0, column=1, sticky="ew", padx=(8, 8))
        self.browse_button = ctk.CTkButton(paths, text="Browse", width=90, height=32,
                                           fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                                           text_color=TEXT, font=font(11),
                                           command=self._browse)
        self.browse_button.grid(row=0, column=2)
        self._on_type_change("Quick")

        boot = ctk.CTkFrame(options.body, fg_color="transparent")
        boot.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        boot.grid_columnconfigure(2, weight=1)
        ctk.CTkLabel(boot, text="Logon scan", font=font(10), text_color=MUTED,
                     width=80, anchor="w").grid(row=0, column=0, sticky="w")
        self.boot_button = ctk.CTkButton(boot, text="Schedule at next logon", width=170,
                                         height=30, fg_color=SURFACE_ALT,
                                         hover_color=SURFACE_HOVER, text_color=TEXT,
                                         font=font(11), command=self._schedule_boot)
        self.boot_button.grid(row=0, column=1, sticky="w", padx=(8, 8))
        self.boot_status = ctk.CTkLabel(boot, text="", font=font(10), text_color=MUTED,
                                        anchor="w")
        self.boot_status.grid(row=0, column=2, sticky="w")
        self._refresh_boot_status()

        self.progress_panel = ScanProgressPanel(self.content, on_pause=self._toggle_pause,
                                                on_stop=self._stop)
        self.progress_panel.grid(row=1, column=0, sticky="ew", pady=(14, 0))

        results = Card(self.content, "Detections in this session",
                       "Threats are quarantined automatically when enabled")
        results.grid(row=2, column=0, sticky="nsew", pady=(14, 0))
        results.body.grid_rowconfigure(0, weight=1)
        self.table = DataTable(results.body, [
            {"key": "verdict", "title": "Verdict", "width": 90, "stretch": False},
            {"key": "threat", "title": "Threat", "width": 180},
            {"key": "path", "title": "File", "width": 420},
            {"key": "score", "title": "Score", "width": 60, "stretch": False, "anchor": "center"},
            {"key": "action", "title": "Action", "width": 110, "stretch": False},
        ], height=7, tag_colors={"malicious": RED, "suspicious": AMBER})
        self.table.grid(row=0, column=0, sticky="nsew")

    def _on_type_change(self, value: str) -> None:
        custom = value.lower() == "custom"
        state = "normal" if custom else "disabled"
        self.path_entry.configure(state=state)
        self.browse_button.configure(state=state)

    def _browse(self) -> None:
        choice = messagebox.askyesnocancel(
            "Custom scan", "Yes: choose a folder\nNo: choose a single file")
        if choice is None:
            return
        path = filedialog.askdirectory() if choice else filedialog.askopenfilename()
        if path:
            self.path_entry.delete(0, "end")
            self.path_entry.insert(0, path)

    def _start(self) -> None:
        if self.app.scanner.is_running:
            self.app.toast("Scan already running", "Stop the current scan first.", "warning")
            return
        scan_type = self.scan_type.get().lower()
        paths = None
        if scan_type == "custom":
            raw = self.path_entry.get().strip()
            if not raw or not os.path.exists(raw):
                self.app.toast("Path required", "Select an existing file or folder.", "error")
                return
            paths = [raw]
        self._session_rows.clear()
        self.table.set_rows([])
        if self.app.start_scan(scan_type, paths):
            self.status_pill.set("Starting", ACCENT)

    def _toggle_pause(self) -> None:
        self.app.scanner.toggle_pause()

    def _stop(self) -> None:
        self.app.scanner.stop()

    def _schedule_boot(self) -> None:
        if is_boot_scan_registered():
            ok, message = unregister_boot_scan()
        else:
            ok, message = register_boot_scan()
        self.app.toast("Startup scan", message, "success" if ok else "error")
        self._refresh_boot_status()

    def _refresh_boot_status(self) -> None:
        if is_boot_scan_registered():
            self.boot_status.configure(text="Scheduled for the next logon",
                                       text_color=GREEN)
            self.boot_button.configure(text="Remove logon scan")
        else:
            self.boot_status.configure(text="Not scheduled", text_color=MUTED)
            self.boot_button.configure(text="Schedule at next logon")

    def on_progress(self, info: Dict[str, Any]) -> None:
        self.progress_panel.update_progress(info)
        status = str(info.get("status", "idle"))
        colors = {"running": ACCENT, "preparing": ACCENT, "paused": AMBER,
                  "completed": GREEN, "stopped": MUTED, "error": RED,
                  "stopping": AMBER, "idle": MUTED}
        self.status_pill.set(status.capitalize(), colors.get(status, MUTED))

    def add_detection(self, payload: Dict[str, Any]) -> None:
        reasons = payload.get("reasons") or []
        row = {
            "verdict": str(payload.get("verdict", "")).upper(),
            "threat": payload.get("threat_name") or (reasons[0] if reasons else "Suspicious"),
            "path": shorten(payload.get("path", ""), 80),
            "score": payload.get("score", 0),
            "action": payload.get("action", "") or "\u2014",
        }
        self._session_rows.insert(0, row)
        self.table.set_rows(self._session_rows[:200],
                            tag_fn=lambda item: item["verdict"].lower())

    def scan_finished(self, info: Dict[str, Any]) -> None:
        self.on_progress(info)
        self._refresh_boot_status()
        threats = info.get("threats", 0)
        suspicious = info.get("suspicious", 0)
        level = "success" if threats == 0 else "warning"
        self.app.toast("Scan complete",
                       f"{info.get('scanned', 0):,} files scanned, {threats} threats, "
                       f"{suspicious} suspicious.", level)

    def refresh(self) -> None:
        self.on_progress(self.app.scanner.current_progress)
        self._refresh_boot_status()


class DatabaseView(BaseView):
    title = "Database & Updates"
    subtitle = "Local signatures, ClamAV intelligence and update channels"
    eyebrow = "AN AV / INTELLIGENCE"

    def build(self) -> None:
        self.status_pill = StatusPill(self.header_right, "Checking...", AMBER)
        self.status_pill.pack(anchor="e")
        self.content.grid_rowconfigure(0, weight=1)
        scroll = ctk.CTkScrollableFrame(self.content, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        stats = ctk.CTkFrame(scroll, fg_color="transparent")
        stats.grid(row=0, column=0, sticky="ew")
        for index in range(5):
            stats.grid_columnconfigure(index, weight=1, uniform="dbstats")
        self.cards = {
            "local": StatCard(stats, "Local hashes", "0", "bundled + feeds",
                              ACCENT, "\u25C8"),
            "clamav": StatCard(stats, "ClamAV hashes", "0", "imported CVD",
                               GREEN, "\u25C8"),
            "smadav": StatCard(stats, "Smadav defs", "0", "local .loov",
                               PURPLE, "\u25C8"),
            "files": StatCard(stats, "CVD files", "0", "database folder",
                              AMBER, "\u25A4"),
            "last": StatCard(stats, "Last update", "never", "last import",
                             PURPLE, "\u21BB"),
        }
        for index, card in enumerate(self.cards.values()):
            card.grid(row=0, column=index, sticky="nsew",
                      padx=(0 if index == 0 else 6, 0))

        body = ctk.CTkFrame(scroll, fg_color="transparent")
        body.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        body.grid_columnconfigure(0, weight=3, uniform="dbbody")
        body.grid_columnconfigure(1, weight=2, uniform="dbbody")

        left = ctk.CTkFrame(body, fg_color="transparent")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        left.grid_columnconfigure(0, weight=1)

        center = Card(left, "Update center",
                      "Refresh signatures, YARA rules and ClamAV intelligence")
        center.grid(row=0, column=0, sticky="ew")
        center.body.grid_columnconfigure(0, weight=1)
        ctk.CTkButton(center.body, text="Update all databases", height=38,
                      corner_radius=9, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                      text_color=ON_ACCENT, font=font(12, "bold"),
                      command=self.app.run_all_updates).grid(
            row=0, column=0, sticky="ew", pady=(0, 8))
        row1 = ctk.CTkFrame(center.body, fg_color="transparent")
        row1.grid(row=1, column=0, sticky="ew")
        row1.grid_columnconfigure(0, weight=1)
        row1.grid_columnconfigure(1, weight=1)
        ctk.CTkButton(row1, text="Update local signatures", height=32,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(10, "bold"),
                      command=lambda: self.app.run_signature_update()).grid(
            row=0, column=0, sticky="ew", padx=(0, 4))
        ctk.CTkButton(row1, text="Update YARA rules", height=32,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(10, "bold"),
                      command=lambda: self.app.run_yara_update()).grid(
            row=0, column=1, sticky="ew", padx=(4, 0))
        row2 = ctk.CTkFrame(center.body, fg_color="transparent")
        row2.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        row2.grid_columnconfigure(0, weight=1)
        row2.grid_columnconfigure(1, weight=1)
        ctk.CTkButton(row2, text="Update ClamAV database", height=34,
                      fg_color=ACCENT_SOFT, hover_color=SURFACE_HOVER,
                      text_color=ACCENT_BRIGHT, font=font(10, "bold"),
                      command=self.app.run_clamav_update).grid(
            row=0, column=0, sticky="ew", padx=(0, 4))
        ctk.CTkButton(row2, text="Import ClamAV CVD", height=34,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(10, "bold"),
                      command=self.app.import_clamav_dialog).grid(
            row=0, column=1, sticky="ew", padx=(4, 0))
        row3 = ctk.CTkFrame(center.body, fg_color="transparent")
        row3.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        row3.grid_columnconfigure(0, weight=1)
        row3.grid_columnconfigure(1, weight=1)
        ctk.CTkButton(row3, text="Import JSON signatures", height=32,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(10, "bold"),
                      command=self._import_signatures).grid(
            row=0, column=0, sticky="ew", padx=(0, 4))
        ctk.CTkButton(row3, text="Purge ClamAV hashes", height=32,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER,
                      text_color=RED, font=font(10, "bold"),
                      command=self._purge_clamav).grid(
            row=0, column=1, sticky="ew", padx=(4, 0))
        ctk.CTkLabel(center.body,
                     text="ClamAV is optional. When freshclam is installed it is used "
                          "first; otherwise main.cvd and daily.cvd are downloaded over "
                          "HTTPS and their MD5/SHA1 hashes are imported.",
                     font=font(9), text_color=MUTED, anchor="w", justify="left",
                     wraplength=660).grid(row=4, column=0, sticky="w", pady=(10, 0))

        engine = Card(left, "ClamAV engine", "Installed engine and local database state")
        engine.grid(row=1, column=0, sticky="ew", pady=(14, 0))
        engine.body.grid_columnconfigure(1, weight=1)
        self.engine_labels: Dict[str, ctk.CTkLabel] = {}
        rows = [
            ("engine", "Engine"), ("freshclam", "freshclam"),
            ("database", "Database folder"), ("files", "CVD / hash files"),
            ("imported", "Imported hashes"), ("updated", "Last import"),
            ("error", "Last error"),
        ]
        for index, (key, label) in enumerate(rows):
            ctk.CTkLabel(engine.body, text=label, font=font(10), text_color=MUTED,
                         anchor="w").grid(row=index, column=0, sticky="w", pady=3)
            value = ctk.CTkLabel(engine.body, text="\u2014", font=font(10, "bold"),
                                 text_color=TEXT, anchor="e", justify="right",
                                 wraplength=430)
            value.grid(row=index, column=1, sticky="e", pady=3)
            self.engine_labels[key] = value
        ctk.CTkButton(engine.body, text="Open ClamAV folder", height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(10),
                      command=self._open_folder).grid(row=7, column=0, sticky="w",
                                                      pady=(10, 0))

        right = ctk.CTkFrame(body, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        right.grid_columnconfigure(0, weight=1)

        feeds = Card(right, "Update feeds", "Optional JSON and YARA update sources")
        feeds.grid(row=0, column=0, sticky="ew")
        feeds.body.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(feeds.body, text="Signature URL", font=font(9), text_color=MUTED,
                     anchor="w").grid(row=0, column=0, sticky="w", pady=3)
        self.signature_url = ctk.CTkEntry(
            feeds.body, placeholder_text="https://example.com/signatures.json",
            height=30, fg_color=SURFACE_ALT, border_color=BORDER, font=font(10))
        self.signature_url.insert(0, str(self.app.cfg.get(
            "scheduler.signature_update_url", "")))
        self.signature_url.grid(row=0, column=1, sticky="ew", padx=(8, 0), pady=3)
        ctk.CTkLabel(feeds.body, text="YARA URL", font=font(9), text_color=MUTED,
                     anchor="w").grid(row=1, column=0, sticky="w", pady=3)
        self.yara_url = ctk.CTkEntry(
            feeds.body, placeholder_text="https://example.com/rules.yar",
            height=30, fg_color=SURFACE_ALT, border_color=BORDER, font=font(10))
        self.yara_url.insert(0, str(self.app.cfg.get("scheduler.yara_update_url", "")))
        self.yara_url.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=3)
        ctk.CTkLabel(feeds.body, text="ClamAV URL", font=font(9), text_color=MUTED,
                     anchor="w").grid(row=2, column=0, sticky="w", pady=3)
        self.clamav_url = ctk.CTkEntry(
            feeds.body, placeholder_text="https://database.clamav.net",
            height=30, fg_color=SURFACE_ALT, border_color=BORDER, font=font(10))
        self.clamav_url.insert(0, str(self.app.cfg.get(
            "clamav.download_url", "https://database.clamav.net")))
        self.clamav_url.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=3)
        ctk.CTkLabel(feeds.body, text="Smadav URL", font=font(9), text_color=MUTED,
                     anchor="w").grid(row=3, column=0, sticky="w", pady=3)
        self.smadav_url = ctk.CTkEntry(
            feeds.body, placeholder_text="https://example.com/smadav-hashes.csv",
            height=30, fg_color=SURFACE_ALT, border_color=BORDER, font=font(10))
        self.smadav_url.insert(0, str(self.app.cfg.get("smadav.hash_list_url", "")))
        self.smadav_url.grid(row=3, column=1, sticky="ew", padx=(8, 0), pady=3)
        self.clamav_auto = ctk.CTkSwitch(
            feeds.body, text="Refresh ClamAV with scheduled updates",
            font=font(10), text_color=TEXT, progress_color=ACCENT_BRIGHT,
            button_color=GLASS_HIGHLIGHT, button_hover_color=GLASS_HIGHLIGHT, fg_color=BORDER)
        self.clamav_auto.grid(row=4, column=0, columnspan=2, sticky="w", pady=(10, 0))
        if self.app.cfg.get("clamav.auto_update", False):
            self.clamav_auto.select()
        self.smadav_auto = ctk.CTkSwitch(
            feeds.body, text="Refresh Smadav hash list with scheduled updates",
            font=font(10), text_color=TEXT, progress_color=ACCENT_BRIGHT,
            button_color=GLASS_HIGHLIGHT, button_hover_color=GLASS_HIGHLIGHT, fg_color=BORDER)
        self.smadav_auto.grid(row=5, column=0, columnspan=2, sticky="w", pady=(8, 0))
        if self.app.cfg.get("smadav.auto_update", False):
            self.smadav_auto.select()
        ctk.CTkButton(feeds.body, text="Save feeds", height=30, width=120,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER,
                      text_color=ON_ACCENT, font=font(10, "bold"),
                      command=self._save_feeds).grid(row=6, column=0, sticky="w",
                                                     pady=(10, 0))

        health = Card(right, "Database health", "Storage and signature sources")
        health.grid(row=1, column=0, sticky="ew", pady=(14, 0))
        health.body.grid_columnconfigure(1, weight=1)
        self.health_labels: Dict[str, ctk.CTkLabel] = {}
        for index, (key, label) in enumerate([
                ("sources", "Sources"), ("db", "SQLite"),
                ("quarantine", "Quarantine"), ("size", "Database size")]):
            ctk.CTkLabel(health.body, text=label, font=font(10), text_color=MUTED,
                         anchor="w").grid(row=index, column=0, sticky="w", pady=3)
            value = ctk.CTkLabel(health.body, text="\u2014", font=font(10, "bold"),
                                 text_color=TEXT, anchor="e", justify="right",
                                 wraplength=300)
            value.grid(row=index, column=1, sticky="e", pady=3)
            self.health_labels[key] = value
        ctk.CTkButton(health.body, text="Vacuum database", height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(10),
                      command=self._vacuum).grid(row=4, column=0, sticky="w",
                                                 pady=(10, 0))

        smadav = Card(right, "Smadav companion",
                      "Local Smadav metadata and optional hash-list import")
        smadav.grid(row=2, column=0, sticky="ew", pady=(14, 0))
        smadav.body.grid_columnconfigure(1, weight=1)
        self.smadav_labels: Dict[str, ctk.CTkLabel] = {}
        for index, (key, label) in enumerate([
                ("status", "Status"), ("database", "Database"),
                ("definitions", "Definitions"), ("imported", "Imported hashes")]):
            ctk.CTkLabel(smadav.body, text=label, font=font(10), text_color=MUTED,
                         anchor="w").grid(row=index, column=0, sticky="w", pady=3)
            value = ctk.CTkLabel(smadav.body, text="\u2014", font=font(10, "bold"),
                                 text_color=TEXT, anchor="e", justify="right",
                                 wraplength=300)
            value.grid(row=index, column=1, sticky="e", pady=3)
            self.smadav_labels[key] = value
        self.smadav_note = ctk.CTkLabel(
            smadav.body, text="", font=font(9), text_color=MUTED, anchor="w",
            justify="left", wraplength=330)
        self.smadav_note.grid(row=4, column=0, columnspan=2, sticky="w",
                              pady=(6, 0))
        buttons = ctk.CTkFrame(smadav.body, fg_color="transparent")
        buttons.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        buttons.grid_columnconfigure(0, weight=1)
        buttons.grid_columnconfigure(1, weight=1)
        ctk.CTkButton(buttons, text="Import hash list", height=30,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER,
                      text_color=ON_ACCENT, font=font(10, "bold"),
                      command=self.app.import_smadav_dialog).grid(
            row=0, column=0, sticky="ew", padx=(0, 4))
        ctk.CTkButton(buttons, text="Open Smadav folder", height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(10),
                      command=self._open_smadav).grid(
            row=0, column=1, sticky="ew", padx=(4, 0))
        ctk.CTkButton(buttons, text="Purge imported Smadav hashes", height=28,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER,
                      text_color=RED, font=font(9, "bold"),
                      command=self._purge_smadav).grid(
            row=1, column=0, columnspan=2, sticky="ew", pady=(6, 0))

    def _save_feeds(self) -> None:
        self.app.cfg.update({
            "scheduler.signature_update_url": self.signature_url.get().strip(),
            "scheduler.yara_update_url": self.yara_url.get().strip(),
            "clamav.download_url": self.clamav_url.get().strip()
            or "https://database.clamav.net",
            "clamav.auto_update": bool(self.clamav_auto.get()),
            "smadav.hash_list_url": self.smadav_url.get().strip(),
            "smadav.auto_update": bool(self.smadav_auto.get()),
        })
        self.app.toast("Database", "Update feed settings saved.", "success")
        self.refresh()

    def _import_signatures(self) -> None:
        path = filedialog.askopenfilename(
            title="Import JSON signature file",
            filetypes=[("JSON signature files", "*.json"), ("All files", "*.*")])
        if path:
            self.app.import_signatures(path)

    def _purge_clamav(self) -> None:
        if messagebox.askyesno(
                "Purge ClamAV hashes",
                "Remove imported ClamAV hashes from the local signature database?\n\n"
                "The downloaded CVD files stay in the ClamAV folder."):
            removed = self.app.clamav.purge_imported()
            self.app.toast("ClamAV", f"Removed {removed:,} imported hashes.", "success")
            self.refresh()

    def _open_folder(self) -> None:
        self.app.open_path(self.app.clamav.database_dir)

    def _purge_smadav(self) -> None:
        if messagebox.askyesno(
                "Purge Smadav hashes",
                "Remove all imported Smadav hash-list signatures from the local "
                "database?\n\nSmadav.loov and the Smadav installation are not touched."):
            removed = self.app.smadav.purge_imported()
            self.app.toast("Smadav", f"Removed {removed:,} imported hashes.", "success")
            self.refresh()

    def _open_smadav(self) -> None:
        status = self.app.smadav.status()
        if status.get("directory"):
            self.app.open_path(Path(status["directory"]))
        else:
            self.app.open_url("https://www.smadav.net/")

    def _vacuum(self) -> None:
        self.app.db.vacuum()
        self.app.toast("Database", "SQLite database compacted.", "success")
        self.refresh()

    def refresh(self) -> None:
        status = self.app.clamav.status()
        local = self.app.db.signature_count()
        imported = int(status.get("imported", 0))
        files = status.get("database_files") or []
        smadav = self.app.smadav.status()
        smadav_imported = int(smadav.get("imported", 0))
        definitions = int(smadav.get("definitions", 0))
        self.cards["local"].update_value(f"{local:,}", "total hashes")
        self.cards["clamav"].update_value(f"{imported:,}", "imported hashes")
        self.cards["smadav"].update_value(
            f"{definitions:,}" if definitions else "n/a", "local .loov")
        self.cards["files"].update_value(str(len(files)), "CVD / hash files")
        last_update = status.get("last_update") or ""
        smadav_update = smadav.get("last_import") or ""
        latest_update = max((value for value in (last_update, smadav_update) if value),
                            default="never")
        self.cards["last"].update_value(
            _fmt_ts(latest_update) if latest_update != "never" else "never",
            "last import")
        if status.get("update_running"):
            self.status_pill.set("ClamAV update running", AMBER)
        elif imported or smadav_imported:
            self.status_pill.set("Database ready", GREEN)
        elif status.get("available"):
            self.status_pill.set("ClamAV engine detected", AMBER)
        else:
            self.status_pill.set("Database not imported", MUTED)

        self.engine_labels["engine"].configure(
            text=status.get("engine_version") or "not detected",
            text_color=GREEN if status.get("engine_version") else MUTED)
        self.engine_labels["freshclam"].configure(
            text=status.get("freshclam") or "not installed",
            text_color=GREEN if status.get("freshclam") else MUTED)
        self.engine_labels["database"].configure(text=status.get("database_dir", ""))
        self.engine_labels["files"].configure(
            text=", ".join(item["name"] for item in files[:5]) or "none",
            text_color=GREEN if files else AMBER)
        self.engine_labels["imported"].configure(
            text=f"{imported:,} hashes",
            text_color=GREEN if imported else AMBER)
        self.engine_labels["updated"].configure(text=_fmt_ts(last_update)
                                                if last_update != "never" else "never")
        error = status.get("error") or ""
        self.engine_labels["error"].configure(
            text=shorten(error, 80) if error else "none",
            text_color=RED if error else MUTED)

        sources = self.app.db.signature_sources()
        self.health_labels["sources"].configure(
            text=", ".join(f"{item['source']}: {item['count']:,}" for item in sources[:4])
            or "none")
        self.health_labels["db"].configure(text=str(config.DB_FILE))
        self.health_labels["quarantine"].configure(
            text=str(config.QUARANTINE_DIR))
        try:
            size = config.DB_FILE.stat().st_size
            self.health_labels["size"].configure(text=human_bytes(size))
        except OSError:
            self.health_labels["size"].configure(text="unknown")

        self.smadav_labels["status"].configure(
            text="detected" if smadav.get("installed") else "not detected",
            text_color=GREEN if smadav.get("installed") else MUTED)
        self.smadav_labels["database"].configure(
            text=shorten(smadav.get("database") or "not installed", 46))
        definitions = int(smadav.get("definitions", 0))
        self.smadav_labels["definitions"].configure(
            text=f"{definitions:,} records" if definitions else "n/a",
            text_color=GREEN if definitions else MUTED)
        self.smadav_labels["imported"].configure(
            text=f"{smadav_imported:,} hashes",
            text_color=GREEN if smadav_imported else MUTED)
        if smadav.get("error"):
            self.smadav_note.configure(text=shorten(str(smadav["error"]), 120),
                                       text_color=RED)
        elif smadav_imported:
            self.smadav_note.configure(
                text="Smadav hash list imported. Smadav.loov itself is "
                     "engine-specific and is not used for detection.",
                text_color=MUTED)
        else:
            self.smadav_note.configure(
                text="Smadav.loov is engine-specific; import a Smadav hash "
                     "list to add signatures.",
                text_color=MUTED)


class QuarantineView(BaseView):
    title = "Quarantine"
    subtitle = "Encrypted vault for isolated files"

    def build(self) -> None:
        self.status_pill = StatusPill(self.header_right, "0 items", AMBER)
        self.status_pill.pack(anchor="e")
        self.content.grid_rowconfigure(1, weight=1)

        info = Card(self.content, "Vault", "Quarantined files are encrypted and cannot run")
        info.grid(row=0, column=0, sticky="ew")
        info.body.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            info.body,
            text="Restore puts the original file back after verifying its SHA-256. "
                 "Delete permanently overwrites and removes the container.",
            font=font(10), text_color=MUTED, anchor="w", justify="left",
            wraplength=900).grid(row=0, column=0, sticky="w")
        buttons = ctk.CTkFrame(info.body, fg_color="transparent")
        buttons.grid(row=1, column=0, sticky="w", pady=(10, 0))
        ctk.CTkButton(buttons, text="Restore selected", width=140, height=32,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER, font=font(11, "bold"),
                      command=self._restore).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(buttons, text="Delete permanently", width=150, height=32,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER, text_color=RED,
                      font=font(11, "bold"),
                      command=self._delete).grid(row=0, column=1, padx=(0, 8))
        ctk.CTkButton(buttons, text="Refresh", width=90, height=32,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self.refresh).grid(row=0, column=2)

        table_card = Card(self.content, "Quarantined files", "")
        table_card.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        table_card.body.grid_rowconfigure(0, weight=1)
        self.table = DataTable(table_card.body, [
            {"key": "id", "title": "ID", "width": 50, "stretch": False, "anchor": "center"},
            {"key": "threat", "title": "Threat", "width": 180},
            {"key": "path", "title": "Original location", "width": 420},
            {"key": "size", "title": "Size", "width": 80, "stretch": False, "anchor": "e"},
            {"key": "date", "title": "Quarantined", "width": 140, "stretch": False},
            {"key": "state", "title": "State", "width": 80, "stretch": False},
        ], height=14, tag_colors={"missing": RED})
        self.table.grid(row=0, column=0, sticky="nsew")
        self.table.bind_double_click(self._show_details)

    def refresh(self) -> None:
        entries = self.app.quarantine.list_entries()
        rows = []
        for entry in entries:
            rows.append({
                "id": entry.get("id"),
                "threat": entry.get("threat_name") or "Suspicious",
                "path": shorten(entry.get("original_path", ""), 70),
                "size": human_bytes(entry.get("size", 0)),
                "date": _fmt_ts(entry.get("created_at")),
                "state": "ok" if entry.get("exists") else "missing",
            })
        self.table.set_rows(rows, tag_fn=lambda row: "" if row["state"] == "ok" else "missing")
        self.status_pill.set(f"{len(entries)} items", AMBER if entries else GREEN)

    def _selected_id(self) -> Optional[int]:
        row = self.table.selected_data()
        if not row:
            return None
        try:
            return int(row["id"])
        except (TypeError, ValueError, KeyError):
            return None

    def _restore(self) -> None:
        entry_id = self._selected_id()
        if entry_id is None:
            self.app.toast("No selection", "Select a quarantined file first.", "warning")
            return
        if not messagebox.askyesno("Restore file",
                                   "Restore this file? Only do this if you trust it."):
            return
        ok, message = self.app.quarantine.restore(entry_id)
        self.app.toast("Restore", message, "success" if ok else "error")
        self.refresh()

    def _delete(self) -> None:
        entry_id = self._selected_id()
        if entry_id is None:
            self.app.toast("No selection", "Select a quarantined file first.", "warning")
            return
        if not messagebox.askyesno("Delete permanently",
                                   "Permanently destroy this quarantined file?"):
            return
        ok, message = self.app.quarantine.delete_forever(entry_id)
        self.app.toast("Delete", message, "success" if ok else "error")
        self.refresh()

    def _show_details(self, _row) -> None:
        entry_id = self._selected_id()
        if entry_id is None:
            return
        record = self.app.db.get_quarantine(entry_id)
        if not record:
            return
        details = (f"Threat: {record.get('threat_name')}\n"
                   f"SHA-256: {record.get('sha256')}\n"
                   f"Original: {record.get('original_path')}\n"
                   f"Container: {record.get('q_path')}\n"
                   f"Reasons:\n- " + "\n- ".join(record.get("reasons") or []))
        messagebox.showinfo("Quarantine details", details)


class ShieldsView(BaseView):
    title = "Protection Shields"
    subtitle = "Defence-in-depth modules and their current state"

    def build(self) -> None:
        self.status_pill = StatusPill(self.header_right, "Loading", MUTED)
        self.status_pill.pack(anchor="e")
        self.content.grid_rowconfigure(0, weight=1)
        scroll = ctk.CTkScrollableFrame(self.content, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)
        self.toggles: Dict[str, ToggleRow] = {}

        realtime = self._shield_card(scroll, 0, "realtime", "Real-time protection",
                                     "Scans files as they are created or modified, "
                                     "including browser downloads.")
        self.realtime_status = self._status_label(realtime.body)
        ctk.CTkButton(realtime.body, text="Reload watchers", width=140, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._reload_realtime).grid(row=2, column=0, sticky="w",
                                                          pady=(8, 0))

        usb = self._shield_card(scroll, 1, "usb_guard", "USB & removable drives",
                                "Detects new removable media, scans it and blocks "
                                "autorun.inf and malicious shortcuts.")
        self.usb_status = self._status_label(usb.body)
        ctk.CTkButton(usb.body, text="Scan connected drives", width=170, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._scan_usb).grid(row=2, column=0, sticky="w", pady=(8, 0))

        ransom = self._shield_card(scroll, 2, "ransomware_shield",
                                   "Anti-ransomware canaries",
                                   "Hidden canary files detect mass encryption. "
                                   "The responsible process is terminated.")
        self.ransom_status = self._status_label(ransom.body)
        ransom_buttons = ctk.CTkFrame(ransom.body, fg_color="transparent")
        ransom_buttons.grid(row=2, column=0, sticky="w", pady=(8, 0))
        ctk.CTkButton(ransom_buttons, text="Redeploy canaries", width=150, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._redeploy_canaries).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(ransom_buttons, text="Simulate tamper", width=140, height=30,
                      fg_color=WARN_SOFT, hover_color=WARN_HOVER, text_color=AMBER,
                      font=font(11), command=self._simulate_tamper).grid(row=0, column=1)

        persistence = self._shield_card(
            scroll, 3, "persistence_guard", "Startup persistence guard",
            "Monitors HKCU/HKLM Run keys and Startup folders. New entries require "
            "your approval.")
        self.persistence_status = self._status_label(persistence.body)
        self.pending_table = DataTable(persistence.body, [
            {"key": "name", "title": "Entry", "width": 220},
            {"key": "location", "title": "Location", "width": 160},
            {"key": "command", "title": "Command", "width": 360},
        ], height=4)
        self.pending_table.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        pending_buttons = ctk.CTkFrame(persistence.body, fg_color="transparent")
        pending_buttons.grid(row=3, column=0, sticky="w", pady=(8, 0))
        ctk.CTkButton(pending_buttons, text="Allow", width=90, height=30,
                      fg_color=SUCCESS_SOFT, hover_color=SUCCESS_HOVER, text_color=GREEN,
                      font=font(11, "bold"),
                      command=lambda: self._decide_startup("allow")).grid(
                          row=0, column=0, padx=(0, 8))
        ctk.CTkButton(pending_buttons, text="Block", width=90, height=30,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER, text_color=RED,
                      font=font(11, "bold"),
                      command=lambda: self._decide_startup("block")).grid(row=0, column=1)

        hosts = self._shield_card(scroll, 4, "hosts_shield", "Hosts file & DNS shield",
                                  "Detects DNS hijacking attempts against banking and "
                                  "security domains and restores the trusted file.")
        self.hosts_status = self._status_label(hosts.body)
        self.hosts_findings = ctk.CTkTextbox(hosts.body, height=80, fg_color=SURFACE_ALT,
                                             border_color=BORDER, border_width=1,
                                             font=font(10), text_color=TEXT)
        self.hosts_findings.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        self.hosts_findings.configure(state="disabled")
        hosts_buttons = ctk.CTkFrame(hosts.body, fg_color="transparent")
        hosts_buttons.grid(row=3, column=0, sticky="w", pady=(8, 0))
        ctk.CTkButton(hosts_buttons, text="Restore baseline", width=140, height=30,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER, font=font(11, "bold"),
                      command=self._restore_hosts).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(hosts_buttons, text="Accept current file", width=150, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._accept_hosts).grid(row=0, column=1)

        privacy = self._shield_card(scroll, 5, "privacy_guard",
                                    "Camera & microphone monitor",
                                    "Alerts when unknown applications access the webcam "
                                    "or microphone.")
        self.privacy_status = self._status_label(privacy.body)
        self.privacy_table = DataTable(privacy.body, [
            {"key": "device", "title": "Device", "width": 110, "stretch": False},
            {"key": "name", "title": "Application", "width": 260},
            {"key": "source", "title": "Source", "width": 150},
        ], height=3)
        self.privacy_table.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        privacy_buttons = ctk.CTkFrame(privacy.body, fg_color="transparent")
        privacy_buttons.grid(row=3, column=0, sticky="w", pady=(8, 0))
        ctk.CTkButton(privacy_buttons, text="Trust selected", width=130, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._trust_privacy).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(privacy_buttons, text="Refresh", width=90, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self.refresh).grid(row=0, column=1)

        network = self._shield_card(scroll, 6, "network_monitor", "Network monitor",
                                    "Watches active connections and alerts on known "
                                    "bad IP addresses.")
        self.network_status = self._status_label(network.body)

    def _shield_card(self, parent, row: int, name: str, title: str, description: str):
        card = Card(parent, title, description)
        card.grid(row=row, column=0, sticky="ew", pady=(0, 12))
        card.body.grid_columnconfigure(0, weight=1)
        toggle = ToggleRow(card.body, name, "Enabled", "",
                           enabled=self.app.shield_state(name),
                           command=lambda value, key=name: self.app.set_shield(key, value))
        toggle.grid(row=0, column=0, sticky="ew")
        self.toggles[name] = toggle
        return card

    @staticmethod
    def _status_label(parent) -> ctk.CTkLabel:
        label = ctk.CTkLabel(parent, text="\u2014", font=font(10), text_color=MUTED,
                             anchor="w", justify="left", wraplength=820)
        label.grid(row=1, column=0, sticky="w", pady=(2, 0))
        return label

    def _reload_realtime(self) -> None:
        started = self.app.reload_realtime()
        self.app.toast("Real-time protection",
                       "Watchers reloaded." if started
                       else "Watchers could not be started.",
                       "success" if started else "error")
        self.refresh()

    def _scan_usb(self) -> None:
        devices = self.app.usb_guard.list_removable()
        if not devices:
            self.app.toast("USB guard", "No removable drives detected.", "info")
            return
        for device in devices:
            self.app.usb_guard.scan_device(device["mountpoint"])
        self.app.toast("USB scan", f"Scanning {len(devices)} drive(s) in the background.",
                       "info")

    def _redeploy_canaries(self) -> None:
        deployed = self.app.ransomware.deploy_canaries()
        self.app.toast("Canary files", f"Deployed {len(deployed)} canary files.", "success")
        self.refresh()

    def _simulate_tamper(self) -> None:
        ok, message = self.app.ransomware.simulate_tamper()
        self.app.toast("Canary test", message, "success" if ok else "warning")
        self.refresh()

    def _decide_startup(self, decision: str) -> None:
        row = self.pending_table.selected_data()
        if not row:
            self.app.toast("Startup guard", "Select a pending entry first.", "warning")
            return
        ok, message = self.app.persistence.apply_decision(row["id"], decision)
        self.app.toast("Startup guard", message, "success" if ok else "error")
        self.refresh()

    def _restore_hosts(self) -> None:
        ok, message = self.app.hosts_shield.restore()
        self.app.toast("Hosts shield", message, "success" if ok else "error")
        self.refresh()

    def _accept_hosts(self) -> None:
        if not messagebox.askyesno("Trust hosts file",
                                   "Save the current hosts file as the trusted baseline?"):
            return
        ok, message = self.app.hosts_shield.accept_current()
        self.app.toast("Hosts shield", message, "success" if ok else "error")
        self.refresh()

    def _trust_privacy(self) -> None:
        row = self.privacy_table.selected_data()
        if not row:
            self.app.toast("Privacy guard", "Select an application first.", "warning")
            return
        self.app.privacy.trust(row["name"])
        self.app.toast("Privacy guard", f"Trusted {row['name']}.", "success")
        self.refresh()

    def refresh(self) -> None:
        states = self.app.shield_states()
        active = sum(1 for value in states.values() if value)
        self.status_pill.set(f"{active}/{len(states)} shields active",
                             GREEN if active == len(states) else AMBER)
        for name, toggle in self.toggles.items():
            toggle.set(states.get(name, False), notify=False)

        watched = len(self.app.realtime.watched_paths)
        self.realtime_status.configure(
            text=(f"Watching {watched} folders. Engine: "
                  f"{'active' if self.app.realtime.is_running else 'stopped'}."),
            text_color=GREEN if self.app.realtime.is_running else MUTED)

        devices = self.app.usb_guard.list_removable()
        last = self.app.usb_guard.last_scan
        usb_text = f"{len(devices)} removable drive(s) connected."
        if last:
            usb_text += (f" Last scan: {last.get('files', 0)} files, "
                         f"{last.get('threats', 0)} threats.")
        self.usb_status.configure(
            text=usb_text, text_color=GREEN if self.app.usb_guard.is_running else MUTED)

        shield_status = self.app.ransomware.status()
        self.ransom_status.configure(
            text=(f"{shield_status['canaries']} canaries in "
                  f"{shield_status['folders']} folders. Kill on tamper: "
                  f"{'on' if self.app.cfg.get('ransomware.kill_process') else 'off'}."),
            text_color=GREEN if self.app.ransomware.is_running else MUTED)

        persistence_status = self.app.persistence.status()
        self.persistence_status.configure(
            text=(f"{persistence_status['entries']} startup entries monitored, "
                  f"{persistence_status['pending']} awaiting decision. Registry: "
                  f"{'available' if persistence_status['registry'] else 'unavailable'}."),
            text_color=GREEN if self.app.persistence.is_running else MUTED)
        pending = self.app.persistence.pending_entries()
        self.pending_table.set_rows([
            {"id": entry["id"], "name": entry.get("name", ""),
             "location": entry.get("location", ""),
             "command": shorten(entry.get("command", ""), 70)}
            for entry in pending
        ])

        hosts_status = self.app.hosts_shield.status()
        findings = hosts_status.get("findings") or []
        self.hosts_status.configure(
            text=(f"{hosts_status.get('path') or 'hosts file unavailable'} \u2014 "
                  f"{len(findings)} finding(s)."),
            text_color=GREEN if not findings else RED)
        self.hosts_findings.configure(state="normal")
        self.hosts_findings.delete("1.0", "end")
        self.hosts_findings.insert("1.0", "\n".join(findings) if findings else
                                   "No suspicious hosts entries detected.")
        self.hosts_findings.configure(state="disabled")

        privacy_status = self.app.privacy.status()
        self.privacy_status.configure(
            text=(f"{len(privacy_status.get('active', []))} active device user(s). "
                  f"Trusted apps: {len(privacy_status.get('trusted', []))}."),
            text_color=GREEN if self.app.privacy.is_running else MUTED)
        self.privacy_table.set_rows([
            {"device": entry.get("device", ""), "name": entry.get("name", ""),
             "source": entry.get("source", "")}
            for entry in privacy_status.get("active", [])
        ])

        network_status = self.app.network.status()
        self.network_status.configure(
            text=(f"{network_status['connections']} active connections, "
                  f"{network_status['blacklisted']} blacklisted, "
                  f"{network_status['blacklist_entries']} blacklist entries."),
            text_color=GREEN if self.app.network.is_running else MUTED)

    def sync_shields(self, states: Dict[str, bool]) -> None:
        for name, toggle in self.toggles.items():
            toggle.set(states.get(name, False), notify=False)


class NetworkView(BaseView):
    title = "Network Monitor"
    subtitle = "Active connections, owning processes and blacklist hits"

    def build(self) -> None:
        self.status_pill = StatusPill(self.header_right, "Idle", MUTED)
        self.status_pill.pack(anchor="e")
        self.content.grid_rowconfigure(2, weight=1)
        self._last_table_refresh = 0.0

        stats = ctk.CTkFrame(self.content, fg_color="transparent")
        stats.grid(row=0, column=0, sticky="ew")
        for index in range(3):
            stats.grid_columnconfigure(index, weight=1, uniform="net")
        self.cards = {
            "active": StatCard(stats, "Active connections", "0", "outbound and inbound",
                               ACCENT, "\u21C4"),
            "flagged": StatCard(stats, "Blacklisted hits", "0", "matched threat intel",
                                RED, "\u26A0"),
            "rules": StatCard(stats, "Blacklist entries", "0", "IPs and CIDR ranges",
                              PURPLE, "\u25A4"),
        }
        for index, card in enumerate(self.cards.values()):
            card.grid(row=0, column=index, sticky="nsew", padx=(0 if index == 0 else 6, 0))

        controls = Card(self.content, "Connection table",
                        "Select a row to terminate the owning process")
        controls.grid(row=1, column=0, sticky="ew", pady=(14, 0))
        controls.body.grid_columnconfigure(0, weight=1)
        buttons = ctk.CTkFrame(controls.body, fg_color="transparent")
        buttons.grid(row=0, column=0, sticky="w")
        ctk.CTkButton(buttons, text="Refresh now", width=120, height=30,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER, font=font(11, "bold"),
                      command=self._refresh_now).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(buttons, text="Reload blacklist", width=140, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._reload_blacklist).grid(row=0, column=1, padx=(0, 8))
        ctk.CTkButton(buttons, text="Kill selected process", width=170, height=30,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER, text_color=RED,
                      font=font(11), command=self._kill_process).grid(row=0, column=2)
        ctk.CTkLabel(controls.body,
                     text="Full connection listing may require administrator privileges "
                          "on Windows.",
                     font=font(10), text_color=MUTED, anchor="w").grid(
            row=1, column=0, sticky="w", pady=(8, 0))

        table_card = Card(self.content, "Live connections", "")
        table_card.grid(row=2, column=0, sticky="nsew", pady=(14, 0))
        table_card.body.grid_rowconfigure(0, weight=1)
        self.table = DataTable(table_card.body, [
            {"key": "process", "title": "Process", "width": 180},
            {"key": "pid", "title": "PID", "width": 70, "stretch": False, "anchor": "center"},
            {"key": "remote", "title": "Remote address", "width": 200},
            {"key": "local", "title": "Local address", "width": 200},
            {"key": "status", "title": "State", "width": 100, "stretch": False},
            {"key": "flag", "title": "Flag", "width": 130, "stretch": False},
        ], height=14, tag_colors={"bad": RED, "warn": AMBER})
        self.table.grid(row=0, column=0, sticky="nsew")

    def _refresh_now(self) -> None:
        self.app.toast("Network monitor", "Refreshing connections...", "info")
        self.app.run_background(self.app.network.snapshot,
                                on_success=lambda _result: self.refresh(True))

    def _reload_blacklist(self) -> None:
        count = self.app.network.load_blacklist()
        self.app.toast("Blacklist", f"Loaded {count} entries.", "success")
        self.refresh()

    def _kill_process(self) -> None:
        row = self.table.selected_data()
        if not row:
            self.app.toast("Network monitor", "Select a connection first.", "warning")
            return
        if not messagebox.askyesno("Terminate process",
                                   f"Kill {row['process']} (pid {row['pid']})?"):
            return
        ok, message = self.app.network.kill_process(int(row["pid"]))
        self.app.toast("Process", message, "success" if ok else "error")
        self._refresh_now()

    def refresh(self, force_table: bool = False) -> None:
        now = time.monotonic()
        # Rebuilding a 300-row Treeview every three seconds made selection
        # jump and consumed CPU. Cards update often; the table every 8s.
        if force_table or now - self._last_table_refresh >= 8.0:
            connections = self.app.network.get_connections(300)
            rows = []
            for entry in connections:
                flag = ("BLACKLISTED" if entry["blacklisted"]
                        else ("odd port" if entry["suspicious_port"] else ""))
                rows.append({
                    "process": entry.get("process", ""),
                    "pid": entry.get("pid", 0),
                    "remote": entry.get("remote", ""),
                    "local": entry.get("local", ""),
                    "status": entry.get("status", ""),
                    "flag": flag,
                })
            self.table.set_rows(rows, tag_fn=lambda row: (
                "bad" if row["flag"] == "BLACKLISTED"
                else ("warn" if row["flag"] else "")))
            self._last_table_refresh = now
        status = self.app.network.status()
        self.cards["active"].update_value(status["connections"], "current sockets")
        self.cards["flagged"].update_value(status["blacklisted"], "blacklist matches")
        self.cards["rules"].update_value(status["blacklist_entries"], "rules loaded")
        self.status_pill.set("Monitoring" if status["running"] else "Stopped",
                             GREEN if status["running"] else MUTED)


class ToolsView(BaseView):
    title = "Security Tools"
    subtitle = "File shredder and system junk cleaner"

    def build(self) -> None:
        self.status_pill = StatusPill(self.header_right, "Ready", GREEN)
        self.status_pill.pack(anchor="e")
        self.content.grid_rowconfigure(0, weight=1)
        scroll = ctk.CTkScrollableFrame(self.content, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        shredder = Card(scroll, "File shredder",
                        "Multi-pass overwrite with random, zero and one patterns")
        shredder.grid(row=0, column=0, sticky="ew")
        shredder.body.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(shredder.body, text="Target", font=font(10), text_color=MUTED,
                     width=70, anchor="w").grid(row=0, column=0, sticky="w")
        self.shred_path = ctk.CTkEntry(shredder.body,
                                       placeholder_text="File or folder to destroy",
                                       height=32, fg_color=SURFACE_ALT,
                                       border_color=BORDER, font=font(11))
        self.shred_path.grid(row=0, column=1, sticky="ew", padx=(8, 8))
        ctk.CTkButton(shredder.body, text="Browse", width=90, height=32,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._browse_shred).grid(row=0, column=2)
        options = ctk.CTkFrame(shredder.body, fg_color="transparent")
        options.grid(row=1, column=0, columnspan=3, sticky="w", pady=(10, 0))
        ctk.CTkLabel(options, text="Passes", font=font(10), text_color=MUTED).grid(
            row=0, column=0, padx=(0, 8))
        self.passes_menu = ctk.CTkOptionMenu(options, values=["1", "3", "5", "7"],
                                             width=80, fg_color=SURFACE_ALT,
                                             button_color=SURFACE_HOVER,
                                             button_hover_color=SURFACE_HOVER,
                                             dropdown_fg_color=SURFACE_ALT, text_color=TEXT, dropdown_text_color=TEXT,
                                             font=font(11))
        self.passes_menu.set("3")
        self.passes_menu.grid(row=0, column=1, padx=(0, 12))
        ctk.CTkButton(options, text="Shred permanently", width=160, height=32,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER, text_color=RED,
                      font=font(11, "bold"), command=self._shred).grid(row=0, column=2)
        self.shred_status = ctk.CTkLabel(shredder.body, text="", font=font(10),
                                         text_color=MUTED, anchor="w")
        self.shred_status.grid(row=2, column=0, columnspan=3, sticky="w", pady=(8, 0))

        cleaner = Card(scroll, "Junk & temp cleaner",
                       "Removes temporary files malware uses as a hiding place")
        cleaner.grid(row=1, column=0, sticky="ew", pady=(14, 0))
        cleaner.body.grid_columnconfigure(0, weight=1)
        cleaner_buttons = ctk.CTkFrame(cleaner.body, fg_color="transparent")
        cleaner_buttons.grid(row=0, column=0, sticky="w")
        ctk.CTkButton(cleaner_buttons, text="Scan for junk", width=140, height=30,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER, font=font(11, "bold"),
                      command=self._scan_junk).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(cleaner_buttons, text="Clean selected", width=140, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._clean_selected).grid(row=0, column=1, padx=(0, 8))
        ctk.CTkButton(cleaner_buttons, text="Clean all", width=110, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._clean_all).grid(row=0, column=2)
        self.junk_table = DataTable(cleaner.body, [
            {"key": "label", "title": "Category", "width": 180},
            {"key": "path", "title": "Location", "width": 420},
            {"key": "files", "title": "Files", "width": 80, "stretch": False, "anchor": "e"},
            {"key": "size", "title": "Size", "width": 90, "stretch": False, "anchor": "e"},
        ], height=6)
        self.junk_table.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        self.cleaner_status = ctk.CTkLabel(cleaner.body, text="Not scanned yet.",
                                           font=font(10), text_color=MUTED, anchor="w")
        self.cleaner_status.grid(row=2, column=0, sticky="w", pady=(8, 0))

        info = Card(scroll, "How these tools work", "Safety notes")
        info.grid(row=2, column=0, sticky="ew", pady=(14, 0))
        ctk.CTkLabel(
            info.body,
            text=("The shredder overwrites each file with random data, zeros and ones, "
                  "flushes to disk, truncates it and then deletes it. On SSDs and "
                  "copy-on-write filesystems no user-space tool can guarantee physical "
                  "erasure.\n\n"
                  "The cleaner only touches files older than the configured age, skips "
                  "files in use and never follows symlinks. Quarantine and application "
                  "data are excluded."),
            font=font(10), text_color=MUTED, anchor="w", justify="left",
            wraplength=900).grid(row=0, column=0, sticky="w")

    def _browse_shred(self) -> None:
        choice = messagebox.askyesnocancel(
            "Shred target", "Yes: choose a folder\nNo: choose a file")
        if choice is None:
            return
        path = filedialog.askdirectory() if choice else filedialog.askopenfilename()
        if path:
            self.shred_path.delete(0, "end")
            self.shred_path.insert(0, path)

    def _shred(self) -> None:
        path = self.shred_path.get().strip()
        if not path:
            self.app.toast("Shredder", "Choose a file or folder first.", "warning")
            return
        if not messagebox.askyesno("Shred permanently",
                                   "This cannot be undone. Continue?"):
            return
        passes = int(self.passes_menu.get())
        self.shred_status.configure(text="Shredding...", text_color=AMBER)
        self.app.run_background(
            lambda: self.app.tools.shredder.shred_file(path, passes),
            on_success=self._shred_done,
            on_error=lambda exc: self._shred_done({"ok": False, "message": str(exc)}))

    def _shred_done(self, result: Dict[str, Any]) -> None:
        color = GREEN if result.get("ok") else RED
        message = result.get("message", "")
        self.shred_status.configure(text=message, text_color=color)
        self.app.toast("File shredder", message, "success" if result.get("ok") else "error")

    def _scan_junk(self) -> None:
        self.cleaner_status.configure(text="Scanning junk locations...", text_color=AMBER)
        self.app.run_background(self.app.tools.cleaner.scan,
                                on_success=self._junk_scanned,
                                on_error=lambda exc: self.cleaner_status.configure(
                                    text=str(exc), text_color=RED))

    def _junk_scanned(self, result: Dict[str, Any]) -> None:
        self.junk_table.set_rows([
            {"label": item["label"], "path": shorten(item["path"], 60),
             "files": f"{item['files']:,}" if item["available"] else "-",
             "size": item["bytes_text"]}
            for item in result.get("items", [])
        ])
        self.cleaner_status.configure(
            text=(f"{result.get('total_files', 0):,} files, "
                  f"{result.get('total_bytes_text', '0 B')} reclaimable."),
            text_color=TEXT)

    def _clean_selected(self) -> None:
        row = self.junk_table.selected_data()
        if not row:
            self.app.toast("Cleaner", "Select a category first.", "warning")
            return
        self._run_clean([row["label"]])

    def _clean_all(self) -> None:
        self._run_clean(None)

    def _run_clean(self, labels: Optional[List[str]]) -> None:
        target = "all junk categories" if labels is None else f"{len(labels)} category"
        if not messagebox.askyesno(
                "Clean junk files",
                f"Permanently delete files older than the configured age in {target}?"):
            return
        self.cleaner_status.configure(text="Cleaning...", text_color=AMBER)
        self.app.run_background(lambda: self.app.tools.cleaner.clean(labels),
                                on_success=self._clean_done,
                                on_error=lambda exc: self.cleaner_status.configure(
                                    text=str(exc), text_color=RED))

    def _clean_done(self, result: Dict[str, Any]) -> None:
        message = (f"Removed {result.get('removed', 0):,} files "
                   f"({result.get('bytes_text', '0 B')}), "
                   f"{result.get('failed', 0)} skipped.")
        self.cleaner_status.configure(text=message, text_color=GREEN)
        self.app.toast("System cleaner", message, "success")
        self._scan_junk()


class LogsView(BaseView):
    title = "Detection Log"
    subtitle = "Every detection and the action that was taken"

    def build(self) -> None:
        self.status_pill = StatusPill(self.header_right, "0 entries", MUTED)
        self.status_pill.pack(anchor="e")
        self.content.grid_rowconfigure(1, weight=1)

        controls = Card(self.content, "Filters", "")
        controls.grid(row=0, column=0, sticky="ew")
        controls.body.grid_columnconfigure(1, weight=1)
        self.filter = ctk.CTkSegmentedButton(
            controls.body, values=["All", "Malicious", "Suspicious", "Clean"],
            font=font(11, "bold"), selected_color=ACCENT,
            selected_hover_color=ACCENT_HOVER, unselected_color=SURFACE_ALT,
            unselected_hover_color=SURFACE_HOVER, text_color=TEXT,
            command=lambda _value: self.refresh())
        self.filter.set("All")
        self.filter.grid(row=0, column=0, sticky="w")
        buttons = ctk.CTkFrame(controls.body, fg_color="transparent")
        buttons.grid(row=0, column=1, sticky="e")
        ctk.CTkButton(buttons, text="Export CSV", width=110, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._export).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(buttons, text="Clear log", width=100, height=30,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER, text_color=RED,
                      font=font(11), command=self._clear).grid(row=0, column=1)

        table_card = Card(self.content, "Detections", "Newest first")
        table_card.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        table_card.body.grid_rowconfigure(0, weight=1)
        self.table = DataTable(table_card.body, [
            {"key": "time", "title": "Time", "width": 150, "stretch": False},
            {"key": "verdict", "title": "Verdict", "width": 90, "stretch": False},
            {"key": "path", "title": "File", "width": 360},
            {"key": "score", "title": "Score", "width": 60, "stretch": False,
             "anchor": "center"},
            {"key": "engine", "title": "Engine", "width": 100, "stretch": False},
            {"key": "action", "title": "Action", "width": 110, "stretch": False},
            {"key": "detail", "title": "Details", "width": 260},
        ], height=16, tag_colors={"malicious": RED, "suspicious": AMBER, "clean": GREEN})
        self.table.grid(row=0, column=0, sticky="nsew")
        self._rows: List[Dict[str, Any]] = []

    def refresh(self) -> None:
        choice = self.filter.get().lower()
        verdict = None if choice == "all" else choice
        entries = self.app.db.list_detections(limit=500, verdict=verdict)
        self._rows = []
        for entry in entries:
            reasons = entry.get("reasons") or []
            self._rows.append({
                "time": _fmt_ts(entry.get("ts")),
                "verdict": str(entry.get("verdict", "")).upper(),
                "path": entry.get("path", ""),
                "score": entry.get("score", 0),
                "engine": entry.get("engine", ""),
                "action": entry.get("action", "") or "-",
                "detail": "; ".join(str(reason) for reason in reasons[:2]),
            })
        self.table.set_rows(self._rows, tag_fn=lambda row: row["verdict"].lower())
        self.status_pill.set(f"{len(self._rows)} entries", MUTED)

    def _clear(self) -> None:
        if not messagebox.askyesno("Clear log", "Delete all detection log entries?"):
            return
        self.app.db.clear_detections()
        self.refresh()
        self.app.toast("Detection log", "Log cleared.", "success")

    def _export(self) -> None:
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV files", "*.csv")],
            initialfile=f"detections-{time.strftime('%Y%m%d-%H%M')}.csv")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=[
                    "time", "verdict", "path", "score", "engine", "action", "detail"])
                writer.writeheader()
                writer.writerows(self._rows)
            self.app.toast("Export", f"Saved {len(self._rows)} entries.", "success")
        except OSError as exc:
            self.app.toast("Export failed", str(exc), "error")


class SettingsView(BaseView):
    title = "Settings"
    subtitle = "Cloud intelligence, scan tuning, updates and exceptions"

    def build(self) -> None:
        self.status_pill = StatusPill(self.header_right, "Saved", GREEN)
        self.status_pill.pack(anchor="e")
        self.content.grid_rowconfigure(0, weight=1)
        scroll = ctk.CTkScrollableFrame(self.content, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        vt = Card(scroll, "VirusTotal integration",
                  "Optional hash reputation lookups with local caching")
        vt.grid(row=0, column=0, sticky="ew")
        vt.body.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(vt.body, text="API key", font=font(10), text_color=MUTED,
                     width=100, anchor="w").grid(row=0, column=0, sticky="w")
        self.vt_key = ctk.CTkEntry(vt.body, placeholder_text="VirusTotal API v3 key",
                                   show="\u2022", height=32, fg_color=SURFACE_ALT,
                                   border_color=BORDER, font=mono(11))
        self.vt_key.grid(row=0, column=1, sticky="ew", padx=(8, 8))
        ctk.CTkButton(vt.body, text="Test", width=80, height=32,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._test_vt).grid(row=0, column=2)
        self.vt_enabled = ctk.CTkSwitch(vt.body, text="Enable cloud lookups",
                                        font=font(11), text_color=TEXT,
                                        progress_color=GREEN, button_color=GLASS_HIGHLIGHT, button_hover_color=GLASS_HIGHLIGHT, fg_color=BORDER)
        self.vt_enabled.grid(row=1, column=1, sticky="w", padx=(8, 0), pady=(10, 0))
        self.vt_status = ctk.CTkLabel(vt.body, text="", font=font(10),
                                      text_color=MUTED, anchor="w", wraplength=700)
        self.vt_status.grid(row=2, column=1, sticky="w", padx=(8, 0), pady=(4, 0))
        ctk.CTkButton(vt.body, text="Save key", width=110, height=30,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER, font=font(11, "bold"),
                      command=self._save_vt).grid(row=2, column=2, pady=(4, 0))
        self.vt_key.insert(0, str(self.app.cfg.get("cloud.virustotal_api_key", "")))
        if self.app.cfg.get("cloud.virustotal_enabled", False):
            self.vt_enabled.select()

        scan = Card(scroll, "Scan engine", "Performance and detection behaviour")
        scan.grid(row=1, column=0, sticky="ew", pady=(14, 0))
        scan.body.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(scan.body, text="Worker threads", font=font(10), text_color=MUTED,
                     width=130, anchor="w").grid(row=0, column=0, sticky="w")
        self.threads_menu = ctk.CTkOptionMenu(
            scan.body, values=["2", "4", "6", "8", "12", "16"], width=90,
            fg_color=SURFACE_ALT, button_color=SURFACE_HOVER,
            button_hover_color=SURFACE_HOVER, dropdown_fg_color=SURFACE_ALT, text_color=TEXT, dropdown_text_color=TEXT,
            font=font(11))
        self.threads_menu.set(str(self.app.cfg.get("scan.worker_threads", 8)))
        self.threads_menu.grid(row=0, column=1, sticky="w", padx=(8, 0))
        ctk.CTkLabel(scan.body, text="Max file size (MB)", font=font(10),
                     text_color=MUTED, width=130, anchor="w").grid(
            row=1, column=0, sticky="w", pady=(10, 0))
        self.max_size = ctk.CTkEntry(scan.body, width=90, height=30,
                                     fg_color=SURFACE_ALT, border_color=BORDER,
                                     font=font(11))
        self.max_size.insert(0, str(self.app.cfg.get("scan.max_file_size_mb", 256)))
        self.max_size.grid(row=1, column=1, sticky="w", padx=(8, 0), pady=(10, 0))
        self.deep_scan = ctk.CTkSwitch(scan.body,
                                       text="Deep heuristics, PE analysis and YARA",
                                       font=font(11), text_color=TEXT,
                                       progress_color=GREEN, button_color=GLASS_HIGHLIGHT, button_hover_color=GLASS_HIGHLIGHT, fg_color=BORDER)
        self.deep_scan.grid(row=2, column=0, columnspan=2, sticky="w", pady=(12, 0))
        if self.app.cfg.get("scan.deep_scan", True):
            self.deep_scan.select()
        self.auto_quarantine = ctk.CTkSwitch(
            scan.body, text="Automatically quarantine malicious files",
            font=font(11), text_color=TEXT, progress_color=GREEN, button_color=GLASS_HIGHLIGHT, button_hover_color=GLASS_HIGHLIGHT, fg_color=BORDER)
        self.auto_quarantine.grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))
        if self.app.cfg.get("scan.auto_quarantine", True):
            self.auto_quarantine.select()
        ctk.CTkButton(scan.body, text="Save scan settings", width=160, height=30,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER, font=font(11, "bold"),
                      command=self._save_scan).grid(row=4, column=0, sticky="w",
                                                    pady=(12, 0))

        updates = Card(scroll, "Signature & rule updates",
                       "Point to a JSON signature feed and a YARA rule file")
        updates.grid(row=2, column=0, sticky="ew", pady=(14, 0))
        updates.body.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(updates.body, text="Signature URL", font=font(10), text_color=MUTED,
                     width=120, anchor="w").grid(row=0, column=0, sticky="w")
        self.signature_url = ctk.CTkEntry(
            updates.body, placeholder_text="https://example.com/signatures.json",
            height=30, fg_color=SURFACE_ALT, border_color=BORDER, font=font(11))
        self.signature_url.insert(0, str(self.app.cfg.get(
            "scheduler.signature_update_url", "")))
        self.signature_url.grid(row=0, column=1, sticky="ew", padx=(8, 8))
        ctk.CTkLabel(updates.body, text="YARA URL", font=font(10), text_color=MUTED,
                     width=120, anchor="w").grid(row=1, column=0, sticky="w", pady=(10, 0))
        self.yara_url = ctk.CTkEntry(
            updates.body, placeholder_text="https://example.com/rules.yar",
            height=30, fg_color=SURFACE_ALT, border_color=BORDER, font=font(11))
        self.yara_url.insert(0, str(self.app.cfg.get("scheduler.yara_update_url", "")))
        self.yara_url.grid(row=1, column=1, sticky="ew", padx=(8, 8), pady=(10, 0))
        self.auto_update = ctk.CTkSwitch(
            updates.body, text="Check for signature updates in the background",
            font=font(11), text_color=TEXT, progress_color=GREEN, button_color=GLASS_HIGHLIGHT, button_hover_color=GLASS_HIGHLIGHT, fg_color=BORDER)
        self.auto_update.grid(row=2, column=0, columnspan=2, sticky="w", pady=(12, 0))
        if self.app.cfg.get("scheduler.signature_update_enabled", False):
            self.auto_update.select()
        ctk.CTkLabel(updates.body, text="Interval (hours)", font=font(10),
                     text_color=MUTED, width=120, anchor="w").grid(
            row=3, column=0, sticky="w", pady=(10, 0))
        self.update_hours = ctk.CTkEntry(updates.body, width=90, height=30,
                                         fg_color=SURFACE_ALT, border_color=BORDER,
                                         font=font(11))
        self.update_hours.insert(0, str(self.app.cfg.get(
            "scheduler.signature_update_hours", 24)))
        self.update_hours.grid(row=3, column=1, sticky="w", padx=(8, 0), pady=(10, 0))
        update_buttons = ctk.CTkFrame(updates.body, fg_color="transparent")
        update_buttons.grid(row=4, column=0, columnspan=2, sticky="w", pady=(12, 0))
        ctk.CTkButton(update_buttons, text="Save update settings", width=170, height=30,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER,
                      font=font(11, "bold"),
                      command=self._save_updates).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(update_buttons, text="Update signatures now", width=170, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=lambda: self.app.run_signature_update()).grid(
                          row=0, column=1, padx=(0, 8))
        ctk.CTkButton(update_buttons, text="Update YARA now", width=140, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=lambda: self.app.run_yara_update()).grid(row=0, column=2)
        ctk.CTkButton(updates.body, text="Import local signature file", width=200,
                      height=30, fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._import_signatures).grid(row=5, column=0,
                                                            sticky="w", pady=(10, 0))

        ui_card = Card(scroll, "Notifications & tray",
                       "Control how the application behaves in the background")
        ui_card.grid(row=3, column=0, sticky="ew", pady=(14, 0))
        self.close_to_tray = ctk.CTkSwitch(
            ui_card.body, text="Keep running in the system tray when the window closes",
            font=font(11), text_color=TEXT, progress_color=GREEN, button_color=GLASS_HIGHLIGHT, button_hover_color=GLASS_HIGHLIGHT, fg_color=BORDER)
        self.close_to_tray.grid(row=0, column=0, sticky="w")
        if self.app.cfg.get("ui.close_to_tray", True):
            self.close_to_tray.select()
        self.notifications = ctk.CTkSwitch(
            ui_card.body, text="Show desktop notifications for detections",
            font=font(11), text_color=TEXT, progress_color=GREEN, button_color=GLASS_HIGHLIGHT, button_hover_color=GLASS_HIGHLIGHT, fg_color=BORDER)
        self.notifications.grid(row=1, column=0, sticky="w", pady=(8, 0))
        if self.app.cfg.get("ui.show_notifications", True):
            self.notifications.select()
        self.start_minimized = ctk.CTkSwitch(
            ui_card.body, text="Start minimised to the tray",
            font=font(11), text_color=TEXT, progress_color=GREEN, button_color=GLASS_HIGHLIGHT, button_hover_color=GLASS_HIGHLIGHT, fg_color=BORDER)
        self.start_minimized.grid(row=2, column=0, sticky="w", pady=(8, 0))
        if self.app.cfg.get("ui.start_minimized", False):
            self.start_minimized.select()
        ctk.CTkButton(ui_card.body, text="Save interface settings", width=190,
                      height=30, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                      font=font(11, "bold"),
                      command=self._save_ui).grid(row=3, column=0, sticky="w",
                                                  pady=(12, 0))

        exclusions = Card(scroll, "Scan exclusions",
                          "One absolute path or glob per line, e.g. /home/user/vms/*")
        exclusions.grid(row=4, column=0, sticky="ew", pady=(14, 0))
        exclusions.body.grid_columnconfigure(0, weight=1)
        self.exclusions_box = ctk.CTkTextbox(exclusions.body, height=110,
                                             fg_color=SURFACE_ALT,
                                             border_color=BORDER, border_width=1,
                                             font=mono(10), text_color=TEXT)
        self.exclusions_box.grid(row=0, column=0, sticky="ew")
        existing = self.app.cfg.get("scan.exclusions", []) or []
        self.exclusions_box.insert("1.0", "\n".join(existing))
        ctk.CTkButton(exclusions.body, text="Save exclusions", width=150, height=30,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER, font=font(11, "bold"),
                      command=self._save_exclusions).grid(row=1, column=0, sticky="w",
                                                          pady=(10, 0))

        whitelist = Card(scroll, "Whitelist",
                         "Trusted files and hashes are never flagged")
        whitelist.grid(row=5, column=0, sticky="ew", pady=(14, 0))
        whitelist.body.grid_columnconfigure(0, weight=1)
        self.whitelist_table = DataTable(whitelist.body, [
            {"key": "id", "title": "ID", "width": 50, "stretch": False, "anchor": "center"},
            {"key": "hash", "title": "SHA-256 / MD5", "width": 320},
            {"key": "path", "title": "Path", "width": 340},
            {"key": "reason", "title": "Reason", "width": 120},
        ], height=5)
        self.whitelist_table.grid(row=0, column=0, sticky="ew")
        wl_buttons = ctk.CTkFrame(whitelist.body, fg_color="transparent")
        wl_buttons.grid(row=1, column=0, sticky="w", pady=(10, 0))
        ctk.CTkButton(wl_buttons, text="Add file to whitelist", width=170, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._add_whitelist).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(wl_buttons, text="Remove selected", width=140, height=30,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER, text_color=RED,
                      font=font(11),
                      command=self._remove_whitelist).grid(row=0, column=1)

        schedule = Card(scroll, "Scheduled scans",
                        "Automatic scans run even when this window is closed")
        schedule.grid(row=6, column=0, sticky="ew", pady=(14, 0))
        schedule.body.grid_columnconfigure(0, weight=1)
        top = ctk.CTkFrame(schedule.body, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew")
        top.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(top, text="Name", font=font(10), text_color=MUTED).grid(
            row=0, column=0, padx=(0, 6))
        self.schedule_name = ctk.CTkEntry(top, placeholder_text="Weekly deep scan",
                                          height=30, fg_color=SURFACE_ALT,
                                          border_color=BORDER, font=font(11))
        self.schedule_name.grid(row=0, column=1, sticky="ew", padx=(0, 8))
        self.schedule_type = ctk.CTkOptionMenu(
            top, values=["Quick", "Full", "Custom"], width=90, fg_color=SURFACE_ALT,
            button_color=SURFACE_HOVER, button_hover_color=SURFACE_HOVER,
            dropdown_fg_color=SURFACE_ALT, text_color=TEXT, dropdown_text_color=TEXT, font=font(11))
        self.schedule_type.set("Quick")
        self.schedule_type.grid(row=0, column=2, padx=(0, 8))
        self.schedule_frequency = ctk.CTkOptionMenu(
            top, values=["Daily", "Weekly", "Monthly"], width=100, fg_color=SURFACE_ALT,
            button_color=SURFACE_HOVER, button_hover_color=SURFACE_HOVER,
            dropdown_fg_color=SURFACE_ALT, text_color=TEXT, dropdown_text_color=TEXT, font=font(11))
        self.schedule_frequency.set("Daily")
        self.schedule_frequency.grid(row=0, column=3, padx=(0, 8))
        self.schedule_time = ctk.CTkEntry(top, width=70, height=30, fg_color=SURFACE_ALT,
                                          border_color=BORDER, font=font(11))
        self.schedule_time.insert(0, "02:00")
        self.schedule_time.grid(row=0, column=4, padx=(0, 8))
        self.schedule_weekday = ctk.CTkOptionMenu(
            top, values=["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"], width=80,
            fg_color=SURFACE_ALT, button_color=SURFACE_HOVER,
            button_hover_color=SURFACE_HOVER, dropdown_fg_color=SURFACE_ALT, text_color=TEXT, dropdown_text_color=TEXT,
            font=font(11))
        self.schedule_weekday.set("Sun")
        self.schedule_weekday.grid(row=0, column=5, padx=(0, 8))
        ctk.CTkButton(top, text="Add", width=70, height=30, fg_color=ACCENT,
                      hover_color=ACCENT_HOVER, font=font(11, "bold"),
                      command=self._add_schedule).grid(row=0, column=6)
        ctk.CTkLabel(schedule.body,
                     text="Time uses 24-hour HH:MM. The weekday only applies to weekly "
                          "schedules. Custom schedules use the paths from the Scan page.",
                     font=font(9), text_color=MUTED, anchor="w").grid(
            row=1, column=0, sticky="w", pady=(6, 0))
        self.schedule_table = DataTable(schedule.body, [
            {"key": "id", "title": "ID", "width": 45, "stretch": False, "anchor": "center"},
            {"key": "name", "title": "Name", "width": 200},
            {"key": "type", "title": "Type", "width": 80, "stretch": False},
            {"key": "frequency", "title": "Frequency", "width": 90, "stretch": False},
            {"key": "time", "title": "Time", "width": 70, "stretch": False},
            {"key": "enabled", "title": "Enabled", "width": 70, "stretch": False},
            {"key": "last_run", "title": "Last run", "width": 150, "stretch": False},
        ], height=4)
        self.schedule_table.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        schedule_buttons = ctk.CTkFrame(schedule.body, fg_color="transparent")
        schedule_buttons.grid(row=3, column=0, sticky="w", pady=(10, 0))
        ctk.CTkButton(schedule_buttons, text="Run now", width=110, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=self._run_schedule_now).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkButton(schedule_buttons, text="Delete selected", width=140, height=30,
                      fg_color=DANGER_SOFT, hover_color=DANGER_HOVER, text_color=RED,
                      font=font(11),
                      command=self._delete_schedule).grid(row=0, column=1)

        admin = Card(scroll, "Privileges and data locations", "")
        admin.grid(row=7, column=0, sticky="ew", pady=(14, 0))
        admin.body.grid_columnconfigure(1, weight=1)
        self.admin_label = ctk.CTkLabel(admin.body, text="", font=font(11),
                                        text_color=TEXT, anchor="w", justify="left",
                                        wraplength=820)
        self.admin_label.grid(row=0, column=0, columnspan=2, sticky="w")
        ctk.CTkLabel(admin.body, text="Config", font=font(10), text_color=MUTED,
                     anchor="w", width=80).grid(row=1, column=0, sticky="w", pady=(8, 0))
        ctk.CTkLabel(admin.body, text=str(config.CONFIG_FILE), font=mono(10),
                     text_color=TEXT, anchor="w").grid(row=1, column=1, sticky="w",
                                                       pady=(8, 0))
        ctk.CTkLabel(admin.body, text="Database", font=font(10), text_color=MUTED,
                     anchor="w", width=80).grid(row=2, column=0, sticky="w")
        ctk.CTkLabel(admin.body, text=str(config.DB_FILE), font=mono(10),
                     text_color=TEXT, anchor="w").grid(row=2, column=1, sticky="w")
        ctk.CTkLabel(admin.body, text="Quarantine", font=font(10), text_color=MUTED,
                     anchor="w", width=80).grid(row=3, column=0, sticky="w")
        ctk.CTkLabel(admin.body, text=str(config.QUARANTINE_DIR), font=mono(10),
                     text_color=TEXT, anchor="w").grid(row=3, column=1, sticky="w")
        admin_buttons = ctk.CTkFrame(admin.body, fg_color="transparent")
        admin_buttons.grid(row=4, column=0, columnspan=2, sticky="w", pady=(10, 0))
        ctk.CTkButton(admin_buttons, text="Open data folder", width=140, height=30,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=lambda: self.app.open_path(config.USER_DATA_DIR)).grid(
                          row=0, column=0, padx=(0, 8))
        if config.IS_WINDOWS:
            ctk.CTkButton(admin_buttons, text="Restart as Administrator", width=190,
                          height=30, fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                          text_color=TEXT, font=font(11),
                          command=self.app.restart_as_admin).grid(row=0, column=1)

        app_update = Card(scroll, "Application updates",
                          "Check GitHub for a newer An AV release")
        app_update.grid(row=8, column=0, sticky="ew", pady=(14, 0))
        app_update.body.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(app_update.body, text=f"Installed version {config.APP_VERSION}",
                     font=font(11, "bold"), text_color=TEXT, anchor="w").grid(
            row=0, column=0, sticky="w")
        self.app_update_status = ctk.CTkLabel(
            app_update.body,
            text="Check for updates to see the latest release.",
            font=font(10), text_color=MUTED, anchor="w", justify="left",
            wraplength=820)
        self.app_update_status.grid(row=1, column=0, sticky="w", pady=(4, 0))
        update_actions = ctk.CTkFrame(app_update.body, fg_color="transparent")
        update_actions.grid(row=2, column=0, sticky="w", pady=(10, 0))
        ctk.CTkButton(update_actions, text="Check for updates", width=170, height=32,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER,
                      font=font(11, "bold"),
                      command=self.app.check_app_update).grid(
                          row=0, column=0, padx=(0, 8))
        ctk.CTkButton(update_actions, text="Open releases", width=140, height=32,
                      fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                      text_color=TEXT, font=font(11),
                      command=lambda: self.app.open_url(
                          self.app.app_updater.release_page())).grid(row=0, column=1)

    def _save_vt(self) -> None:
        key = self.vt_key.get().strip()
        enabled = bool(self.vt_enabled.get())
        self.app.cloud.set_api_key(key, enabled)
        self.vt_status.configure(
            text=("Cloud lookups enabled." if enabled and key else
                  "Cloud lookups disabled." if not enabled else
                  "Add an API key to enable cloud lookups."),
            text_color=GREEN if enabled and key else AMBER)
        self.app.toast("VirusTotal", "API key saved.", "success")

    def _test_vt(self) -> None:
        key = self.vt_key.get().strip()
        if key:
            self.app.cloud.set_api_key(key, bool(self.vt_enabled.get()))
        self.vt_status.configure(text="Contacting VirusTotal...", text_color=AMBER)
        self.app.test_virustotal(self._vt_result)

    def _vt_result(self, result: Dict[str, Any]) -> None:
        ok = bool(result.get("ok"))
        self.vt_status.configure(text=str(result.get("message", "")),
                                 text_color=GREEN if ok else RED)

    def _save_scan(self) -> None:
        try:
            threads = max(1, min(32, int(self.threads_menu.get())))
            max_size = max(1, min(4096, int(self.max_size.get().strip())))
        except ValueError:
            self.app.toast("Invalid value", "Enter numeric values for the scan limits.",
                           "error")
            return
        self.app.cfg.update({
            "scan.worker_threads": threads,
            "scan.max_file_size_mb": max_size,
            "scan.deep_scan": bool(self.deep_scan.get()),
            "scan.auto_quarantine": bool(self.auto_quarantine.get()),
        })
        self.app.detector.reload_config()
        self.app.toast("Settings", "Scan settings saved.", "success")

    def _save_updates(self) -> None:
        try:
            hours = max(1, int(self.update_hours.get().strip()))
        except ValueError:
            self.app.toast("Invalid value", "Update interval must be a number.", "error")
            return
        self.app.cfg.update({
            "scheduler.signature_update_url": self.signature_url.get().strip(),
            "scheduler.yara_update_url": self.yara_url.get().strip(),
            "scheduler.signature_update_enabled": bool(self.auto_update.get()),
            "scheduler.signature_update_hours": hours,
        })
        self.app.toast("Settings", "Update settings saved.", "success")

    def _save_ui(self) -> None:
        self.app.cfg.update({
            "ui.close_to_tray": bool(self.close_to_tray.get()),
            "ui.show_notifications": bool(self.notifications.get()),
            "ui.start_minimized": bool(self.start_minimized.get()),
        })
        self.app.apply_ui_settings()
        self.app.toast("Settings", "Interface settings saved.", "success")

    def _save_exclusions(self) -> None:
        raw = self.exclusions_box.get("1.0", "end")
        entries = [line.strip() for line in raw.splitlines() if line.strip()]
        self.app.cfg.set("scan.exclusions", entries)
        self.app.detector.reload_config()
        if self.app.realtime.is_running:
            self.app.reload_realtime()
        self.app.toast("Settings", f"Saved {len(entries)} exclusion(s).", "success")

    def _import_signatures(self) -> None:
        path = filedialog.askopenfilename(
            title="Import signature file",
            filetypes=[("JSON signature files", "*.json"), ("All files", "*.*")])
        if not path:
            return
        self.app.import_signatures(path)

    def _add_whitelist(self) -> None:
        path = filedialog.askopenfilename(title="Whitelist a file")
        if not path:
            return
        ok, message = self.app.add_whitelist_path(path)
        self.app.toast("Whitelist", message, "success" if ok else "error")
        self.refresh()

    def _remove_whitelist(self) -> None:
        row = self.whitelist_table.selected_data()
        if not row:
            self.app.toast("Whitelist", "Select an entry first.", "warning")
            return
        self.app.db.remove_whitelist(int(row["id"]))
        self.refresh()
        self.app.toast("Whitelist", "Entry removed.", "success")

    def _add_schedule(self) -> None:
        name = self.schedule_name.get().strip() or "Scheduled scan"
        run_time = self.schedule_time.get().strip()
        try:
            time.strptime(run_time, "%H:%M")
        except ValueError:
            self.app.toast("Schedule", "Time must use HH:MM (24-hour).", "error")
            return
        scan_type = self.schedule_type.get().lower()
        paths = None
        if scan_type == "custom":
            scan_view = self.app.views.get("scan")
            raw = scan_view.path_entry.get().strip() if scan_view is not None else ""
            if not raw or not os.path.exists(raw):
                raw = filedialog.askdirectory(
                    title="Choose the folder for this scheduled scan")
            if not raw or not os.path.exists(raw):
                self.app.toast("Schedule",
                               "Choose an existing folder for a custom schedule.",
                               "error")
                return
            paths = [raw]
        weekday = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].index(
            self.schedule_weekday.get())
        self.app.db.add_schedule(
            name=name,
            scan_type=scan_type,
            frequency=self.schedule_frequency.get().lower(),
            run_time=run_time,
            weekday=weekday,
            paths=paths,
            enabled=True)
        self.schedule_name.delete(0, "end")
        self.refresh()
        self.app.toast("Schedule", f"Added '{name}' at {run_time}.", "success")

    def _delete_schedule(self) -> None:
        row = self.schedule_table.selected_data()
        if not row:
            self.app.toast("Schedule", "Select a schedule first.", "warning")
            return
        self.app.db.delete_schedule(int(row["id"]))
        self.refresh()
        self.app.toast("Schedule", "Schedule deleted.", "success")

    def _run_schedule_now(self) -> None:
        row = self.schedule_table.selected_data()
        if not row:
            self.app.toast("Schedule", "Select a schedule first.", "warning")
            return
        if self.app.scheduler.run_now(int(row["id"])):
            self.app.toast("Schedule", f"Started '{row['name']}'.", "success")
            self.app.show_view("scan")
        else:
            self.app.toast("Schedule", "Could not start the scan.", "error")

    def refresh(self) -> None:
        schedules = self.app.db.list_schedules()
        self.schedule_table.set_rows([
            {"id": item.get("id"), "name": item.get("name", ""),
             "type": item.get("scan_type", "").capitalize(),
             "frequency": item.get("frequency", "").capitalize(),
             "time": item.get("run_time", ""),
             "enabled": "yes" if item.get("enabled") else "no",
             "last_run": _fmt_ts(item.get("last_run")) or "never"}
            for item in schedules
        ])
        entries = self.app.db.list_whitelist()
        self.whitelist_table.set_rows([
            {"id": entry.get("id"), "hash": entry.get("hash") or "-",
             "path": shorten(entry.get("path") or "-", 60),
             "reason": entry.get("reason") or ""}
            for entry in entries
        ])
        admin = config.is_admin()
        self.admin_label.configure(
            text=("Running with administrator privileges. All protection modules "
                  "can operate." if admin else
                  "Running as a standard user. Registry HKLM changes, hosts restore "
                  "and some network details require 'Run as Administrator'."),
            text_color=GREEN if admin else AMBER)
