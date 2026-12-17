"""Reusable CustomTkinter widgets for the light aqua-glass theme."""

from __future__ import annotations

import math
import platform
import tkinter as tk
from tkinter import ttk
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import customtkinter as ctk

# ---------------------------------------------------------------------------
# Palette: pale water, frosted glass and deep-teal ink
# ---------------------------------------------------------------------------
BG = "#DDF6FA"
SIDEBAR = "#F2FDFF"
SURFACE = "#FAFEFF"
SURFACE_ALT = "#E6F8FC"
SURFACE_HOVER = "#D2F1F7"
BORDER = "#A9DEE8"
GLASS_BORDER = "#FFFFFF"
GLASS_HIGHLIGHT = "#FFFFFF"
TEXT = "#0B3A47"
MUTED = "#5B8794"
ACCENT = "#0891B2"
ACCENT_HOVER = "#0E7490"
ACCENT_BRIGHT = "#0E7490"
ACCENT_SOFT = "#D6F4FA"
ON_ACCENT = "#FFFFFF"
GREEN = "#0E9F7A"
RED = "#DC4C64"
AMBER = "#C9821A"
PURPLE = "#6D63C8"
CYAN = "#0891B2"
WATER_DEEP = "#7EDCE6"
WATER_LIGHT = "#EDFEFF"
DANGER_SOFT = "#FDE7EC"
DANGER_HOVER = "#F8D0D9"
SUCCESS_SOFT = "#DFF8EF"
SUCCESS_HOVER = "#C9F1E2"
WARN_SOFT = "#FFF4DB"
WARN_HOVER = "#FBE8BF"

FONT_FAMILY = "Segoe UI" if platform.system() == "Windows" else "DejaVu Sans"
MONO_FAMILY = "Consolas" if platform.system() == "Windows" else "DejaVu Sans Mono"


def font(size: int = 13, weight: str = "normal") -> ctk.CTkFont:
    return ctk.CTkFont(family=FONT_FAMILY, size=size, weight=weight)


def mono(size: int = 12) -> ctk.CTkFont:
    return ctk.CTkFont(family=MONO_FAMILY, size=size)


def configure_styles(root: tk.Misc) -> None:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure(
        "AV.Treeview",
        background=SURFACE,
        fieldbackground=SURFACE,
        foreground=TEXT,
        borderwidth=0,
        rowheight=30,
        font=(FONT_FAMILY, 10),
    )
    style.configure(
        "AV.Treeview.Heading",
        background=SURFACE_ALT,
        foreground=MUTED,
        borderwidth=0,
        relief="flat",
        font=(FONT_FAMILY, 10, "bold"),
        padding=(8, 8),
    )
    style.map(
        "AV.Treeview",
        background=[("selected", ACCENT)],
        foreground=[("selected", "#FFFFFF")],
    )
    style.map("AV.Treeview.Heading", background=[("active", SURFACE_HOVER)])
    style.layout("AV.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------
def human_bytes(size: float) -> str:
    size = float(size or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{size:.1f} TB"


def shorten(text: str, length: int = 70) -> str:
    text = str(text or "")
    if len(text) <= length:
        return text
    return "..." + text[-(length - 3):]


def human_time(seconds: float) -> str:
    seconds = max(0, int(seconds or 0))
    if seconds >= 3600:
        return f"{seconds // 3600}h {(seconds % 3600) // 60:02d}m"
    if seconds >= 60:
        return f"{seconds // 60}m {seconds % 60:02d}s"
    return f"{seconds}s"


def _mix_color(first: str, second: str, amount: float) -> str:
    amount = max(0.0, min(1.0, amount))
    one = first.lstrip("#")
    two = second.lstrip("#")
    parts = []
    for index in range(0, 6, 2):
        a = int(one[index:index + 2], 16)
        b = int(two[index:index + 2], 16)
        parts.append(f"{int(a + (b - a) * amount):02X}")
    return "#" + "".join(parts)


class _AnimatedWater(tk.Canvas):
    """Small, low-cost animated water surface drawn with Canvas primitives."""

    def __init__(self, master, *, height: Optional[int] = None,
                 background: str = SIDEBAR, compact: bool = False, **kwargs):
        options: Dict[str, Any] = {
            "bg": background,
            "highlightthickness": 0,
            "bd": 0,
            "takefocus": 0,
        }
        if height is not None:
            options["height"] = height
        options.update(kwargs)
        super().__init__(master, **options)
        self._phase = 0.0
        self._job: Optional[str] = None
        self._size = (1, 1)
        self._compact = compact
        self.bind("<Configure>", self._on_configure)
        self._schedule()

    def _on_configure(self, event: tk.Event) -> None:
        self._size = (max(1, event.width), max(1, event.height))
        self._draw()

    def _schedule(self) -> None:
        self._job = self.after(150 if self._compact else 180, self._tick)

    def _tick(self) -> None:
        if not self.winfo_exists():
            return
        if not self.winfo_viewable():
            self._job = self.after(600, self._tick)
            return
        self._phase += 0.12
        self._draw()
        self._schedule()

    def destroy(self) -> None:
        if self._job is not None:
            try:
                self.after_cancel(self._job)
            except tk.TclError:
                pass
            self._job = None
        super().destroy()

    def _draw(self) -> None:
        width, height = self._size
        if width < 2 or height < 2:
            return
        self.delete("water")
        bands = 14 if self._compact else 26
        for index in range(bands):
            ratio = index / max(1, bands - 1)
            color = _mix_color(WATER_LIGHT, WATER_DEEP, 0.10 + 0.42 * ratio)
            y0 = int(height * index / bands)
            y1 = int(height * (index + 1) / bands) + 1
            self.create_rectangle(0, y0, width, y1, fill=color,
                                  outline="", tags="water")
        bubbles = (
            (0.12, 0.28, 9), (0.34, 0.64, 5), (0.58, 0.22, 7),
            (0.76, 0.52, 11), (0.90, 0.30, 4),
        )
        for index, (x_ratio, y_ratio, radius) in enumerate(bubbles):
            drift = math.sin(self._phase * 0.7 + index) * 8
            x = width * x_ratio + drift
            y = height * y_ratio
            self.create_oval(x - radius, y - radius, x + radius, y + radius,
                             outline=_mix_color(WATER_LIGHT, ACCENT, 0.35),
                             width=1, tags="water")
        layers = 2 if self._compact else 3
        for layer in range(layers):
            base = height * (0.58 + layer * 0.12)
            amplitude = 4 + layer * 2
            points: List[float] = []
            step = 18
            for x in range(0, width + step, step):
                y = base + math.sin(
                    x / 52.0 + self._phase * (1 + layer * 0.18) + layer) * amplitude
                points.extend((x, y))
            self.create_line(
                *points, fill=_mix_color(ACCENT, WATER_LIGHT, 0.35 + layer * 0.2),
                width=2 if self._compact else 3, smooth=True,
                splinesteps=8, tags="water")


class WaterBackdrop(_AnimatedWater):
    """Ambient water surface behind the window's transparent margins."""

    def __init__(self, master, **kwargs):
        super().__init__(master, background=BG, compact=False, **kwargs)


class WaterRibbon(_AnimatedWater):
    """Compact water strip for the sidebar and hero panel."""

    def __init__(self, master, height: int = 58,
                 background: str = SIDEBAR, **kwargs):
        super().__init__(master, height=height, background=background,
                         compact=True, **kwargs)


class WaterProgressBar(tk.Canvas):
    """Glass trough filled with animated water instead of a flat progress bar."""

    def __init__(self, master, height: int = 14, **kwargs):
        super().__init__(master, height=height, bg=SURFACE_ALT,
                         highlightthickness=0, bd=0, takefocus=0, **kwargs)
        self._target = 0.0
        self._value = 0.0
        self._phase = 0.0
        self._size = (1, height)
        self._job: Optional[str] = None
        self.bind("<Configure>", self._on_configure)
        self._schedule()

    def _on_configure(self, event: tk.Event) -> None:
        self._size = (max(1, event.width), max(1, event.height))
        self._draw()

    def _schedule(self) -> None:
        self._job = self.after(90, self._tick)

    def _tick(self) -> None:
        if not self.winfo_exists():
            return
        if not self.winfo_viewable():
            self._job = self.after(600, self._tick)
            return
        self._value += (self._target - self._value) * 0.22
        if abs(self._target - self._value) < 0.001:
            self._value = self._target
        self._phase += 0.16
        self._draw()
        self._schedule()

    def destroy(self) -> None:
        if self._job is not None:
            try:
                self.after_cancel(self._job)
            except tk.TclError:
                pass
            self._job = None
        super().destroy()

    def set(self, value: float) -> None:
        self._target = max(0.0, min(1.0, float(value)))

    def _draw(self) -> None:
        width, height = self._size
        if width < 2 or height < 2:
            return
        self.delete("water")
        self.create_rectangle(0, 0, width - 1, height - 1,
                              fill=SURFACE_ALT, outline=BORDER, width=1,
                              tags="water")
        fill_width = int((width - 2) * self._value)
        if fill_width > 1:
            top = 2.0
            points: List[float] = [1, height - 1]
            for x in range(1, fill_width + 2, 6):
                y = top + math.sin(x / 9.0 + self._phase) * 2.0
                points.extend((x, y))
            points.extend((fill_width + 1, height - 1))
            self.create_polygon(points, fill=ACCENT, outline="", tags="water")
            wave: List[float] = []
            for x in range(1, fill_width + 2, 6):
                wave.extend((x, top + math.sin(x / 9.0 + self._phase) * 2.0))
            self.create_line(*wave, fill="#D9FAFF", width=2, smooth=True,
                             tags="water")
            for index in range(4):
                bubble_x = (self._phase * 8 + index * 19) % max(1, fill_width)
                bubble_y = height - 3 - (index % 2) * 3
                radius = 1 + index % 2
                self.create_oval(bubble_x - radius, bubble_y - radius,
                                 bubble_x + radius, bubble_y + radius,
                                 fill="#C9F7FF", outline="", tags="water")
        self.create_line(1, 1, width - 2, 1, fill=GLASS_HIGHLIGHT,
                         tags="water")


# ---------------------------------------------------------------------------
# Widgets
# ---------------------------------------------------------------------------
class Card(ctk.CTkFrame):
    def __init__(self, master, title: str = "", subtitle: str = "",
                 accent: Optional[str] = None, **kwargs):
        kwargs.setdefault("fg_color", SURFACE)
        kwargs.setdefault("corner_radius", 18)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", BORDER)
        super().__init__(master, **kwargs)
        self.grid_columnconfigure(0, weight=1)
        ctk.CTkFrame(self, height=4, fg_color=accent or ACCENT,
                     corner_radius=2).grid(row=0, column=0, sticky="ew",
                                           padx=14, pady=(8, 0))
        ctk.CTkFrame(self, height=1, fg_color=GLASS_HIGHLIGHT,
                     corner_radius=0).grid(row=1, column=0, sticky="ew",
                                           padx=18, pady=(1, 0))
        row = 2
        if title:
            header = ctk.CTkFrame(self, fg_color="transparent")
            header.grid(row=row, column=0, sticky="ew", padx=16, pady=(10, 4))
            header.grid_columnconfigure(0, weight=1)
            ctk.CTkLabel(header, text=title, font=font(13, "bold"),
                         text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="w")
            if subtitle:
                ctk.CTkLabel(header, text=subtitle, font=font(10),
                             text_color=MUTED, anchor="w").grid(row=1, column=0, sticky="w")
            row += 1
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.grid(row=row, column=0, sticky="nsew", padx=16,
                       pady=(4, 14) if title else 14)
        self.grid_rowconfigure(row, weight=1)
        self.body.grid_columnconfigure(0, weight=1)


class StatCard(ctk.CTkFrame):
    def __init__(self, master, title: str, value: str = "0", subtitle: str = "",
                 accent: str = ACCENT, glyph: str = "\u25C6"):
        super().__init__(master, fg_color=SURFACE, corner_radius=16,
                         border_width=1, border_color=BORDER)
        self.grid_columnconfigure(1, weight=1)
        badge = ctk.CTkFrame(self, width=42, height=42, fg_color=ACCENT_SOFT,
                             corner_radius=13, border_width=1,
                             border_color=GLASS_BORDER)
        badge.grid(row=0, column=0, rowspan=3, padx=(12, 10), pady=14,
                   sticky="n")
        badge.grid_propagate(False)
        ctk.CTkLabel(badge, text=glyph, font=font(19, "bold"),
                     text_color=accent).place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkLabel(self, text=title.upper(), font=font(9, "bold"),
                     text_color=MUTED, anchor="w").grid(
            row=0, column=1, sticky="w", padx=(0, 12), pady=(14, 0))
        self.value_label = ctk.CTkLabel(self, text=value, font=font(27, "bold"),
                                        text_color=TEXT, anchor="w")
        self.value_label.grid(row=1, column=1, sticky="w", padx=(0, 12))
        self.subtitle_label = ctk.CTkLabel(self, text=subtitle, font=font(10),
                                           text_color=MUTED, anchor="w")
        self.subtitle_label.grid(row=2, column=1, sticky="w", padx=(0, 12), pady=(0, 14))

    def update_value(self, value: Any, subtitle: Optional[str] = None) -> None:
        self.value_label.configure(text=str(value))
        if subtitle is not None:
            self.subtitle_label.configure(text=subtitle)


class StatusPill(ctk.CTkFrame):
    def __init__(self, master, text: str = "", color: str = MUTED, width: int = 0):
        super().__init__(master, fg_color=ACCENT_SOFT, corner_radius=12,
                         border_width=1, border_color=GLASS_BORDER)
        self.dot = ctk.CTkLabel(self, text="\u25CF", font=font(10), text_color=color)
        self.dot.grid(row=0, column=0, padx=(11, 5), pady=5)
        self.label = ctk.CTkLabel(self, text=text, font=font(10, "bold"),
                                  text_color=TEXT)
        self.label.grid(row=0, column=1, padx=(0, 11), pady=5)
        if width:
            self.configure(width=width)

    def set(self, text: str, color: str) -> None:
        self.label.configure(text=text)
        self.dot.configure(text_color=color)


class ToggleRow(ctk.CTkFrame):
    def __init__(self, master, name: str, title: str, description: str = "",
                 enabled: bool = False, command: Optional[Callable[[bool], None]] = None):
        super().__init__(master, fg_color="transparent")
        self.name = name
        self._command = command
        self._enabled = enabled
        self.grid_columnconfigure(0, weight=1)
        text_frame = ctk.CTkFrame(self, fg_color="transparent")
        text_frame.grid(row=0, column=0, sticky="ew", padx=(0, 10), pady=6)
        text_frame.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(text_frame, text=title, font=font(12, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="w")
        if description:
            ctk.CTkLabel(text_frame, text=description, font=font(10),
                         text_color=MUTED, anchor="w", justify="left",
                         wraplength=560).grid(row=1, column=0, sticky="w")
        self.switch = ctk.CTkSwitch(self, text="", width=44, height=22,
                                    fg_color=SURFACE_ALT,
                                    progress_color=ACCENT if enabled else BORDER,
                                    button_color=GLASS_HIGHLIGHT,
                                    button_hover_color=GLASS_HIGHLIGHT,
                                    command=self._on_toggle)
        self.switch.grid(row=0, column=1, sticky="e", padx=(4, 0))
        self.set(enabled, notify=False)

    def _on_toggle(self) -> None:
        self._enabled = bool(self.switch.get())
        self.switch.configure(progress_color=ACCENT if self._enabled else BORDER)
        if self._command:
            self._command(self._enabled)

    def set(self, value: bool, notify: bool = False) -> None:
        self._enabled = bool(value)
        if value:
            self.switch.select()
        else:
            self.switch.deselect()
        self.switch.configure(progress_color=ACCENT if value else BORDER)
        if notify and self._command:
            self._command(bool(value))

    def get(self) -> bool:
        return bool(self.switch.get())


class DataTable(ctk.CTkFrame):
    """Frosted ttk.Treeview with a scrollbar and tag support."""

    def __init__(self, master, columns: Sequence[Dict[str, Any]], height: int = 8,
                 tag_colors: Optional[Dict[str, str]] = None):
        super().__init__(master, fg_color="transparent")
        self.columns = list(columns)
        self._data: List[Any] = []
        self._rows_signature: Optional[tuple] = None
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        keys = [column["key"] for column in self.columns]
        self.tree = ttk.Treeview(self, columns=keys, show="headings",
                                 height=height, style="AV.Treeview")
        for column in self.columns:
            self.tree.heading(column["key"], text=column.get("title", column["key"]),
                              anchor=column.get("anchor", "w"))
            self.tree.column(column["key"], width=int(column.get("width", 120)),
                             minwidth=int(column.get("minwidth", 60)),
                             anchor=column.get("anchor", "w"),
                             stretch=bool(column.get("stretch", True)))
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.scrollbar = ctk.CTkScrollbar(self, command=self.tree.yview,
                                          fg_color="transparent",
                                          button_color=SURFACE_ALT,
                                          button_hover_color=SURFACE_HOVER)
        self.scrollbar.grid(row=0, column=1, sticky="ns", padx=(4, 0))
        self.tree.configure(yscrollcommand=self.scrollbar.set)
        for tag, color in (tag_colors or {}).items():
            self.tree.tag_configure(tag, foreground=color)

    def set_rows(self, rows: Iterable[Any], tags: Optional[Iterable[str]] = None,
                 tag_fn: Optional[Callable[[Any], str]] = None) -> None:
        tag_list = list(tags) if tags is not None else None
        prepared = []
        signature = []
        for index, row in enumerate(rows):
            if isinstance(row, dict):
                values = [row.get(column["key"], "") for column in self.columns]
            else:
                values = list(row)
            row_tag = tag_fn(row) if tag_fn else (tag_list[index] if tag_list else "")
            prepared.append((row, values, row_tag))
            signature.append((tuple(values), row_tag))
        # Periodic dashboard/network refreshes often produce identical rows.
        # Skip the Treeview teardown so selection and scroll position survive.
        if signature == self._rows_signature:
            return
        self.clear()
        for row, values, row_tag in prepared:
            self._data.append(row)
            tag = (row_tag,) if row_tag else ()
            self.tree.insert("", "end", values=values, tags=tag)
        self._rows_signature = signature

    def clear(self) -> None:
        self._data = []
        self._rows_signature = None
        for item in self.tree.get_children():
            self.tree.delete(item)

    def selected(self) -> Optional[Tuple[str, ...]]:
        selection = self.tree.selection()
        if not selection:
            return None
        return tuple(self.tree.item(selection[0], "values"))

    def selected_data(self) -> Optional[Any]:
        selection = self.tree.selection()
        if not selection:
            return None
        index = self.tree.index(selection[0])
        if 0 <= index < len(self._data):
            return self._data[index]
        return None

    def selected_item(self) -> Optional[str]:
        selection = self.tree.selection()
        return selection[0] if selection else None

    def bind_double_click(self, callback: Callable[[Any], None]) -> None:
        self.tree.bind("<Double-1>", lambda _event: callback(self.selected()))


class ScanProgressPanel(ctk.CTkFrame):
    def __init__(self, master, on_pause: Callable[[], None],
                 on_stop: Callable[[], None]):
        super().__init__(master, fg_color=SURFACE, corner_radius=18,
                         border_width=1, border_color=BORDER)
        self.grid_columnconfigure(0, weight=1)
        self.status_label = ctk.CTkLabel(self, text="Idle", font=font(13, "bold"),
                                         text_color=TEXT, anchor="w")
        self.status_label.grid(row=0, column=0, sticky="w", padx=16, pady=(14, 2))
        self.percent_label = ctk.CTkLabel(self, text="0%", font=font(22, "bold"),
                                          text_color=ACCENT, anchor="e")
        self.percent_label.grid(row=0, column=1, sticky="e", padx=16, pady=(14, 2))
        self.progress = WaterProgressBar(self, height=14)
        self.progress.set(0)
        self.progress.grid(row=1, column=0, columnspan=2, sticky="ew", padx=16,
                           pady=(4, 0))
        self.counts_label = ctk.CTkLabel(self, text="0 files scanned  |  0 threats  |  0 suspicious",
                                         font=font(10), text_color=MUTED, anchor="w")
        self.counts_label.grid(row=2, column=0, columnspan=2, sticky="w", padx=16, pady=(6, 0))
        self.path_label = ctk.CTkLabel(self, text="", font=mono(10), text_color=MUTED,
                                       anchor="w", wraplength=760, justify="left")
        self.path_label.grid(row=3, column=0, columnspan=2, sticky="w", padx=16, pady=(2, 0))
        controls = ctk.CTkFrame(self, fg_color="transparent")
        controls.grid(row=4, column=0, columnspan=2, sticky="ew", padx=16, pady=(10, 14))
        controls.grid_columnconfigure(3, weight=1)
        self.pause_button = ctk.CTkButton(controls, text="Pause", width=100,
                                          fg_color=SURFACE_ALT, hover_color=SURFACE_HOVER,
                                          text_color=TEXT, command=on_pause,
                                          state="disabled", corner_radius=8)
        self.pause_button.grid(row=0, column=0, padx=(0, 8))
        self.stop_button = ctk.CTkButton(controls, text="Stop", width=100,
                                         fg_color=DANGER_SOFT,
                                         hover_color=DANGER_HOVER,
                                         text_color=RED, command=on_stop,
                                         state="disabled", corner_radius=8)
        self.stop_button.grid(row=0, column=1)
        self.detail_label = ctk.CTkLabel(controls, text="", font=font(10),
                                         text_color=MUTED, anchor="e")
        self.detail_label.grid(row=0, column=3, sticky="e")

    def update_progress(self, info: Dict[str, Any]) -> None:
        percent = float(info.get("percent", 0))
        self.progress.set(max(0.0, min(1.0, percent / 100)))
        self.percent_label.configure(text=f"{percent:.0f}%")
        status = str(info.get("status", "idle")).capitalize()
        self.status_label.configure(text=f"{status} \u2014 {info.get('scan_type', '')} scan".strip())
        self.counts_label.configure(
            text=(f"{info.get('scanned', 0):,} files scanned  |  "
                  f"{info.get('threats', 0)} threats  |  "
                  f"{info.get('suspicious', 0)} suspicious  |  "
                  f"{info.get('errors', 0)} errors"))
        current = str(info.get("current_path", "") or "")
        self.path_label.configure(text=shorten(current, 110))
        self.detail_label.configure(
            text=(f"Elapsed {info.get('elapsed_text', '0s')}  |  "
                  f"ETA {info.get('eta_text', '0s')}  |  "
                  f"{info.get('total', 0):,} files queued"))
        status_value = str(info.get("status", "idle"))
        if status_value == "running":
            self.pause_button.configure(state="normal", text="Pause")
            self.stop_button.configure(state="normal")
        elif status_value == "preparing":
            self.pause_button.configure(state="disabled", text="Pause")
            self.stop_button.configure(state="normal")
        elif status_value == "paused":
            self.pause_button.configure(state="normal", text="Resume")
            self.stop_button.configure(state="normal")
        elif status_value in ("stopping",):
            self.pause_button.configure(state="disabled")
            self.stop_button.configure(state="disabled")
        else:
            self.pause_button.configure(state="disabled", text="Pause")
            self.stop_button.configure(state="disabled")


class EmptyState(ctk.CTkFrame):
    def __init__(self, master, text: str, glyph: str = "\u2714"):
        super().__init__(master, fg_color="transparent")
        ctk.CTkLabel(self, text=glyph, font=font(28), text_color=WATER_DEEP).pack(pady=(20, 4))
        ctk.CTkLabel(self, text=text, font=font(11), text_color=MUTED).pack(pady=(0, 20))
