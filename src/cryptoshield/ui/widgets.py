"""Reusable Tkinter widgets, tooltips, status banners, and background workers."""
import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Optional

from cryptoshield.ui.theme import (
    ACCENT,
    BG,
    BORDER,
    FG,
    FONT,
    GREEN,
    GREEN_BG,
    MONO,
    MUTED,
    PANEL,
    PANEL2,
    RED,
    RED_BG,
    VIOLET_SOFT,
    WARN,
    WARN_BG,
)


def run_in_background(
    root: tk.Misc,
    task: Callable[[], Any],
    on_success: Callable[[Any], None],
    on_error: Callable[[Exception], None],
    busy_widgets: Optional[list] = None,
) -> None:
    """Execute task on a daemon thread and dispatch callbacks safely on the Tk main thread."""
    widgets = busy_widgets or []
    for w in widgets:
        try:
            w.configure(state="disabled")
        except tk.TclError:
            pass
    try:
        root.configure(cursor="watch")
    except tk.TclError:
        pass

    def _finish(callback: Callable[[Any], None], arg: Any) -> None:
        try:
            root.configure(cursor="")
        except tk.TclError:
            pass
        for w in widgets:
            try:
                w.configure(state="normal")
            except tk.TclError:
                pass
        callback(arg)

    def _worker() -> None:
        try:
            result = task()
        except Exception as exc:
            root.after(0, lambda e=exc: _finish(on_error, e))
        else:
            root.after(0, lambda r=result: _finish(on_success, r))

    threading.Thread(target=_worker, daemon=True).start()


def confirm_output_path(default_path: str, filetypes=None) -> Optional[str]:
    """Prevent accidental overwrite by confirming or prompting for an alternate path."""
    if not os.path.exists(default_path):
        return default_path
    overwrite = messagebox.askyesnocancel(
        "Dosya Zaten Mevcut",
        f"'{os.path.basename(default_path)}' dosyası zaten mevcut.\n\n"
        "Evet: Mevcut dosyanın üzerine yaz\n"
        "Hayır: Farklı bir kayıt konumu seç\n"
        "İptal: İşlemi durdur",
    )
    if overwrite is True:
        return default_path
    if overwrite is False:
        return (
            filedialog.asksaveasfilename(
                initialdir=os.path.dirname(default_path),
                initialfile=os.path.basename(default_path),
                filetypes=filetypes or [("Tüm dosyalar", "*.*")],
            )
            or None
        )
    return None


class Tooltip:
    """Lightweight hover tooltip for Tkinter widgets."""

    def __init__(self, widget: tk.Widget, text: str) -> None:
        self.widget = widget
        self.text = text
        self.tip: Optional[tk.Toplevel] = None
        widget.bind("<Enter>", self._show)
        widget.bind("<Leave>", self._hide)

    def _show(self, _event=None) -> None:
        if self.tip or not self.text:
            return
        x = self.widget.winfo_rootx() + 16
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry(f"+{x}+{y}")
        lbl = tk.Label(
            self.tip,
            text=self.text,
            bg="#1e293b",
            fg=FG,
            font=(FONT, 9),
            padx=10,
            pady=5,
            relief="solid",
            borderwidth=1,
        )
        lbl.pack()

    def _hide(self, _event=None) -> None:
        if self.tip:
            self.tip.destroy()
            self.tip = None


class StatusBanner(tk.Frame):
    """Inline semantic status banner (info, success, warning, error)."""

    STYLES = {
        "info": (VIOLET_SOFT, "#c4b5fd"),
        "success": (GREEN_BG, GREEN),
        "warning": (WARN_BG, WARN),
        "error": (RED_BG, RED),
    }

    def __init__(self, parent: tk.Misc, initial_text: str = "", level: str = "info") -> None:
        bg_col, fg_col = self.STYLES.get(level, self.STYLES["info"])
        super().__init__(parent, bg=bg_col, padx=12, pady=8, highlightthickness=1, highlightbackground=BORDER)
        self.label = tk.Label(
            self,
            text=initial_text,
            bg=bg_col,
            fg=fg_col,
            font=(FONT, 9),
            wraplength=840,
            justify="left",
        )
        self.label.pack(anchor="w", fill="x")

    def set(self, text: str, level: str = "info") -> None:
        bg_col, fg_col = self.STYLES.get(level, self.STYLES["info"])
        self.configure(bg=bg_col)
        self.label.configure(text=text, bg=bg_col, fg=fg_col)


class BaseTab(tk.Frame):
    """Scrollable, responsive base frame and widget factory for CryptoShield tabs."""

    def __init__(self, parent: tk.Misc, root: tk.Tk) -> None:
        super().__init__(parent, bg=BG)
        self.root = root

        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, borderwidth=0)
        self.vscroll = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.body = tk.Frame(self.canvas, bg=BG, padx=22, pady=18)

        self._window_id = self.canvas.create_window((0, 0), window=self.body, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vscroll.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        self.vscroll.pack(side="right", fill="y")

        self.body.bind("<Configure>", self._on_body_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)

    def _on_body_configure(self, _event=None) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event) -> None:
        self.canvas.itemconfigure(self._window_id, width=event.width)

    def make_panel(self, parent: tk.Misc, title: str, desc: str = "") -> tk.Frame:
        p = tk.Frame(
            parent,
            bg=PANEL,
            padx=20,
            pady=18,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        tk.Label(p, text=title, bg=PANEL, fg=FG, font=(FONT, 15, "bold")).pack(anchor="w")
        if desc:
            tk.Label(
                p, text=desc, bg=PANEL, fg=MUTED, font=(FONT, 9), wraplength=860, justify="left"
            ).pack(anchor="w", pady=(4, 12))
        return p

    def make_label(self, parent: tk.Misc, text: str) -> tk.Label:
        lbl = tk.Label(parent, text=text, bg=PANEL, fg=MUTED, font=(FONT, 9, "bold"))
        lbl.pack(anchor="w", pady=(10, 4))
        return lbl

    def make_text(self, parent: tk.Misc, height: int = 5) -> tk.Text:
        box = tk.Frame(parent, bg=PANEL2, highlightthickness=1, highlightbackground=BORDER)
        box.pack(fill="x", expand=False)
        txt = tk.Text(
            box,
            height=height,
            bg=PANEL2,
            fg=FG,
            insertbackground=FG,
            relief="flat",
            padx=10,
            pady=8,
            wrap="word",
            font=(MONO, 10),
        )
        scroll = ttk.Scrollbar(box, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=scroll.set)
        txt.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        return txt

    def make_password_entry(self, parent: tk.Misc, width: int = 50) -> ttk.Entry:
        row = tk.Frame(parent, bg=PANEL)
        row.pack(fill="x")
        entry = ttk.Entry(row, show="•", width=width)
        entry.pack(side="left", fill="x", expand=True, ipady=4)
        visible = tk.BooleanVar(value=False)

        def _toggle() -> None:
            show = not visible.get()
            visible.set(show)
            entry.configure(show="" if show else "•")
            btn.configure(text="Gizle" if show else "Göster")

        btn = ttk.Button(row, text="Göster", style="Secondary.TButton", command=_toggle, width=7)
        btn.pack(side="left", padx=(8, 0))
        Tooltip(btn, "Parola görünürlüğünü aç / kapat")
        return entry

    def make_row(self, parent: tk.Misc) -> tk.Frame:
        r = tk.Frame(parent, bg=PANEL)
        r.pack(fill="x", pady=(12, 0))
        return r

    def make_button(
        self,
        row: tk.Misc,
        label: str,
        cmd: Callable[[], None],
        secondary: bool = False,
        tooltip: str = "",
    ) -> ttk.Button:
        style = "Secondary.TButton" if secondary else "TButton"
        btn = ttk.Button(row, text=label, command=cmd, style=style)
        btn.pack(side="left", padx=(0, 8))
        if tooltip:
            Tooltip(btn, tooltip)
        return btn

    def make_banner(self, parent: tk.Misc, text: str, level: str = "info") -> StatusBanner:
        banner = StatusBanner(parent, text, level)
        banner.pack(fill="x", pady=(12, 0))
        return banner

    @staticmethod
    def get_text(widget: tk.Text) -> str:
        return widget.get("1.0", "end-1c")

    @staticmethod
    def set_text(widget: tk.Text, value: str) -> None:
        widget.delete("1.0", "end")
        widget.insert("1.0", value)

    def copy_text(self, widget: tk.Text) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(self.get_text(widget))

    @staticmethod
    def show_error(err: Any) -> None:
        messagebox.showerror("CryptoShield — Hata", str(err))

    @staticmethod
    def show_info(title: str, msg: str) -> None:
        messagebox.showinfo(title, msg)
