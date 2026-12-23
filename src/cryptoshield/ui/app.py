"""Main CryptoShield application window with fixed left sidebar and Turkish UI."""
import logging
import platform
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Dict

from cryptoshield.ui.state import SessionState
from cryptoshield.ui.tabs.aes_tab import AesTab
from cryptoshield.ui.tabs.analysis_tab import AnalysisTab
from cryptoshield.ui.tabs.benchmark_tab import BenchmarkTab
from cryptoshield.ui.tabs.classical_tab import ClassicalTab
from cryptoshield.ui.tabs.hash_tab import HashTab
from cryptoshield.ui.tabs.hybrid_tab import HybridTab
from cryptoshield.ui.tabs.keys_tab import KeysTab
from cryptoshield.ui.tabs.overview import OverviewTab
from cryptoshield.ui.tabs.stego_tab import StegoTab
from cryptoshield.ui.theme import (
    ACCENT,
    BG,
    BORDER,
    FG,
    FONT,
    GREEN,
    HEADER_BG,
    MUTED,
    PANEL2,
    PANEL_HOVER,
    SIDEBAR_BG,
    VIOLET,
    VIOLET_SOFT,
    apply_styles,
)

logger = logging.getLogger(__name__)


class CryptoShieldApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        if platform.system() == "Darwin" and tk.TkVersion < 8.6:
            logger.error(
                "Desteklenmeyen macOS Tk sürümü %.1f algılandı. Sistem Tk 8.5 güncel macOS'ta "
                "boş pencere çizer. Python 3.11+ ve Tk 8.6+ kullanın.",
                tk.TkVersion,
            )

        self.title("CryptoShield | Gelişmiş Kriptoloji Laboratuvarı")
        self.geometry("1220x820")
        self.minsize(960, 660)
        self.configure(bg=BG)

        self.state = SessionState()
        self.pages: Dict[str, tk.Frame] = {}
        self.nav_buttons: Dict[str, tk.Button] = {}
        self.nav_bars: Dict[str, tk.Frame] = {}
        self.page_titles: Dict[str, str] = {}
        self.active_key: str = "overview"

        try:
            apply_styles(self)
            self._layout()
            self.state.subscribe_keys(self._update_session_indicators)
            self._update_session_indicators()
            self.select_tab("overview")
            self.update_idletasks()
            self.lift()
        except Exception:
            logger.exception("CryptoShield arayüzü başlatılırken kritik hata oluştu.")
            raise

    def report_callback_exception(self, exc, val, tb) -> None:
        logger.error("İşlenmeyen Tkinter geri çağırım hatası", exc_info=(exc, val, tb))
        messagebox.showerror("CryptoShield — Beklenmeyen Hata", f"{exc.__name__}: {val}")

    def _layout(self) -> None:
        # Top Header Bar
        header = tk.Frame(
            self, bg=HEADER_BG, height=68, padx=22, highlightthickness=1, highlightbackground=BORDER
        )
        header.pack(side="top", fill="x")
        header.pack_propagate(False)

        brand_box = tk.Frame(header, bg=HEADER_BG)
        brand_box.pack(side="left", pady=12)
        tk.Label(brand_box, text="◈  CryptoShield", bg=HEADER_BG, fg=FG, font=(FONT, 20, "bold")).pack(
            side="left"
        )
        badge = tk.Label(
            brand_box,
            text="KRİPTOLOJİ LABORATUVARI",
            bg=VIOLET_SOFT,
            fg="#c4b5fd",
            font=(FONT, 8, "bold"),
            padx=8,
            pady=3,
        )
        badge.pack(side="left", padx=(12, 0))

        self.header_subtitle = tk.Label(
            header, text="", bg=HEADER_BG, fg=MUTED, font=(FONT, 10)
        )
        self.header_subtitle.pack(side="left", padx=(24, 0))

        ttk.Button(
            header,
            text="Oturumu Kilitle / Temizle",
            style="Danger.TButton",
            command=self._lock_session,
        ).pack(side="right", pady=14)

        # Main Body: Fixed Left Sidebar + Responsive Content Area
        body = tk.Frame(self, bg=BG)
        body.pack(side="top", fill="both", expand=True)

        sidebar = tk.Frame(
            body, bg=SIDEBAR_BG, width=238, highlightthickness=1, highlightbackground=BORDER
        )
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        tk.Label(
            sidebar,
            text="LABORATUVAR MODÜLLERİ",
            bg=SIDEBAR_BG,
            fg=MUTED,
            font=(FONT, 8, "bold"),
            padx=16,
            pady=14,
        ).pack(anchor="w")

        self.content = tk.Frame(body, bg=BG)
        self.content.pack(side="left", fill="both", expand=True)
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)

        tab_specs = [
            ("overview", "◈  Genel Bakış", "Genel Bakış ve Oturum Özeti", lambda: OverviewTab(self.content, self, self.state, self.select_tab)),
            ("aes", "🔐  AES-256-GCM Lab", "AES-256-GCM Metin Şifreleme", lambda: AesTab(self.content, self, self.state)),
            ("hybrid", "📦  Hibrit Dosyalar", "Hibrit Dosya Şifreleme ve İmza", lambda: HybridTab(self.content, self, self.state)),
            ("keys", "🗝️  Anahtar Yönetimi", "RSA Kimlik ve Eş Anahtar Yönetimi", lambda: KeysTab(self.content, self, self.state)),
            ("hash", "🛡️  Özet & HMAC", "SHA-256 ve HMAC-SHA256 Doğrulama", lambda: HashTab(self.content, self, self.state)),
            ("classical", "📜  Klasik Şifreler", "Tarihsel Şifreleme Yöntemleri", lambda: ClassicalTab(self.content, self, self.state)),
            ("analysis", "🔍  Kriptanaliz", "Kaba Kuvvet, Frekans ve Entropi", lambda: AnalysisTab(self.content, self, self.state)),
            ("stego", "🖼️  Steganografi", "PNG LSB Veri Gizleme", lambda: StegoTab(self.content, self, self.state)),
            ("benchmark", "⚡  Performans Testi", "AES-256-GCM Hız Ölçümü", lambda: BenchmarkTab(self.content, self, self.state)),
        ]

        for key, nav_label, subtitle, factory in tab_specs:
            try:
                page = factory()
                page.grid(row=0, column=0, sticky="nsew")
                self.pages[key] = page
                self.page_titles[key] = subtitle
                self._add_nav_item(sidebar, key, nav_label)
            except Exception:
                logger.exception("Sekme başlatılamadı: '%s'", key)
                raise

        # Sidebar Footer Session Card
        side_foot = tk.Frame(
            sidebar, bg=PANEL2, padx=12, pady=10, highlightthickness=1, highlightbackground=BORDER
        )
        side_foot.pack(side="bottom", fill="x", padx=12, pady=12)
        tk.Label(
            side_foot, text="OTURUM ANAHTAR DURUMU", bg=PANEL2, fg=MUTED, font=(FONT, 8, "bold")
        ).pack(anchor="w")
        self.sidebar_key_lbl = tk.Label(
            side_foot, text="", bg=PANEL2, fg=MUTED, font=(FONT, 9), justify="left"
        )
        self.sidebar_key_lbl.pack(anchor="w", pady=(4, 0))

        # Bottom Status Bar
        foot = tk.Frame(
            self, bg=HEADER_BG, height=30, padx=22, highlightthickness=1, highlightbackground=BORDER
        )
        foot.pack(side="bottom", fill="x")
        foot.pack_propagate(False)
        tk.Label(
            foot,
            text="AES-256-GCM  •  RSA-OAEP  •  RSA-PSS  •  SHA-256  •  HMAC  •  PBKDF2",
            bg=HEADER_BG,
            fg=MUTED,
            font=(FONT, 8),
        ).pack(side="left", pady=5)
        self.footer_keys = tk.Label(foot, text="", bg=HEADER_BG, fg=MUTED, font=(FONT, 8, "bold"))
        self.footer_keys.pack(side="right", pady=5)

    def _add_nav_item(self, sidebar: tk.Frame, key: str, label: str) -> None:
        item = tk.Frame(sidebar, bg=SIDEBAR_BG)
        item.pack(fill="x", padx=8, pady=2)

        bar = tk.Frame(item, bg=SIDEBAR_BG, width=4)
        bar.pack(side="left", fill="y")

        btn = tk.Button(
            item,
            text=label,
            anchor="w",
            bg=SIDEBAR_BG,
            fg=MUTED,
            activebackground=PANEL_HOVER,
            activeforeground=FG,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=12,
            pady=9,
            font=(FONT, 10),
            cursor="hand2",
            command=lambda k=key: self.select_tab(k),
        )
        btn.pack(side="left", fill="x", expand=True)
        self.nav_buttons[key] = btn
        self.nav_bars[key] = bar

    def select_tab(self, key: str) -> None:
        if key not in self.pages:
            return
        self.active_key = key
        self.pages[key].tkraise()
        self.header_subtitle.configure(text=self.page_titles.get(key, ""))

        for k, btn in self.nav_buttons.items():
            if k == key:
                btn.configure(bg=PANEL2, fg=FG, font=(FONT, 10, "bold"))
                self.nav_bars[k].configure(bg=VIOLET if k == "overview" else ACCENT)
            else:
                btn.configure(bg=SIDEBAR_BG, fg=MUTED, font=(FONT, 10))
                self.nav_bars[k].configure(bg=SIDEBAR_BG)

    def _update_session_indicators(self) -> None:
        id_ok = "Kimlik: Yüklü" if self.state.identity_private_key else "Kimlik: Yok"
        peer_ok = "Eş: Yüklü" if self.state.peer_public_key else "Eş: Yok"
        ready = bool(self.state.identity_private_key and self.state.peer_public_key)
        color = GREEN if ready else MUTED
        self.sidebar_key_lbl.configure(text=f"{id_ok}\n{peer_ok}", fg=color)
        self.footer_keys.configure(text=f"{id_ok}  |  {peer_ok}  |  YEREL İŞLEM v1.0.0", fg=color)

    def _lock_session(self) -> None:
        self.state.clear_session()
        messagebox.showinfo(
            "Oturum Kilitlendi",
            "Bellekteki tüm RSA anahtarları, işlem günlüğü ve parola alanları temizlendi.",
        )


def main() -> None:
    try:
        app = CryptoShieldApp()
        app.mainloop()
    except Exception:
        logger.exception("CryptoShield işlenmeyen bir hata nedeniyle sonlandı.")
        raise
