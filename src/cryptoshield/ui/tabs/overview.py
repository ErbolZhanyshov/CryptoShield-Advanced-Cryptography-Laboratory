"""Turkish Dashboard / Overview tab."""
import tkinter as tk
from typing import Callable
from cryptoshield.ui.state import SessionState
from cryptoshield.ui.theme import (
    ACCENT,
    BORDER,
    FG,
    FONT,
    GREEN,
    MONO,
    MUTED,
    PANEL,
    PANEL2,
    VIOLET,
)
from cryptoshield.ui.widgets import BaseTab


class OverviewTab(BaseTab):
    def __init__(
        self,
        parent: tk.Misc,
        root: tk.Tk,
        state: SessionState,
        on_navigate: Callable[[str], None],
    ) -> None:
        super().__init__(parent, root)
        self.state = state
        self.on_navigate = on_navigate

        header_card = self.make_panel(
            self.body,
            "Kriptoloji Komuta Merkezi",
            "Bilgisayar Mühendisliği lisansüstü/son sınıf düzeyinde simetrik şifreleme, açık anahtarlı kriptografi, dijital imza, kriptanaliz ve steganografi laboratuvarı.",
        )
        header_card.pack(fill="x", pady=(0, 14))

        stats = tk.Frame(header_card, bg=PANEL)
        stats.pack(fill="x", pady=(6, 4))
        cards = [
            ("9 Modül", "LABORATUVAR", "Uygulamalı kriptoloji araçları", ACCENT),
            ("AES-256-GCM", "SİMETRİK AEAD", "96-bit Nonce + PBKDF2 (600K)", VIOLET),
            ("RSA-2048/3072/4096", "ASİMETRİK & İMZA", "RSA-OAEP-SHA256 + RSA-PSS", ACCENT),
            ("SHA-256 / HMAC", "BÜTÜNLÜK", "Sabit zamanlı doğrulama", GREEN),
        ]
        for value, title, desc, color in cards:
            box = tk.Frame(
                stats, bg=PANEL2, padx=14, pady=12, highlightthickness=1, highlightbackground=BORDER
            )
            box.pack(side="left", fill="both", expand=True, padx=(0, 8))
            tk.Label(box, text=title, bg=PANEL2, fg=MUTED, font=(FONT, 8, "bold")).pack(anchor="w")
            tk.Label(box, text=value, bg=PANEL2, fg=color, font=(FONT, 14, "bold")).pack(
                anchor="w", pady=(3, 2)
            )
            tk.Label(box, text=desc, bg=PANEL2, fg=MUTED, font=(FONT, 8)).pack(anchor="w")

        # Two-column section: Left (Session & Recent Ops), Right (Quick Access & Algorithms)
        cols = tk.Frame(self.body, bg=self.cget("bg"))
        cols.pack(fill="both", expand=True)

        left_col = tk.Frame(cols, bg=self.cget("bg"))
        left_col.pack(side="left", fill="both", expand=True, padx=(0, 8))

        right_col = tk.Frame(cols, bg=self.cget("bg"))
        right_col.pack(side="left", fill="both", expand=True, padx=(8, 0))

        # Left 1: Session & Key Status
        key_card = self.make_panel(
            left_col,
            "Oturum ve Anahtar Durumu",
            "Bellekte tutulan yerel kimlik anahtarı ile güvenilen eş açık anahtarının canlı durumu.",
        )
        key_card.pack(fill="x", pady=(0, 14))
        self.key_status_lbl = tk.Label(
            key_card, text="", bg=PANEL, fg=MUTED, font=(MONO, 9), justify="left"
        )
        self.key_status_lbl.pack(anchor="w", pady=(2, 4))

        # Left 2: Recent Operations
        ops_card = self.make_panel(
            left_col,
            "Son İşlemler (Güvenli Günlük)",
            "Bu oturumda gerçekleştirilen son işlemler. Parola veya gizli anahtar bilgisi kaydedilmez.",
        )
        ops_card.pack(fill="both", expand=True)
        self.ops_lbl = tk.Label(
            ops_card, text="", bg=PANEL, fg=MUTED, font=(MONO, 9), justify="left"
        )
        self.ops_lbl.pack(anchor="w", pady=(2, 4))

        # Right 1: Quick Access
        quick_card = self.make_panel(
            right_col,
            "Hızlı Erişim",
            "Sık kullanılan laboratuvar modüllerine doğrudan geçiş yapın.",
        )
        quick_card.pack(fill="x", pady=(0, 14))
        quick_links = [
            ("AES-256-GCM Metin Laboratuvarı", "aes"),
            ("Hibrit Dosya Şifreleme & İmza", "hybrid"),
            ("RSA Anahtar Yönetimi & Parmak İzi", "keys"),
            ("Kriptanaliz & Entropi", "analysis"),
            ("PNG LSB Steganografi", "stego"),
        ]
        for label, key in quick_links:
            r = self.make_row(quick_card)
            r.pack_configure(pady=(6, 0))
            self.make_button(
                r, label, lambda k=key: self.on_navigate(k), secondary=True
            ).pack_configure(fill="x", expand=True)

        # Right 2: Supported Algorithms
        alg_card = self.make_panel(
            right_col,
            "Desteklenen Standartlar",
            "Uygulama içindeki tüm kriptografik işlemler yerleşik ve doğrulanmış kütüphanelerle yürütülür.",
        )
        alg_card.pack(fill="both", expand=True)
        alg_lines = [
            "• Simetrik AEAD: AES-256-GCM (96-bit rastgele nonce, AAD)",
            "• Anahtar Türetme: PBKDF2-HMAC-SHA256 (600.000 yineleme)",
            "• Asimetrik & İmza: RSA-OAEP-SHA256, RSA-PSS-SHA256",
            "• Özet & Doğrulama: SHA-256, HMAC-SHA256 (sabit zamanlı)",
            "• Klasik & Analiz: Caesar, Atbash, Vigenère, Frekans, Entropi",
            "• Steganografi: PNG RGB LSB (Alfa kanalı korunur)",
        ]
        for line in alg_lines:
            tk.Label(alg_card, text=line, bg=PANEL, fg=FG, font=(FONT, 9)).pack(
                anchor="w", pady=2
            )

        self.state.subscribe_keys(self._refresh_status)
        self.state.subscribe_events(self._refresh_events)
        self._refresh_status()
        self._refresh_events()

    def _refresh_status(self) -> None:
        id_fp = self.state.identity_fingerprint()
        peer_fp = self.state.peer_fingerprint()
        id_line = f"Kimlik Anahtarı : Yüklü ({id_fp[:23]}...)" if id_fp else "Kimlik Anahtarı : Yüklü değil"
        peer_line = f"Güvenilen Eş    : Yüklü ({peer_fp[:23]}...)" if peer_fp else "Güvenilen Eş    : Yüklü değil"
        self.key_status_lbl.configure(
            text=f"{id_line}\n{peer_line}",
            fg=GREEN if (id_fp and peer_fp) else MUTED,
        )

    def _refresh_events(self) -> None:
        if not self.state.recent_events:
            self.ops_lbl.configure(
                text="Henüz bu oturumda kaydedilmiş bir işlem yok.", fg=MUTED
            )
            return
        lines = [f"[{t}] {mod}: {msg}" for t, mod, msg in self.state.recent_events]
        self.ops_lbl.configure(text="\n".join(lines), fg=FG)
