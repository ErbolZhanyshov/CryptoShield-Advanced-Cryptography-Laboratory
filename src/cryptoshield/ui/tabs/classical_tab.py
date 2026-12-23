"""Classical ciphers tab (Turkish)."""
import tkinter as tk
from tkinter import ttk
from cryptoshield.crypto import classical
from cryptoshield.ui.state import SessionState
from cryptoshield.ui.theme import MUTED, PANEL
from cryptoshield.ui.widgets import BaseTab


class ClassicalTab(BaseTab):
    def __init__(self, parent: tk.Misc, root: tk.Tk, state: SessionState) -> None:
        super().__init__(parent, root)
        self.state = state
        card = self.make_panel(
            self.body,
            "Klasik Şifreleme Yöntemleri",
            "Tarihsel algoritmalar eğitim ve kriptanaliz karşılaştırması amacıyla sunulmuştur. Gerçek verileri korumak için güvenli değildir.",
        )
        card.pack(fill="both", expand=True)

        self.make_label(card, "GİRDİ METNİ")
        self.class_in = self.make_text(card, 6)

        ctrl = tk.Frame(card, bg=PANEL)
        ctrl.pack(fill="x", pady=10)
        tk.Label(ctrl, text="Kaydırma (Caesar)", bg=PANEL, fg=MUTED).pack(side="left")
        self.shift = ttk.Spinbox(ctrl, from_=0, to=25, width=5)
        self.shift.set("3")
        self.shift.pack(side="left", padx=8)
        tk.Label(ctrl, text="Vigenère Anahtarı", bg=PANEL, fg=MUTED).pack(side="left", padx=(20, 5))
        self.vigkey = ttk.Entry(ctrl, width=24)
        self.vigkey.pack(side="left")

        row = self.make_row(card)
        self.make_button(row, "Caesar Şifrele", lambda: self.do_classical("ce"))
        self.make_button(row, "Caesar Çöz", lambda: self.do_classical("cd"), True)
        self.make_button(row, "Atbash", lambda: self.do_classical("at"), True)
        self.make_button(row, "Vigenère Şifrele", lambda: self.do_classical("ve"), True)
        self.make_button(row, "Vigenère Çöz", lambda: self.do_classical("vd"), True)

        self.banner = self.make_banner(
            card,
            "Not: Klasik şifreler yalnızca öğretim amaçlıdır; frekans analizi veya kaba kuvvetle kolayca kırılabilir.",
            "warning",
        )

        self.make_label(card, "ÇIKTI")
        self.class_out = self.make_text(card, 6)

    def do_classical(self, mode: str) -> None:
        try:
            text = self.get_text(self.class_in)
            if mode == "ce":
                out = classical.caesar(text, int(self.shift.get()))
                self.state.record_event("Klasik Şifreler", "Caesar şifreleme uygulandı")
            elif mode == "cd":
                out = classical.caesar(text, -int(self.shift.get()))
                self.state.record_event("Klasik Şifreler", "Caesar çözme uygulandı")
            elif mode == "at":
                out = classical.atbash(text)
                self.state.record_event("Klasik Şifreler", "Atbash dönüşümü uygulandı")
            elif mode == "ve":
                out = classical.vigenere(text, self.vigkey.get())
                self.state.record_event("Klasik Şifreler", "Vigenère şifreleme uygulandı")
            else:
                out = classical.vigenere(text, self.vigkey.get(), True)
                self.state.record_event("Klasik Şifreler", "Vigenère çözme uygulandı")
            self.set_text(self.class_out, out)
            self.banner.set("İşlem tamamlandı.", "success")
        except Exception as exc:
            self.banner.set(f"Hata: {exc}", "error")
            self.show_error(exc)
