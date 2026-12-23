"""Cryptanalysis workbench tab (Turkish)."""
import tkinter as tk
from cryptoshield.crypto import classical
from cryptoshield.ui.state import SessionState
from cryptoshield.ui.widgets import BaseTab


class AnalysisTab(BaseTab):
    def __init__(self, parent: tk.Misc, root: tk.Tk, state: SessionState) -> None:
        super().__init__(parent, root)
        self.state = state
        card = self.make_panel(
            self.body,
            "Kriptanaliz Çalışma Masası",
            "Caesar kaba kuvvet adaylarını, ASCII harf frekans dağılımını ve Shannon entropisini inceleyin.",
        )
        card.pack(fill="both", expand=True)

        self.make_label(card, "ŞİFRELİ METİN VEYA ÖRNEK METİN")
        self.analysis_in = self.make_text(card, 6)

        row = self.make_row(card)
        self.make_button(row, "Caesar Kaba Kuvvet (26)", self.bruteforce)
        self.make_button(row, "Frekans Analizi", self.freq, True)
        self.make_button(row, "Shannon Entropisi", self.entropy, True)

        self.banner = self.make_banner(
            card,
            "Kaba kuvvet adayları arasından anlamlı düz metni seçmek insan yorumu gerektirir.",
            "info",
        )

        self.make_label(card, "ANALİZ SONUCU")
        self.analysis_out = self.make_text(card, 10)

    def bruteforce(self) -> None:
        text = self.get_text(self.analysis_in)
        if not text:
            self.banner.set("Analiz için bir metin girin.", "warning")
            self.show_error("Lütfen analiz edilecek bir metin girin.")
            return
        self.set_text(
            self.analysis_out,
            "\n".join(f"Kaydırma {s:2d}: {v}" for s, v in classical.caesar_bruteforce(text)),
        )
        self.banner.set("26 olası Caesar kaydırma adayı listelendi.", "success")
        self.state.record_event("Kriptanaliz", "Caesar kaba kuvvet taraması yapıldı")

    def freq(self) -> None:
        rows = classical.frequency(self.get_text(self.analysis_in))
        if rows:
            out = "HARF     ADET     YÜZDE\n" + "\n".join(
                f"{c:>4} {n:8d} {pct:9.2f}%" for c, n, pct in rows
            )
            self.banner.set(f"{len(rows)} farklı ASCII harf analiz edildi.", "success")
            self.state.record_event("Kriptanaliz", "Harf frekans analizi yapıldı")
        else:
            out = "Analiz edilecek ASCII harf bulunamadı."
            self.banner.set("Metinde ASCII harf bulunamadı.", "warning")
        self.set_text(self.analysis_out, out)

    def entropy(self) -> None:
        text = self.get_text(self.analysis_in)
        h = classical.shannon_entropy(text)
        self.set_text(
            self.analysis_out,
            f"Karakter sayısı     : {len(text)}\n"
            f"Benzersiz karakter   : {len(set(text))}\n"
            f"Shannon entropisi   : {h:.4f} bit/karakter\n\n"
            "Not: Bu değer gözlemlenen dağılım istatistiğidir; kriptografik güvenlik kanıtı değildir.",
        )
        self.banner.set("Shannon entropisi hesaplandı.", "success")
        self.state.record_event("Kriptanaliz", "Shannon entropisi hesaplandı")
