"""PNG LSB steganography tab (Turkish)."""
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, ttk
from cryptoshield.crypto import stego
from cryptoshield.ui.state import SessionState
from cryptoshield.ui.theme import PANEL
from cryptoshield.ui.widgets import BaseTab, run_in_background


class StegoTab(BaseTab):
    def __init__(self, parent: tk.Misc, root: tk.Tk, state: SessionState) -> None:
        super().__init__(parent, root)
        self.state = state
        card = self.make_panel(
            self.body,
            "PNG LSB Steganografi",
            "UTF-8 mesajını RGB piksellerinin en anlamsız bitlerine (LSB) gizleyin. Varsa alfa kanalı korunur. Steganografi veriyi gizler ancak şifrelemez.",
        )
        card.pack(fill="both", expand=True)

        self.make_label(card, "KAPAK VEYA STEGO PNG DOSYASI")
        self.stego_path = tk.StringVar()
        row = tk.Frame(card, bg=PANEL)
        row.pack(fill="x", pady=(0, 6))
        ttk.Entry(row, textvariable=self.stego_path).pack(
            side="left", fill="x", expand=True, ipady=4, padx=(0, 8)
        )
        self.make_button(row, "PNG Seç", self.pick_stego, True)

        self.make_label(card, "GİZLENECEK MESAJ")
        self.stego_msg = self.make_text(card, 5)

        btn_row = self.make_row(card)
        self.btn_hide = self.make_button(btn_row, "Mesajı Gizle → PNG Kaydet", self.hide_msg)
        self.btn_ext = self.make_button(btn_row, "PNG'den Mesajı Çıkar", self.extract_msg, True)

        self.banner = self.make_banner(
            card,
            "İpucu: Hassas verileri PNG içine gizlemeden önce AES-256-GCM ile şifrelemeniz önerilir.",
            "warning",
        )

        self.make_label(card, "ÇIKARILAN MESAJ")
        self.stego_out = self.make_text(card, 5)

    def pick_stego(self) -> None:
        path = filedialog.askopenfilename(filetypes=[("PNG görselleri", "*.png")])
        if path:
            self.stego_path.set(path)

    def hide_msg(self) -> None:
        path = self.stego_path.get().strip()
        if not path:
            self.banner.set("Önce bir kapak PNG dosyası seçin.", "warning")
            self.show_error("Lütfen bir PNG görseli seçin.")
            return
        out = filedialog.asksaveasfilename(
            defaultextension=".png",
            filetypes=[("PNG", "*.png")],
            initialfile="gizli_mesaj.png",
        )
        if not out:
            return
        msg = self.get_text(self.stego_msg)
        self.banner.set("Mesaj PNG piksellerine yerleştiriliyor...", "info")

        def _ok(_res) -> None:
            self.banner.set(f"Mesaj başarıyla gizlendi: {out}", "success")
            self.state.record_event("Steganografi", f"Mesaj gizlendi: {Path(out).name}")
            self.show_info("Kaydedildi", f"Mesaj şu PNG dosyasına gizlendi:\n{out}")

        def _err(exc: Exception) -> None:
            self.banner.set(f"Gizleme başarısız: {exc}", "error")
            self.show_error(exc)

        run_in_background(
            self.root,
            lambda: stego.hide_message(path, out, msg),
            _ok,
            _err,
            [self.btn_hide, self.btn_ext],
        )

    def extract_msg(self) -> None:
        path = self.stego_path.get().strip()
        if not path:
            self.banner.set("Önce bir PNG dosyası seçin.", "warning")
            self.show_error("Lütfen bir PNG görseli seçin.")
            return
        self.banner.set("PNG başlığı ve LSB verisi okunuyor...", "info")

        def _ok(msg: str) -> None:
            self.set_text(self.stego_out, msg)
            self.banner.set("Gizli mesaj başarıyla çıkarıldı.", "success")
            self.state.record_event("Steganografi", f"Mesaj çıkarıldı: {Path(path).name}")

        def _err(exc: Exception) -> None:
            self.banner.set(f"Çıkarma başarısız: {exc}", "error")
            self.show_error(exc)

        run_in_background(
            self.root,
            lambda: stego.extract_message(path),
            _ok,
            _err,
            [self.btn_hide, self.btn_ext],
        )
