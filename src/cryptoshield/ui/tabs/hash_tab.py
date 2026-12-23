"""Hash & HMAC laboratory tab (Turkish)."""
from pathlib import Path
import tkinter as tk
from tkinter import filedialog
from cryptoshield.crypto import modern
from cryptoshield.ui.state import SessionState
from cryptoshield.ui.widgets import BaseTab, run_in_background


class HashTab(BaseTab):
    def __init__(self, parent: tk.Misc, root: tk.Tk, state: SessionState) -> None:
        super().__init__(parent, root)
        self.state = state
        card = self.make_panel(
            self.body,
            "Özet (Hash) ve Mesaj Kimlik Doğrulama (HMAC)",
            "SHA-256 metin veya dosyalar için tek yönlü kriptografik özet üretir. HMAC-SHA256 paylaşılan gizli anahtar ile mesaj bütünlüğü ve kaynağı doğrular.",
        )
        card.pack(fill="both", expand=True)

        self.make_label(card, "MESAJ")
        self.hash_in = self.make_text(card, 4)

        self.make_label(card, "HMAC GİZLİ ANAHTARI")
        self.hmac_key = self.make_password_entry(card)

        row = self.make_row(card)
        self.make_button(row, "SHA-256 Üret (Metin)", self.hash_gen)
        self.btn_file = self.make_button(row, "SHA-256 Üret (Dosya)", self.hash_file, True)
        self.make_button(row, "HMAC-SHA256 Üret", self.hmac_gen, True)

        self.make_label(card, "ÜRETİLEN ÖZET / HMAC ÇIKTISI")
        self.hash_out = self.make_text(card, 3)

        self.make_label(card, "DOĞRULANACAK BEKLENEN HMAC (64 ONALTILIK KARAKTER)")
        self.hmac_expected = self.make_text(card, 2)

        vrow = self.make_row(card)
        self.make_button(vrow, "HMAC Doğrula", self.hmac_verify)
        self.make_button(vrow, "Çıktıyı Kopyala", lambda: self.copy_text(self.hash_out), True)

        self.banner = self.make_banner(
            card,
            "HMAC doğrulaması zamanlama saldırılarına karşı sabit zamanlı karşılaştırma (hmac.compare_digest) kullanır.",
            "info",
        )

        state.subscribe_lock(self._clear_secrets)

    def _clear_secrets(self) -> None:
        self.hmac_key.delete(0, "end")

    def hash_gen(self) -> None:
        digest = modern.sha256_bytes(self.get_text(self.hash_in).encode("utf-8"))
        self.set_text(self.hash_out, digest)
        self.banner.set("SHA-256 özeti hesaplandı.", "success")
        self.state.record_event("Özet & HMAC", "Metin SHA-256 hesaplandı")

    def hash_file(self) -> None:
        path = filedialog.askopenfilename()
        if not path:
            return
        self.banner.set(f"Dosya özeti hesaplanıyor: {Path(path).name}...", "info")

        def _ok(digest: str) -> None:
            self.set_text(self.hash_out, f"{digest}  ({path})")
            self.banner.set("Dosya SHA-256 özeti hesaplandı.", "success")
            self.state.record_event("Özet & HMAC", f"Dosya özeti: {Path(path).name}")

        run_in_background(
            self.root,
            lambda: modern.file_sha256(path),
            _ok,
            self.show_error,
            [self.btn_file],
        )

    def hmac_gen(self) -> None:
        try:
            tag = modern.hmac_sha256(self.get_text(self.hash_in), self.hmac_key.get())
            self.set_text(self.hash_out, tag)
            self.banner.set("HMAC-SHA256 etiketi üretildi.", "success")
            self.state.record_event("Özet & HMAC", "HMAC-SHA256 üretildi")
        except Exception as exc:
            self.banner.set(f"HMAC üretilemedi: {exc}", "error")
            self.show_error(exc)

    def hmac_verify(self) -> None:
        try:
            expected = (
                self.get_text(self.hmac_expected).strip() or self.get_text(self.hash_out).strip()
            )
            ok = modern.verify_hmac(self.get_text(self.hash_in), self.hmac_key.get(), expected)
            if ok:
                self.banner.set("GEÇERLİ — Mesaj kimlik doğrulaması başarılı.", "success")
                self.show_info("HMAC Doğrulaması", "GEÇERLİ — Mesaj kimlik doğrulaması başarılı.")
            else:
                self.banner.set("GEÇERSİZ — Mesaj, anahtar veya beklenen HMAC eşleşmiyor.", "error")
                self.show_info(
                    "HMAC Doğrulaması",
                    "GEÇERSİZ — Mesaj, gizli anahtar veya beklenen HMAC eşleşmiyor.",
                )
        except Exception as exc:
            self.banner.set(f"Doğrulama hatası: {exc}", "error")
            self.show_error(exc)
