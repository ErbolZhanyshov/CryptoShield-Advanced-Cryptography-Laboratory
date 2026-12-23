"""AES-256-GCM text laboratory tab (Turkish)."""
import tkinter as tk
from cryptoshield.crypto import modern
from cryptoshield.ui.state import SessionState
from cryptoshield.ui.widgets import BaseTab, run_in_background


class AesTab(BaseTab):
    def __init__(self, parent: tk.Misc, root: tk.Tk, state: SessionState) -> None:
        super().__init__(parent, root)
        self.state = state
        card = self.make_panel(
            self.body,
            "AES-256-GCM Metin Laboratuvarı",
            "Kimlik doğrulamalı şifreleme: AES-256-GCM hem gizlilik hem de bütünlük sağlar. Her şifrelemede yeni bir rastgele tuz (salt) ve 96-bit nonce üretilir.",
        )
        card.pack(fill="both", expand=True)

        self.make_label(card, "DÜZ METİN VEYA CS1 ŞİFRELİ BELİRTEÇ")
        self.aes_in = self.make_text(card, 6)

        self.make_label(card, "PAROLA")
        self.aes_pw = self.make_password_entry(card)

        row = self.make_row(card)
        self.btn_enc = self.make_button(
            row, "Şifrele", self.aes_enc, tooltip="Metni AES-256-GCM ile şifrele"
        )
        self.btn_dec = self.make_button(
            row, "Çöz", self.aes_dec, True, tooltip="CS1 belirtecini doğrula ve çöz"
        )
        self.make_button(row, "Sonucu Kopyala", lambda: self.copy_text(self.aes_out), True)
        self.make_button(
            row,
            "Temizle",
            lambda: (
                self.set_text(self.aes_in, ""),
                self.set_text(self.aes_out, ""),
                self.banner.set("Alanlar temizlendi.", "info"),
            ),
            True,
        )

        self.make_banner_ref = self.make_banner(
            card,
            "Parola, PBKDF2-HMAC-SHA256 (600.000 yineleme) ile 256-bit anahtara dönüştürülür. Yanlış parola veya değiştirilmiş veri doğrulamayı geçemez.",
            "info",
        )
        self.banner = self.make_banner_ref

        self.make_label(card, "SONUÇ")
        self.aes_out = self.make_text(card, 6)

        state.subscribe_lock(self._clear_secrets)

    def _clear_secrets(self) -> None:
        self.aes_pw.delete(0, "end")

    def aes_enc(self) -> None:
        text = self.get_text(self.aes_in)
        pw = self.aes_pw.get()
        self.banner.set("PBKDF2 anahtar türetme ve AES-256-GCM şifreleme yürütülüyor...", "info")

        def _ok(res: str) -> None:
            self.set_text(self.aes_out, res)
            self.banner.set("Metin başarıyla şifrelendi (CS1 biçimi).", "success")
            self.state.record_event("AES-256-GCM", "Metin şifrelendi")

        def _err(err: Exception) -> None:
            self.banner.set(f"Şifreleme hatası: {err}", "error")
            self.show_error(err)

        run_in_background(
            self.root,
            lambda: modern.aes_encrypt_text(text, pw),
            _ok,
            _err,
            [self.btn_enc, self.btn_dec],
        )

    def aes_dec(self) -> None:
        token = self.get_text(self.aes_in).strip()
        pw = self.aes_pw.get()
        self.banner.set("Doğrulama ve şifre çözme yürütülüyor...", "info")

        def _ok(res: str) -> None:
            self.set_text(self.aes_out, res)
            self.banner.set("Kimlik etiketi doğrulandı ve metin çözüldü.", "success")
            self.state.record_event("AES-256-GCM", "Metin çözüldü ve doğrulandı")

        def _err(err: Exception) -> None:
            msg = f"Çözme başarısız. Parola yanlış veya şifreli veri değiştirilmiş olabilir.\n{err}"
            self.banner.set("Doğrulama/çözme başarısız.", "error")
            self.show_error(msg)

        run_in_background(
            self.root,
            lambda: modern.aes_decrypt_text(token, pw),
            _ok,
            _err,
            [self.btn_enc, self.btn_dec],
        )
