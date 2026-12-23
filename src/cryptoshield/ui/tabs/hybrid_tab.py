"""Hybrid file encryption tab (AES-256-GCM + RSA-OAEP + RSA-PSS) in Turkish."""
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, ttk
from cryptoshield.crypto import modern
from cryptoshield.ui.state import SessionState
from cryptoshield.ui.theme import FONT, GREEN, MONO, MUTED, PANEL
from cryptoshield.ui.widgets import BaseTab, confirm_output_path, run_in_background


class HybridTab(BaseTab):
    def __init__(self, parent: tk.Misc, root: tk.Tk, state: SessionState) -> None:
        super().__init__(parent, root)
        self.state = state
        card = self.make_panel(
            self.body,
            "Hibrit Dosya Şifreleme ve Dijital İmza",
            "AES-256-GCM dosyayı şifreler; RSA-OAEP oturum anahtarını alıcı için sarar; RSA-PSS paketi kimlik anahtarınızla imzalar.",
        )
        card.pack(fill="both", expand=True)

        self.make_label(card, "HEDEF DOSYA")
        self.hybrid_path = tk.StringVar()
        row = tk.Frame(card, bg=PANEL)
        row.pack(fill="x", pady=(0, 6))
        ttk.Entry(row, textvariable=self.hybrid_path).pack(
            side="left", fill="x", expand=True, ipady=4, padx=(0, 8)
        )
        self.make_button(row, "Dosya Seç", self.pick_hybrid, True)

        self.make_label(card, "AKTİF ANAHTAR ROLLERİ")
        self.role_status = tk.Label(card, text="", bg=PANEL, fg=MUTED, font=(MONO, 9), justify="left")
        self.role_status.pack(anchor="w")

        btn_row = self.make_row(card)
        self.btn_enc = self.make_button(
            btn_row,
            "Eş İçin Şifrele + Benim Adıma İmzala",
            self.hybrid_enc,
            tooltip="Alıcı: Güvenilen Eş Açık Anahtarı | İmza: Kimlik Özel Anahtarı",
        )
        self.btn_dec = self.make_button(
            btn_row,
            "Eş İmzasını Doğrula + Benim İçin Çöz",
            self.hybrid_dec,
            True,
            tooltip="Doğrulama: Güvenilen Eş Açık Anahtarı | Çözme: Kimlik Özel Anahtarı",
        )

        self.banner = self.make_banner(
            card,
            "Hazır. Anahtar Yönetimi sekmesinden kimlik anahtarınızı ve güvenilen eş açık anahtarını yükleyin.",
            "info",
        )

        self.make_label(card, "KRİPTOGRAFİK İŞ AKIŞI NOTU")
        tk.Label(
            card,
            text=(
                "• Şifreleme: Dosya rastgele 256-bit AES anahtarıyla şifrelenir, anahtar Eş Açık Anahtarı ile RSA-OAEP kullanılarak sarılır ve paket Kimlik Özel Anahtarınızla RSA-PSS ile imzalanır.\n"
                "• Çözme: Önce Eş Açık Anahtarı ile RSA-PSS imzası doğrulanır; imza geçerliyse AES anahtarı Kimlik Özel Anahtarınızla açılır ve dosya çözülür."
            ),
            bg=PANEL,
            fg=MUTED,
            font=(FONT, 9),
            wraplength=860,
            justify="left",
        ).pack(anchor="w", pady=(2, 0))

        self.state.subscribe_keys(self._refresh_roles)
        self._refresh_roles()

    def _refresh_roles(self) -> None:
        id_fp = self.state.identity_fingerprint()
        peer_fp = self.state.peer_fingerprint()
        id_str = (
            f"Kimlik (imza/çözme)       : Yüklü [{id_fp[:23]}...]"
            if id_fp
            else "Kimlik (imza/çözme)       : YÜKLÜ DEĞİL"
        )
        peer_str = (
            f"Güvenilen Eş (şifr./doğr.): Yüklü [{peer_fp[:23]}...]"
            if peer_fp
            else "Güvenilen Eş (şifr./doğr.): YÜKLÜ DEĞİL"
        )
        self.role_status.configure(
            text=f"{id_str}\n{peer_str}", fg=GREEN if (id_fp and peer_fp) else MUTED
        )

    def pick_hybrid(self) -> None:
        path = filedialog.askopenfilename()
        if path:
            self.hybrid_path.set(path)

    def hybrid_enc(self) -> None:
        try:
            if not self.state.identity_private_key:
                raise ValueError("Önce Anahtar Yönetimi sekmesinden Kimlik Anahtar Çiftinizi üretin veya içe aktarın.")
            if not self.state.peer_public_key:
                raise ValueError("Önce Anahtar Yönetimi sekmesinden Güvenilen Eş Açık Anahtarını içe aktarın.")
            path = self.hybrid_path.get().strip()
            if not path:
                raise ValueError("Önce şifrelenecek dosyayı seçin.")
            out = confirm_output_path(
                path + ".cshield",
                [("CryptoShield Paketi", "*.cshield"), ("Tüm dosyalar", "*.*")],
            )
            if not out:
                return
        except Exception as exc:
            self.banner.set(str(exc), "warning")
            self.show_error(exc)
            return

        peer_pub = self.state.peer_public_key
        id_priv = self.state.identity_private_key
        self.banner.set("Dosya şifreleniyor ve RSA-PSS ile imzalanıyor...", "info")

        def _task() -> str:
            data = Path(path).read_bytes()
            packed = modern.hybrid_encrypt(data, peer_pub, id_priv)
            Path(out).write_bytes(packed)
            return out

        def _ok(saved: str) -> None:
            self.banner.set(f"Şifreli ve imzalı paket oluşturuldu: {saved}", "success")
            self.state.record_event("Hibrit Dosya", f"Paket oluşturuldu: {Path(saved).name}")
            self.show_info("Başarılı", f"Şifreli ve imzalı paket oluşturuldu:\n{saved}")

        def _err(exc: Exception) -> None:
            self.banner.set(f"Şifreleme başarısız: {exc}", "error")
            self.show_error(exc)

        run_in_background(self.root, _task, _ok, _err, [self.btn_enc, self.btn_dec])

    def hybrid_dec(self) -> None:
        try:
            if not self.state.identity_private_key:
                raise ValueError("Çözme için Kimlik Özel Anahtarınızı Anahtar Yönetimi sekmesinden yükleyin.")
            if not self.state.peer_public_key:
                raise ValueError("İmza doğrulaması için göndericinin Güvenilen Eş Açık Anahtarını yükleyin.")
            path = self.hybrid_path.get().strip()
            if not path:
                raise ValueError("Önce bir .cshield paket dosyası seçin.")
            default_out = path[:-8] if path.endswith(".cshield") else path + ".cozulmus"
            out = confirm_output_path(default_out)
            if not out:
                return
        except Exception as exc:
            self.banner.set(str(exc), "warning")
            self.show_error(exc)
            return

        id_priv = self.state.identity_private_key
        peer_pub = self.state.peer_public_key
        self.banner.set("İmza doğrulanıyor ve dosya çözülüyor...", "info")

        def _task() -> str:
            plain = modern.hybrid_decrypt(Path(path).read_bytes(), id_priv, peer_pub)
            Path(out).write_bytes(plain)
            return out

        def _ok(saved: str) -> None:
            self.banner.set(f"İmza GEÇERLİ. Dosya başarıyla çözüldü: {saved}", "success")
            self.state.record_event("Hibrit Dosya", f"Doğrulandı ve çözüldü: {Path(saved).name}")
            self.show_info("Doğrulandı", f"İmza doğrulandı ve dosya çözüldü:\n{saved}")

        def _err(exc: Exception) -> None:
            self.banner.set(f"Doğrulama veya çözme başarısız: {exc}", "error")
            self.show_error(exc)

        run_in_background(self.root, _task, _ok, _err, [self.btn_enc, self.btn_dec])
