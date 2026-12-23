"""RSA key management tab with separated identity/peer roles and SHA-256 fingerprints."""
from pathlib import Path
import tkinter as tk
from tkinter import filedialog
from cryptoshield.crypto import modern
from cryptoshield.ui.state import SessionState
from cryptoshield.ui.theme import FONT, GREEN, MONO, MUTED, PANEL
from cryptoshield.ui.widgets import BaseTab, run_in_background


class KeysTab(BaseTab):
    def __init__(self, parent: tk.Misc, root: tk.Tk, state: SessionState) -> None:
        super().__init__(parent, root)
        self.state = state

        id_card = self.make_panel(
            self.body,
            "1. Yerel Kimlik Anahtar Çifti (İmzalama ve Çözme)",
            "Size ait RSA anahtar çiftini üretin veya şifreli PKCS#8 PEM olarak içe/dışa aktarın.",
        )
        id_card.pack(fill="x", pady=(0, 14))

        gen_row = self.make_row(id_card)
        gen_row.pack_configure(pady=(2, 0))
        self.btn_2048 = self.make_button(gen_row, "RSA-2048 Üret", lambda: self.gen_keys(2048))
        self.btn_3072 = self.make_button(gen_row, "RSA-3072 Üret", lambda: self.gen_keys(3072), True)
        self.btn_4096 = self.make_button(gen_row, "RSA-4096 Üret", lambda: self.gen_keys(4096), True)

        self.id_status = tk.Label(
            id_card, text="Kimlik anahtar çifti yüklü değil.", bg=PANEL, fg=MUTED, font=(FONT, 9)
        )
        self.id_status.pack(anchor="w", pady=(10, 2))
        self.id_fp_lbl = tk.Label(
            id_card, text="SHA-256 Parmak İzi: —", bg=PANEL, fg=MUTED, font=(MONO, 9), wraplength=850, justify="left"
        )
        self.id_fp_lbl.pack(anchor="w", pady=(0, 6))

        self.make_label(id_card, "ÖZEL ANAHTAR KORUMA PAROLASI (DIŞA / İÇE AKTARMA İÇİN)")
        self.key_pw = self.make_password_entry(id_card)

        id_io = self.make_row(id_card)
        self.make_button(id_io, "Açık Anahtarı Dışa Aktar (PEM)", self.export_pub, True)
        self.make_button(id_io, "Şifreli Özel Anahtarı Dışa Aktar", self.export_priv, True)
        self.make_button(id_io, "Özel Anahtar İçe Aktar (PEM)", self.import_priv, True)

        peer_card = self.make_panel(
            self.body,
            "2. Güvenilen Eş Açık Anahtarı (Şifreleme ve İmza Doğrulama)",
            "İletişim kurduğunuz tarafın açık anahtarını yükleyin ve SHA-256 parmak izini güvenli bir kanaldan doğrulayın.",
        )
        peer_card.pack(fill="x", pady=(0, 14))

        self.peer_status = tk.Label(
            peer_card, text="Eş açık anahtarı yüklü değil.", bg=PANEL, fg=MUTED, font=(FONT, 9)
        )
        self.peer_status.pack(anchor="w", pady=(2, 2))
        self.peer_fp_lbl = tk.Label(
            peer_card, text="SHA-256 Parmak İzi: —", bg=PANEL, fg=MUTED, font=(MONO, 9), wraplength=850, justify="left"
        )
        self.peer_fp_lbl.pack(anchor="w", pady=(0, 6))

        peer_row = self.make_row(peer_card)
        self.make_button(peer_row, "Eş Açık Anahtarı İçe Aktar (PEM)", self.import_peer_pub)
        self.make_button(
            peer_row,
            "Kendi Açık Anahtarımı Eş Olarak Ata (Yerel Demo)",
            self.use_self_as_peer,
            True,
        )
        self.make_button(peer_row, "Oturumu Kilitle / Temizle", self.clear_session, True)

        self.banner = self.make_banner(
            self.body,
            "Güvenlik uyarısı: Açık anahtar parmak izlerini ikinci bir güvenli kanaldan doğrulayın. Özel anahtarınızı asla paylaşmayın.",
            "warning",
        )

        self.state.subscribe_keys(self._refresh_status)
        self.state.subscribe_lock(self._clear_secrets)
        self._refresh_status()

    def _clear_secrets(self) -> None:
        self.key_pw.delete(0, "end")

    def _refresh_status(self) -> None:
        if self.state.identity_private_key and self.state.identity_public_key:
            bits = self.state.identity_private_key.key_size
            self.id_status.configure(text=f"RSA-{bits} kimlik anahtar çifti bellekte yüklü.", fg=GREEN)
            self.id_fp_lbl.configure(
                text=f"SHA-256 Parmak İzi: {self.state.identity_fingerprint()}", fg=GREEN
            )
        else:
            self.id_status.configure(text="Kimlik anahtar çifti yüklü değil.", fg=MUTED)
            self.id_fp_lbl.configure(text="SHA-256 Parmak İzi: —", fg=MUTED)

        if self.state.peer_public_key:
            bits = self.state.peer_public_key.key_size
            self.peer_status.configure(text=f"Güvenilen eş RSA-{bits} açık anahtarı yüklü.", fg=GREEN)
            self.peer_fp_lbl.configure(
                text=f"SHA-256 Parmak İzi: {self.state.peer_fingerprint()}", fg=GREEN
            )
        else:
            self.peer_status.configure(text="Eş açık anahtarı yüklü değil.", fg=MUTED)
            self.peer_fp_lbl.configure(text="SHA-256 Parmak İzi: —", fg=MUTED)

    def gen_keys(self, bits: int) -> None:
        self.id_status.configure(text=f"RSA-{bits} anahtar çifti üretiliyor...", fg=MUTED)
        self.banner.set(f"RSA-{bits} anahtar üretimi arka planda yürütülüyor...", "info")

        def _ok(pair) -> None:
            priv, pub = pair
            self.state.set_identity_keypair(priv, pub)
            self.banner.set(f"RSA-{bits} kimlik anahtar çifti başarıyla üretildi.", "success")

        def _err(exc: Exception) -> None:
            self.banner.set(f"Anahtar üretimi başarısız: {exc}", "error")
            self.show_error(exc)

        run_in_background(
            self.root,
            lambda: modern.generate_rsa_keypair(bits),
            _ok,
            _err,
            [self.btn_2048, self.btn_3072, self.btn_4096],
        )

    def export_pub(self) -> None:
        try:
            if not self.state.identity_public_key:
                raise ValueError("Önce kimlik anahtar çiftinizi üretin veya içe aktarın.")
            path = filedialog.asksaveasfilename(
                defaultextension=".pem",
                filetypes=[("PEM", "*.pem")],
                initialfile="cryptoshield_kimlik_acik.pem",
            )
            if path:
                Path(path).write_bytes(modern.export_public_key(self.state.identity_public_key))
                self.banner.set(f"Açık anahtar dışa aktarıldı: {path}", "success")
                self.show_info("Kaydedildi", f"Açık anahtar kaydedildi:\n{path}")
        except Exception as exc:
            self.show_error(exc)

    def export_priv(self) -> None:
        try:
            if not self.state.identity_private_key:
                raise ValueError("Bellekte kimlik özel anahtarı yok.")
            path = filedialog.asksaveasfilename(
                defaultextension=".pem",
                filetypes=[("PEM", "*.pem")],
                initialfile="cryptoshield_kimlik_ozel_sifreli.pem",
            )
            if path:
                Path(path).write_bytes(
                    modern.export_private_key(self.state.identity_private_key, self.key_pw.get())
                )
                self.banner.set("Şifreli özel anahtar dışa aktarıldı.", "success")
                self.show_info(
                    "Kaydedildi",
                    "Şifreli özel anahtar kaydedildi. Koruma parolanızı kaybetmeyin; kurtarılamaz.",
                )
        except Exception as exc:
            self.show_error(exc)

    def import_priv(self) -> None:
        try:
            path = filedialog.askopenfilename(filetypes=[("PEM", "*.pem")])
            if path:
                priv = modern.load_private_key(Path(path).read_bytes(), self.key_pw.get())
                self.state.set_identity_keypair(priv)
                self.banner.set("Kimlik özel anahtarı başarıyla içe aktarıldı.", "success")
        except Exception as exc:
            self.banner.set(f"Özel anahtar yüklenemedi: {exc}", "error")
            self.show_error(exc)

    def import_peer_pub(self) -> None:
        try:
            path = filedialog.askopenfilename(filetypes=[("PEM", "*.pem")])
            if path:
                pub = modern.load_public_key(Path(path).read_bytes())
                self.state.set_peer_public_key(pub)
                self.banner.set("Güvenilen eş açık anahtarı yüklendi. Parmak izini doğrulayın.", "success")
        except Exception as exc:
            self.banner.set(f"Eş açık anahtarı yüklenemedi: {exc}", "error")
            self.show_error(exc)

    def use_self_as_peer(self) -> None:
        try:
            self.state.use_identity_as_peer()
            self.banner.set("Kimlik açık anahtarınız yerel test için eş anahtarı olarak atandı.", "info")
        except Exception as exc:
            self.show_error(exc)

    def clear_session(self) -> None:
        self.state.clear_session()
        self.banner.set("Oturum kilitlendi; tüm bellek anahtarları ve parolalar temizlendi.", "info")
        self.show_info(
            "Oturum Kilitlendi",
            "Bellekteki tüm RSA anahtarları ve parola alanları temizlendi.",
        )
