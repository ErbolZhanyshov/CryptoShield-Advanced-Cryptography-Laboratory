"""Performance benchmark tab (Turkish)."""
import tkinter as tk
from tkinter import ttk
from cryptoshield.crypto import benchmark
from cryptoshield.ui.state import SessionState
from cryptoshield.ui.theme import MUTED, PANEL
from cryptoshield.ui.widgets import BaseTab, run_in_background


class BenchmarkTab(BaseTab):
    def __init__(self, parent: tk.Misc, root: tk.Tk, state: SessionState) -> None:
        super().__init__(parent, root)
        self.state = state
        card = self.make_panel(
            self.body,
            "Performans Testi (Benchmark)",
            "Yerel AES-256-GCM şifreleme + çözme hızını (MiB/s) ölçün. Sonuçlar donanıma bağlıdır ve evrensel algoritma sıralaması değildir.",
        )
        card.pack(fill="both", expand=True)

        ctrl = tk.Frame(card, bg=PANEL)
        ctrl.pack(anchor="w", pady=10)
        tk.Label(ctrl, text="Veri boyutu (MiB)", bg=PANEL, fg=MUTED).pack(side="left")
        self.bench_size = ttk.Spinbox(ctrl, from_=1, to=64, width=7)
        self.bench_size.set("4")
        self.bench_size.pack(side="left", padx=10)
        tk.Label(ctrl, text="Tekrar sayısı", bg=PANEL, fg=MUTED).pack(side="left", padx=(20, 5))
        self.bench_repeats = ttk.Spinbox(ctrl, from_=1, to=10, width=7)
        self.bench_repeats.set("3")
        self.bench_repeats.pack(side="left")

        self.btn_run = self.make_button(self.make_row(card), "Testi Başlat", self.run_benchmark)

        self.banner = self.make_banner(
            card,
            "Ölçüm bellekte rastgele üretilen veri üzerinde şifreleme + çözme sürelerini kapsar; disk G/Ç veya RSA içermez.",
            "info",
        )

        self.make_label(card, "ÖLÇÜM RAPORU")
        self.bench_out = self.make_text(card, 10)

    def run_benchmark(self) -> None:
        try:
            mib = int(self.bench_size.get())
            repeats = int(self.bench_repeats.get())
        except ValueError as exc:
            self.show_error(exc)
            return

        self.banner.set(f"AES-256-GCM testi çalışıyor ({mib} MiB × {repeats} tekrar)...", "info")
        self.set_text(
            self.bench_out,
            f"AES-256-GCM performans testi yürütülüyor ({mib} MiB × {repeats} tekrar)...",
        )

        def _ok(result: dict) -> None:
            report = (
                f"Algoritma                   : AES-256-GCM\n"
                f"Tur başına veri             : {result['size_mib']} MiB\n"
                f"Tekrar sayısı               : {result['repeats']}\n"
                f"Ortalama şifreleme + çözme  : {result['avg_seconds']:.4f} sn\n"
                f"Aktarım hızı (birleşik)     : {result['throughput_mib_s']:.2f} MiB/s\n"
                f"En hızlı tur                : {result['min_seconds']:.4f} sn\n"
                f"En yavaş tur                : {result['max_seconds']:.4f} sn"
            )
            self.set_text(self.bench_out, report)
            self.banner.set(
                f"Test tamamlandı: {result['throughput_mib_s']:.2f} MiB/s", "success"
            )
            self.state.record_event(
                "Performans Testi", f"AES-256-GCM: {result['throughput_mib_s']:.1f} MiB/s"
            )

        def _err(exc: Exception) -> None:
            self.banner.set(f"Test başarısız: {exc}", "error")
            self.show_error(exc)

        run_in_background(
            self.root,
            lambda: benchmark.aes_benchmark(mib, repeats),
            _ok,
            _err,
            [self.btn_run],
        )
