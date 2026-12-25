from __future__ import annotations

from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any

from diagnostics import (
    COMMANDS,
    Evidence,
    diagnose_ping,
    normalize_command,
    parse_evidence_file,
)


SEVERITY_TAGS = {
    "Kritik": "critical",
    "Orta": "medium",
    "Bilgi": "info",
}


def finding_change(previous: dict[str, str] | None, current: dict[str, str]) -> str:
    if previous is None:
        return "Yeni bulgu"
    if previous["severity"] != "Bilgi" and current["severity"] == "Bilgi":
        return "Düzeltildi"
    if previous["explanation"] != current["explanation"]:
        return "Durum değişti"
    return "Devam ediyor"


class ConnectivityApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Cisco Ping Teşhis Aracı")
        self.root.geometry("1120x850")
        self.root.minsize(900, 680)

        self.evidence: dict[tuple[str, str], Evidence] = {}
        self.findings: list[dict[str, str]] = []
        self.previous_findings: dict[str, dict[str, str]] = {}
        self.changes: dict[str, str] = {}
        self.findings_by_row: dict[str, dict[str, str]] = {}

        self.device_var = tk.StringVar()
        self.command_var = tk.StringVar(value=COMMANDS[0])
        self.source_var = tk.StringVar()
        self.target_var = tk.StringVar()
        self.summary_var = tk.StringVar(value="Ping ve CLI bilgilerini ekleyip Teşhis Et'e basın.")
        self.evidence_summary_var = tk.StringVar(value="Henüz CLI çıktısı eklenmedi.")

        self._build_ui()

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)
        outer.rowconfigure(6, weight=1)

        ttk.Label(
            outer, text="Cisco Ping Teşhis Aracı",
            font=("Segoe UI", 20, "bold"),
        ).grid(row=0, column=0, sticky="w")
        ttk.Label(
            outer,
            text=(
                "Başarısız ping için CLI çıktılarından olası eksik rota, IP ve arayüz "
                "sorunlarını bulur; uygulanabilecek kontrol/düzeltme komutlarını önerir."
            ),
            wraplength=1050,
        ).grid(row=1, column=0, sticky="w", pady=(2, 10))

        ping_frame = ttk.LabelFrame(outer, text="1. Ping testi", padding=8)
        ping_frame.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        ping_frame.columnconfigure(1, weight=1)
        ping_frame.columnconfigure(3, weight=1)
        ttk.Label(ping_frame, text="Kaynak (cihaz adı veya IP):").grid(
            row=0, column=0, sticky="w", padx=(0, 6), pady=3
        )
        ttk.Entry(ping_frame, textvariable=self.source_var).grid(
            row=0, column=1, sticky="ew", padx=(0, 14), pady=3
        )
        ttk.Label(ping_frame, text="Hedef IPv4:").grid(
            row=0, column=2, sticky="w", padx=(0, 6), pady=3
        )
        ttk.Entry(ping_frame, textvariable=self.target_var, width=20).grid(
            row=0, column=3, sticky="ew", pady=3
        )
        ttk.Label(ping_frame, text="Ping komutu ve CLI çıktısı:").grid(
            row=1, column=0, columnspan=4, sticky="w", pady=(5, 3)
        )
        self.ping_text = tk.Text(ping_frame, height=4, wrap="word", font=("Consolas", 10))
        self.ping_text.grid(row=2, column=0, columnspan=4, sticky="ew")
        ping_scroll = ttk.Scrollbar(
            ping_frame, orient="vertical", command=self.ping_text.yview
        )
        ping_scroll.grid(row=2, column=4, sticky="ns")
        self.ping_text.configure(yscrollcommand=ping_scroll.set)

        evidence_frame = ttk.LabelFrame(outer, text="2. Router/switch CLI çıktıları", padding=8)
        evidence_frame.grid(row=3, column=0, sticky="nsew", pady=(0, 8))
        evidence_frame.columnconfigure(0, weight=1)
        evidence_frame.rowconfigure(3, weight=1)

        controls = ttk.Frame(evidence_frame)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(3, weight=1)
        ttk.Label(controls, text="Cihaz:").grid(row=0, column=0, sticky="w")
        self.device_entry = ttk.Entry(controls, textvariable=self.device_var, width=12)
        self.device_entry.grid(row=0, column=1, padx=(4, 12), sticky="w")
        ttk.Label(controls, text="Komut:").grid(row=0, column=2, sticky="w")
        self.command_combo = ttk.Combobox(
            controls,
            textvariable=self.command_var,
            values=COMMANDS,
            width=27,
        )
        self.command_combo.grid(row=0, column=3, padx=(4, 12), sticky="ew")
        ttk.Button(
            controls, text="CLI dosyalarını yükle", command=self.select_evidence_files
        ).grid(row=0, column=4, padx=(0, 8))
        ttk.Button(
            controls, text="Çıktıyı ekle", command=self.add_pasted_evidence
        ).grid(row=0, column=5)

        ttk.Label(
            evidence_frame,
            text=(
                "Komut çıktısını aşağıya yapıştırıp Çıktıyı ekle'ye basın. "
                "Dosya yüklemede her dosyaya '# DEVICE: R1' ve "
                "'# COMMAND: show ip route' başlıkları ekleyin; "
                "veya dosyayı R1__show_ip_route.txt biçiminde adlandırın."
            ),
            wraplength=1020,
        ).grid(row=1, column=0, sticky="w", pady=(5, 4))

        self.cli_text = tk.Text(evidence_frame, height=5, wrap="word", font=("Consolas", 10))
        self.cli_text.grid(row=2, column=0, sticky="nsew")
        cli_scroll = ttk.Scrollbar(
            evidence_frame, orient="vertical", command=self.cli_text.yview
        )
        cli_scroll.grid(row=2, column=1, sticky="ns")
        self.cli_text.configure(yscrollcommand=cli_scroll.set)

        evidence_list_frame = ttk.Frame(evidence_frame)
        evidence_list_frame.grid(row=3, column=0, sticky="nsew", pady=(6, 0))
        evidence_list_frame.columnconfigure(0, weight=1)
        evidence_list_frame.rowconfigure(1, weight=1)
        ttk.Label(evidence_list_frame, textvariable=self.evidence_summary_var).grid(
            row=0, column=0, sticky="w", pady=(0, 3)
        )
        self.evidence_list = tk.Listbox(evidence_list_frame, height=4)
        self.evidence_list.grid(row=1, column=0, sticky="nsew")
        evidence_scroll = ttk.Scrollbar(
            evidence_list_frame, orient="vertical", command=self.evidence_list.yview
        )
        evidence_scroll.grid(row=1, column=1, sticky="ns")
        self.evidence_list.configure(yscrollcommand=evidence_scroll.set)
        ttk.Button(
            evidence_list_frame, text="Seçili çıktıyı kaldır",
            command=self.remove_selected_evidence,
        ).grid(row=1, column=2, padx=(8, 0), sticky="n")

        action_bar = ttk.Frame(outer)
        action_bar.grid(row=4, column=0, sticky="ew", pady=(0, 8))
        ttk.Button(action_bar, text="Teşhis Et", command=self.run_diagnosis).pack(side="left")
        ttk.Button(action_bar, text="Yeni teşhis", command=self.clear_all).pack(
            side="left", padx=(8, 0)
        )
        ttk.Label(
            action_bar, textvariable=self.summary_var, font=("Segoe UI", 10, "bold")
        ).pack(side="right")

        results_frame = ttk.LabelFrame(outer, text="3. Teşhis sonuçları", padding=6)
        results_frame.grid(row=5, column=0, sticky="ew", pady=(0, 8))
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)
        columns = ("level", "device", "finding", "change")
        self.results = ttk.Treeview(
            results_frame, columns=columns, show="headings", selectmode="browse", height=7
        )
        for column, heading, width in (
            ("level", "Önem", 85),
            ("device", "Cihaz", 115),
            ("finding", "Olası neden / bulgu", 560),
            ("change", "Önceki teşhise göre", 170),
        ):
            self.results.heading(column, text=heading)
            self.results.column(column, width=width, minwidth=70, anchor="w")
        self.results.tag_configure("critical", background="#fde6e6")
        self.results.tag_configure("medium", background="#fff2d6")
        self.results.tag_configure("info", background="#e8f1fb")
        self.results.grid(row=0, column=0, sticky="ew")
        result_scroll = ttk.Scrollbar(
            results_frame, orient="vertical", command=self.results.yview
        )
        result_scroll.grid(row=0, column=1, sticky="ns")
        self.results.configure(yscrollcommand=result_scroll.set)
        self.results.bind("<<TreeviewSelect>>", self.show_finding_details)

        details_frame = ttk.LabelFrame(outer, text="Neden ve denenebilecek komutlar", padding=8)
        details_frame.grid(row=6, column=0, sticky="nsew")
        details_frame.columnconfigure(0, weight=1)
        details_frame.rowconfigure(0, weight=1)
        self.details = tk.Text(
            details_frame, height=7, wrap="word", state="disabled",
            font=("Consolas", 10),
        )
        self.details.grid(row=0, column=0, sticky="nsew")
        details_scroll = ttk.Scrollbar(
            details_frame, orient="vertical", command=self.details.yview
        )
        details_scroll.grid(row=0, column=1, sticky="ns")
        self.details.configure(yscrollcommand=details_scroll.set)
        ttk.Label(
            outer,
            text=(
                "Uyarı: Araç yalnızca verdiğiniz CLI çıktılarından çıkarım yapar. "
                "Önerileri Packet Tracer'da uygulamadan önce topolojinle doğrula; "
                "uygulama cihaza bağlanıp komut çalıştırmaz."
            ),
            wraplength=1050,
            foreground="#555",
        ).grid(row=7, column=0, sticky="w", pady=(8, 0))

    def add_pasted_evidence(self) -> None:
        device = self.device_var.get().strip()
        command = normalize_command(self.command_var.get())
        output = self.cli_text.get("1.0", tk.END).strip()
        if not device:
            messagebox.showwarning("Cihaz gerekli", "Cihaz alanına R1, R2 veya SW1 gibi ad girin.",
                                   parent=self.root)
            return
        if command not in COMMANDS:
            messagebox.showwarning(
                "Komut seçin",
                "Listede olmayan komutlar şu an desteklenmiyor. Desteklenen komutlardan birini seçin.",
                parent=self.root,
            )
            return
        if not output:
            messagebox.showwarning("Çıktı gerekli", "CLI çıktısını metin alanına yapıştırın.",
                                   parent=self.root)
            return
        self._store_evidence(Evidence(device, command, output))
        self.cli_text.delete("1.0", tk.END)

    def select_evidence_files(self) -> None:
        selected = filedialog.askopenfilenames(
            parent=self.root,
            title="CLI çıktı dosyalarını seç",
            filetypes=[("Metin dosyaları", "*.txt"), ("Tüm dosyalar", "*.*")],
        )
        if not selected:
            return
        errors: list[str] = []
        for filename in selected:
            path = Path(filename)
            try:
                for evidence in parse_evidence_file(path):
                    if evidence.command not in COMMANDS:
                        raise ValueError(
                            f"Desteklenmeyen komut '{evidence.command}'. "
                            f"Desteklenenler: {', '.join(COMMANDS)}"
                        )
                    self._store_evidence(evidence)
            except (OSError, ValueError) as error:
                errors.append(str(error))
        if errors:
            messagebox.showwarning(
                "Bazı dosyalar eklenemedi", "\n\n".join(errors), parent=self.root
            )

    def _store_evidence(self, item: Evidence) -> None:
        key = (item.device.casefold(), normalize_command(item.command))
        self.evidence[key] = Evidence(
            item.device.strip(), normalize_command(item.command), item.output, item.source
        )
        self._refresh_evidence_list()

    def _refresh_evidence_list(self) -> None:
        self.evidence_list.delete(0, tk.END)
        for item in self.evidence.values():
            self.evidence_list.insert(
                tk.END, f"{item.device} | {item.command} | {item.source}"
            )
        count = len(self.evidence)
        self.evidence_summary_var.set(
            f"Eklenen CLI çıktısı: {count}" if count else "Henüz CLI çıktısı eklenmedi."
        )

    def remove_selected_evidence(self) -> None:
        selection = self.evidence_list.curselection()
        if not selection:
            return
        key = list(self.evidence)[selection[0]]
        del self.evidence[key]
        self._refresh_evidence_list()

    def run_diagnosis(self) -> None:
        try:
            result = diagnose_ping(
                self.source_var.get(),
                self.target_var.get(),
                self.ping_text.get("1.0", tk.END),
                list(self.evidence.values()),
            )
        except ValueError as error:
            messagebox.showwarning("Bilgi eksik", str(error), parent=self.root)
            return

        new_findings = result["findings"]
        current = {finding["key"]: finding for finding in new_findings}
        self.changes = {
            key: finding_change(self.previous_findings.get(key), finding)
            for key, finding in current.items()
        }
        resolved = []
        for key, previous in self.previous_findings.items():
            if key in current:
                continue
            resolved_finding = dict(previous)
            resolved_finding["severity"] = "Bilgi"
            resolved_finding["title"] = f"{previous['title']} — artık görünmüyor"
            resolved_finding["explanation"] = (
                "Yeni CLI çıktısında önceki bulgu tekrar oluşmadı. "
                "Ping'in başarılı olduğunu ayrıca doğrulayın."
            )
            resolved_finding["commands"] = "Kaynağın hedefe ping attığını tekrar doğrulayın."
            resolved.append(resolved_finding)
            self.changes[key] = "Düzeltildi"
        self.findings = new_findings + resolved
        self.previous_findings = current
        self._render_results()
        self.summary_var.set(result["summary"])

    def _render_results(self) -> None:
        self.results.delete(*self.results.get_children())
        self.findings_by_row.clear()
        for finding in self.findings:
            row = self.results.insert(
                "",
                tk.END,
                values=(
                    finding["severity"],
                    finding["device"],
                    finding["title"],
                    self.changes.get(finding["key"], "—"),
                ),
                tags=(SEVERITY_TAGS.get(finding["severity"], "info"),),
            )
            self.findings_by_row[row] = finding
        self._set_details("")

    def show_finding_details(self, _event: Any = None) -> None:
        selection = self.results.selection()
        if not selection:
            self._set_details("")
            return
        finding = self.findings_by_row[selection[0]]
        text = (
            f"Cihaz: {finding['device']}\n"
            f"Bulgu: {finding['title']}\n\n"
            f"Neden / kanıt:\n{finding['explanation']}\n\n"
            f"Kontrol veya önerilen komutlar:\n{finding['commands']}"
        )
        self._set_details(text)

    def _set_details(self, text: str) -> None:
        self.details.configure(state="normal")
        self.details.delete("1.0", tk.END)
        self.details.insert("1.0", text)
        self.details.configure(state="disabled")

    def clear_all(self) -> None:
        self.source_var.set("")
        self.target_var.set("")
        self.ping_text.delete("1.0", tk.END)
        self.device_var.set("")
        self.cli_text.delete("1.0", tk.END)
        self.evidence.clear()
        self.findings.clear()
        self.previous_findings.clear()
        self.changes.clear()
        self.findings_by_row.clear()
        self.results.delete(*self.results.get_children())
        self._refresh_evidence_list()
        self._set_details("")
        self.summary_var.set("Yeni ping testi ve CLI çıktıları ekleyin.")


def main() -> None:
    root = tk.Tk()
    ConnectivityApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
