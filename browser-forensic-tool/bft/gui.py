"""Minimal Tkinter front end for demos (wraps the CLI)."""

from __future__ import annotations

import threading
import webbrowser
from pathlib import Path


def main():
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext

    from .cli import build_parser, cmd_analyze

    root = tk.Tk()
    root.title("BFT - Browser Forensic Tool (Chrome vs Edge)")
    fields = {}

    def row(r, label, key, kind):
        tk.Label(root, text=label, anchor="w").grid(row=r, column=0, sticky="w", padx=6, pady=3)
        e = tk.Entry(root, width=70)
        e.grid(row=r, column=1, padx=6)
        fields[key] = e
        if kind:
            def pick():
                p = filedialog.askdirectory() if kind == "dir" else filedialog.askopenfilename()
                if p:
                    e.delete(0, tk.END)
                    e.insert(0, p)
            tk.Button(root, text="Browse", command=pick).grid(row=r, column=2, padx=6)

    row(0, "Source folder (mounted image / profile)", "source", "dir")
    row(1, "Disk image (dd / E01)", "image", "file")
    row(2, "Memory dump", "memory", "file")
    row(3, "Case directory (new, empty)", "case_dir", "dir")
    row(4, "Case ID", "case_id", None)
    row(5, "Examiner", "examiner", None)
    fields["case_id"].insert(0, "CASE-001")
    log = scrolledtext.ScrolledText(root, width=110, height=18)
    log.grid(row=7, column=0, columnspan=3, padx=6, pady=6)

    def run():
        argv = ["analyze", "--case-dir", fields["case_dir"].get() or "case_out",
                "--case-id", fields["case_id"].get() or "CASE-001"]
        if fields["examiner"].get():
            argv += ["--examiner", fields["examiner"].get()]
        for k in ("source", "image", "memory"):
            if fields[k].get():
                argv += [f"--{k}", fields[k].get()]
        args = build_parser().parse_args(argv)

        def work():
            import contextlib
            import io
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    rc = cmd_analyze(args)
                log.insert(tk.END, buf.getvalue() + f"\nFinished (exit {rc}).\n")
                rep = Path(args.case_dir) / "report" / "report.html"
                if rep.exists():
                    webbrowser.open(rep.resolve().as_uri())
            except SystemExit as exc:
                log.insert(tk.END, buf.getvalue() + f"\nStopped: {exc}\n")
            except Exception as exc:  # pragma: no cover
                messagebox.showerror("BFT", str(exc))
        threading.Thread(target=work, daemon=True).start()
        log.insert(tk.END, "Running " + " ".join(argv) + "\n")

    tk.Button(root, text="Run analysis", command=run, bg="#2b6cb0", fg="white").grid(row=6, column=1, pady=6)
    root.mainloop()


if __name__ == "__main__":
    main()
