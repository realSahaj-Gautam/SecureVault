# gui.py - SecureVault Professional GUI

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import sys
import io
import os
from datetime import datetime

from modules.keygen import generate_keys
from modules.encrypt import encrypt_secret, encrypt_file, list_secrets, delete_secret
from modules.decrypt import decrypt_secret, decrypt_file
from modules.audit import log_action, verify_log

class PrintCapture(io.StringIO):
    def __init__(self, widget):
        super().__init__()
        self.widget = widget
    def write(self, text):
        if text.strip():
            color = "#ff4444" if "[-]" in text else "#00ff88" if "[✓]" in text else "#aaaaaa"
            self.widget.config(state="normal")
            self.widget.insert(tk.END, text, color)
            self.widget.tag_config(color, foreground=color)
            self.widget.see(tk.END)
            self.widget.config(state="disabled")
    def flush(self):
        pass

COLORS = {
    "bg": "#0d0d14",
    "surface": "#13131f",
    "card": "#1a1a2e",
    "border": "#2a2a45",
    "accent": "#6c63ff",
    "accent2": "#00d4aa",
    "danger": "#ff4757",
    "warning": "#ffa502",
    "text": "#e0e0f0",
    "muted": "#666680",
    "success": "#2ed573",
}

class SecureVaultApp:
    def __init__(self, root):
        self.root = root
        self.root.title("SecureVault — Enterprise Cryptographic Secrets Manager")
        self.root.geometry("900x680")
        self.root.configure(bg=COLORS["bg"])
        self.root.resizable(True, True)
        self.current_tab = None
        self.build_ui()

    def build_ui(self):
        sidebar = tk.Frame(self.root, bg=COLORS["card"], width=200)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        logo_frame = tk.Frame(sidebar, bg=COLORS["card"], pady=20)
        logo_frame.pack(fill="x")
        tk.Label(logo_frame, text="🔐", font=("Segoe UI", 28),
                 bg=COLORS["card"], fg=COLORS["accent"]).pack()
        tk.Label(logo_frame, text="SecureVault",
                 font=("Segoe UI", 13, "bold"),
                 bg=COLORS["card"], fg=COLORS["text"]).pack()
        tk.Label(logo_frame, text="v2.0 Enterprise",
                 font=("Segoe UI", 8),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack()

        tk.Frame(sidebar, bg=COLORS["border"], height=1).pack(fill="x", padx=16)

        self.nav_buttons = {}
        nav_items = [
            ("🏠", "Dashboard", self.show_dashboard),
            ("🔑", "Key Setup", self.show_setup),
            ("🔒", "Encrypt", self.show_encrypt),
            ("🔓", "Decrypt", self.show_decrypt),
            ("📁", "File Vault", self.show_file_vault),
            ("📋", "Secrets", self.show_secrets),
            ("📜", "Audit Log", self.show_audit),
        ]

        for icon, label, cmd in nav_items:
            btn = tk.Button(sidebar,
                           text=f"  {icon}  {label}",
                           font=("Segoe UI", 10),
                           bg=COLORS["card"], fg=COLORS["muted"],
                           relief="flat", anchor="w",
                           padx=16, pady=10,
                           cursor="hand2",
                           activebackground=COLORS["border"],
                           activeforeground=COLORS["text"],
                           command=lambda c=cmd, l=label: self.nav_click(l, c))
            btn.pack(fill="x")
            self.nav_buttons[label] = btn

        tk.Frame(sidebar, bg=COLORS["border"], height=1).pack(fill="x", padx=16, side="bottom", pady=8)
        tk.Label(sidebar,
                 text="RSA-2048 + AES-256-GCM\nPBKDF2 + Digital Signatures",
                 font=("Segoe UI", 7),
                 bg=COLORS["card"], fg=COLORS["muted"],
                 justify="center").pack(side="bottom", pady=8)

        self.main = tk.Frame(self.root, bg=COLORS["bg"])
        self.main.pack(side="left", fill="both", expand=True)

        topbar = tk.Frame(self.main, bg=COLORS["surface"], height=50)
        topbar.pack(fill="x")
        topbar.pack_propagate(False)
        self.page_title = tk.Label(topbar, text="Dashboard",
                                    font=("Segoe UI", 13, "bold"),
                                    bg=COLORS["surface"], fg=COLORS["text"])
        self.page_title.pack(side="left", padx=20, pady=12)

        self.status_label = tk.Label(topbar,
                                      text="● System Ready",
                                      font=("Segoe UI", 9),
                                      bg=COLORS["surface"], fg=COLORS["success"])
        self.status_label.pack(side="right", padx=20)

        self.content = tk.Frame(self.main, bg=COLORS["bg"])
        self.content.pack(fill="both", expand=True, padx=20, pady=16)

        console_frame = tk.Frame(self.main, bg=COLORS["surface"])
        console_frame.pack(fill="x", padx=20, pady=(0,16))
        tk.Label(console_frame, text="  Console Output",
                 font=("Segoe UI", 9, "bold"),
                 bg=COLORS["surface"], fg=COLORS["muted"]).pack(anchor="w", pady=(6,0))
        self.console = tk.Text(console_frame, height=7,
                               font=("Consolas", 9),
                               bg="#080810", fg=COLORS["muted"],
                               relief="flat", state="disabled",
                               wrap="word", padx=8, pady=6)
        self.console.pack(fill="x", padx=8, pady=(0,8))

        self.frames = {}
        self.build_dashboard()
        self.build_setup()
        self.build_encrypt()
        self.build_decrypt()
        self.build_file_vault()
        self.build_secrets()
        self.build_audit()

        self.nav_click("Dashboard", self.show_dashboard)

    def nav_click(self, label, cmd):
        for l, btn in self.nav_buttons.items():
            btn.config(bg=COLORS["card"], fg=COLORS["muted"])
        self.nav_buttons[label].config(bg=COLORS["border"], fg=COLORS["text"])
        self.page_title.config(text=label)
        cmd()

    def clear_content(self):
        for w in self.content.winfo_children():
            w.pack_forget()

    def log(self, text, color="#aaaaaa"):
        self.console.config(state="normal")
        self.console.insert(tk.END, text + "\n", color)
        self.console.tag_config(color, foreground=color)
        self.console.see(tk.END)
        self.console.config(state="disabled")

    def clear_log(self):
        self.console.config(state="normal")
        self.console.delete(1.0, tk.END)
        self.console.config(state="disabled")

    def capture_and_run(self, func, *args):
        old = sys.stdout
        sys.stdout = PrintCapture(self.console)
        try:
            func(*args)
        finally:
            sys.stdout = old

    def build_dashboard(self):
        f = tk.Frame(self.content, bg=COLORS["bg"])
        self.frames["Dashboard"] = f

    def show_dashboard(self):
        self.clear_content()
        f = self.frames["Dashboard"]
        for w in f.winfo_children():
            w.destroy()
        f.pack(fill="both", expand=True)

        tk.Label(f, text="Welcome to SecureVault",
                 font=("Segoe UI", 16, "bold"),
                 bg=COLORS["bg"], fg=COLORS["text"]).pack(anchor="w", pady=(0,4))
        tk.Label(f, text="Enterprise-grade cryptographic secrets management",
                 font=("Segoe UI", 10),
                 bg=COLORS["bg"], fg=COLORS["muted"]).pack(anchor="w", pady=(0,16))

        stats = tk.Frame(f, bg=COLORS["bg"])
        stats.pack(fill="x", pady=(0,16))

        secrets = list_secrets()
        active = sum(1 for s in secrets if s["status"] == "active")
        expired = sum(1 for s in secrets if s["status"] == "expired")

        for label, value, color in [
            ("Total Secrets", len(secrets), COLORS["accent"]),
            ("Active", active, COLORS["success"]),
            ("Expired", expired, COLORS["danger"]),
            ("Encryption", "AES-256-GCM", COLORS["accent2"]),
        ]:
            card = tk.Frame(stats, bg=COLORS["card"],
                           highlightbackground=COLORS["border"],
                           highlightthickness=1)
            card.pack(side="left", fill="both", expand=True, padx=(0,8), ipady=12, ipadx=12)
            tk.Label(card, text=str(value),
                     font=("Segoe UI", 20, "bold"),
                     bg=COLORS["card"], fg=color).pack()
            tk.Label(card, text=label,
                     font=("Segoe UI", 9),
                     bg=COLORS["card"], fg=COLORS["muted"]).pack()

        tk.Label(f, text="Cryptographic Stack",
                 font=("Segoe UI", 11, "bold"),
                 bg=COLORS["bg"], fg=COLORS["text"]).pack(anchor="w", pady=(8,8))

        grid = tk.Frame(f, bg=COLORS["bg"])
        grid.pack(fill="x")

        crypto_items = [
            ("🔑", "RSA-2048", "Key generation & digital signatures"),
            ("🔒", "AES-256-GCM", "Authenticated encryption, no padding oracle"),
            ("🔗", "Hybrid Encryption", "RSA wraps AES key securely"),
            ("🛡️", "Key Fingerprints", "Tamper detection on public keys"),
            ("🔐", "PBKDF2", "310,000 iterations password protection"),
            ("📜", "Signed Audit Log", "SHA-256 chained non-repudiation"),
        ]

        for i, (icon, title, desc) in enumerate(crypto_items):
            card = tk.Frame(grid, bg=COLORS["card"],
                           highlightbackground=COLORS["border"],
                           highlightthickness=1)
            card.grid(row=i//3, column=i%3, padx=4, pady=4, sticky="nsew", ipadx=10, ipady=8)
            tk.Label(card, text=f"{icon} {title}",
                     font=("Segoe UI", 9, "bold"),
                     bg=COLORS["card"], fg=COLORS["accent"]).pack(anchor="w")
            tk.Label(card, text=desc,
                     font=("Segoe UI", 8),
                     bg=COLORS["card"], fg=COLORS["muted"],
                     wraplength=180, justify="left").pack(anchor="w")

        for i in range(3):
            grid.columnconfigure(i, weight=1)

    def build_setup(self):
        f = tk.Frame(self.content, bg=COLORS["bg"])
        self.frames["Key Setup"] = f

        row = tk.Frame(f, bg=COLORS["bg"])
        row.pack(fill="x", pady=(0,12))

        for user, color, attr in [("Alice", COLORS["accent"], "alice"), ("Bob", COLORS["accent2"], "bob")]:
            c = tk.Frame(row, bg=COLORS["card"],
                        highlightbackground=COLORS["border"],
                        highlightthickness=1)
            c.pack(side="left", fill="both", expand=True, padx=(0,8), ipady=12, ipadx=16)
            tk.Label(c, text=f"👤 {user}",
                     font=("Segoe UI", 12, "bold"),
                     bg=COLORS["card"], fg=color).pack(anchor="w")
            tk.Label(c, text="Master Password",
                     font=("Segoe UI", 9),
                     bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(10,2))
            e = tk.Entry(c, font=("Segoe UI", 11),
                        bg=COLORS["bg"], fg=COLORS["text"],
                        insertbackground=COLORS["text"],
                        relief="flat", bd=8, show="*")
            e.pack(fill="x", ipady=6)
            setattr(self, f"{attr}_setup_pass", e)

        tk.Button(f, text="⚡  Generate RSA-2048 Key Pairs for Both Users",
                  font=("Segoe UI", 11, "bold"),
                  bg=COLORS["accent"], fg="#ffffff",
                  relief="flat", pady=12, cursor="hand2",
                  command=self.run_setup).pack(fill="x", pady=8)

        tk.Label(f, text="ℹ️  Keys valid for 365 days per NIST guidelines. PBKDF2 with 310,000 iterations.",
                 font=("Segoe UI", 9),
                 bg=COLORS["bg"], fg=COLORS["muted"],
                 wraplength=600, justify="left").pack(anchor="w")

    def show_setup(self):
        self.clear_content()
        self.frames["Key Setup"].pack(fill="both", expand=True)

    def run_setup(self):
        ap = self.alice_setup_pass.get()
        bp = self.bob_setup_pass.get()
        if not ap or not bp:
            messagebox.showerror("Error", "Both passwords required.")
            return
        self.clear_log()
        threading.Thread(target=self.capture_and_run,
                        args=(self._run_setup, ap, bp), daemon=True).start()

    def _run_setup(self, ap, bp):
        generate_keys("alice", ap)
        generate_keys("bob", bp)

    def build_encrypt(self):
        f = tk.Frame(self.content, bg=COLORS["bg"])
        self.frames["Encrypt"] = f

        tk.Label(f, text="Alice Encrypts a Secret for Bob",
                 font=("Segoe UI", 13, "bold"),
                 bg=COLORS["bg"], fg=COLORS["text"]).pack(anchor="w", pady=(0,12))

        c = tk.Frame(f, bg=COLORS["card"],
                    highlightbackground=COLORS["border"],
                    highlightthickness=1)
        c.pack(fill="x", ipady=12, ipadx=16)

        for label, attr, show in [
            ("Alice's Master Password", "enc_alice_pass", "*"),
            ("Secret Name", "enc_name", None),
            ("Secret Value", "enc_value", "*"),
        ]:
            tk.Label(c, text=label, font=("Segoe UI", 9),
                     bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(10,2))
            e = tk.Entry(c, font=("Segoe UI", 11),
                        bg=COLORS["bg"], fg=COLORS["text"],
                        insertbackground=COLORS["text"],
                        relief="flat", bd=8, show=show)
            e.pack(fill="x", ipady=6)
            setattr(self, attr, e)

        tk.Label(c, text="Expiry (days)", font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(10,2))
        self.enc_expiry = tk.Entry(c, font=("Segoe UI", 11),
                                    bg=COLORS["bg"], fg=COLORS["text"],
                                    insertbackground=COLORS["text"],
                                    relief="flat", bd=8)
        self.enc_expiry.insert(0, "30")
        self.enc_expiry.pack(fill="x", ipady=6)

        tk.Button(c, text="🔒  Encrypt & Sign for Bob",
                  font=("Segoe UI", 11, "bold"),
                  bg=COLORS["accent"], fg="#ffffff",
                  relief="flat", pady=10, cursor="hand2",
                  command=self.run_encrypt).pack(fill="x", pady=(16,0))

    def show_encrypt(self):
        self.clear_content()
        self.frames["Encrypt"].pack(fill="both", expand=True)

    def run_encrypt(self):
        ap = self.enc_alice_pass.get()
        name = self.enc_name.get()
        value = self.enc_value.get()
        expiry = self.enc_expiry.get()
        if not ap or not name or not value:
            messagebox.showerror("Error", "All fields required.")
            return
        try:
            expiry_days = int(expiry)
        except ValueError:
            expiry_days = 30
        self.clear_log()
        threading.Thread(target=self._run_encrypt,
                        args=(ap, name, value, expiry_days), daemon=True).start()

    def _run_encrypt(self, ap, name, value, expiry_days):
        old = sys.stdout
        sys.stdout = PrintCapture(self.console)
        success = encrypt_secret(name, value, ap, expiry_days)
        if success:
            log_action("alice", "ENCRYPT", name, ap)
        sys.stdout = old

    def build_decrypt(self):
        f = tk.Frame(self.content, bg=COLORS["bg"])
        self.frames["Decrypt"] = f

        tk.Label(f, text="Bob Decrypts & Verifies Secret",
                 font=("Segoe UI", 13, "bold"),
                 bg=COLORS["bg"], fg=COLORS["text"]).pack(anchor="w", pady=(0,12))

        c = tk.Frame(f, bg=COLORS["card"],
                    highlightbackground=COLORS["border"],
                    highlightthickness=1)
        c.pack(fill="x", ipady=12, ipadx=16)

        tk.Label(c, text="Bob's Master Password",
                 font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(10,2))
        self.dec_bob_pass = tk.Entry(c, font=("Segoe UI", 11),
                                      bg=COLORS["bg"], fg=COLORS["text"],
                                      insertbackground=COLORS["text"],
                                      relief="flat", bd=8, show="*")
        self.dec_bob_pass.pack(fill="x", ipady=6)

        tk.Label(c, text="Secret Name (leave empty for latest)",
                 font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(10,2))
        self.dec_name = tk.Entry(c, font=("Segoe UI", 11),
                                  bg=COLORS["bg"], fg=COLORS["text"],
                                  insertbackground=COLORS["text"],
                                  relief="flat", bd=8)
        self.dec_name.pack(fill="x", ipady=6)

        tk.Label(c, text="ℹ️  Wrong password 3 times = account locked for 30 minutes",
                 font=("Segoe UI", 8),
                 bg=COLORS["card"], fg=COLORS["warning"]).pack(anchor="w", pady=(8,0))

        tk.Button(c, text="🔓  Decrypt & Verify",
                  font=("Segoe UI", 11, "bold"),
                  bg=COLORS["accent2"], fg="#000000",
                  relief="flat", pady=10, cursor="hand2",
                  command=self.run_decrypt).pack(fill="x", pady=(16,0))

    def show_decrypt(self):
        self.clear_content()
        self.frames["Decrypt"].pack(fill="both", expand=True)

    def run_decrypt(self):
        bp = self.dec_bob_pass.get()
        name = self.dec_name.get() or None
        if not bp:
            messagebox.showerror("Error", "Password required.")
            return
        self.clear_log()
        threading.Thread(target=self._run_decrypt,
                        args=(bp, name), daemon=True).start()

    def _run_decrypt(self, bp, name):
        old = sys.stdout
        sys.stdout = PrintCapture(self.console)
        result = decrypt_secret(bp, name)
        if result:
            log_action("bob", "DECRYPT", name or "latest", bp)
            self.root.after(30000, self.clear_log)
            self.log("[!] Console will auto-clear in 30 seconds for security.", "#ffa502")
        sys.stdout = old

    # ── FILE VAULT TAB ──────────────────────────────────────────────────────

    def build_file_vault(self):
        f = tk.Frame(self.content, bg=COLORS["bg"])
        self.frames["File Vault"] = f

        tk.Label(f, text="File Vault — Encrypt & Decrypt Any File",
                 font=("Segoe UI", 13, "bold"),
                 bg=COLORS["bg"], fg=COLORS["text"]).pack(anchor="w", pady=(0,12))

        # ── Encrypt File Section ──
        enc_card = tk.Frame(f, bg=COLORS["card"],
                            highlightbackground=COLORS["border"],
                            highlightthickness=1)
        enc_card.pack(fill="x", ipady=12, ipadx=16, pady=(0,12))

        tk.Label(enc_card, text="🔒 Encrypt a File",
                 font=("Segoe UI", 11, "bold"),
                 bg=COLORS["card"], fg=COLORS["accent"]).pack(anchor="w", pady=(8,8))

        tk.Label(enc_card, text="Alice's Master Password",
                 font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(4,2))
        self.file_enc_pass = tk.Entry(enc_card, font=("Segoe UI", 11),
                                       bg=COLORS["bg"], fg=COLORS["text"],
                                       insertbackground=COLORS["text"],
                                       relief="flat", bd=8, show="*")
        self.file_enc_pass.pack(fill="x", ipady=6)

        tk.Label(enc_card, text="Secret Name (to store as)",
                 font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(8,2))
        self.file_enc_name = tk.Entry(enc_card, font=("Segoe UI", 11),
                                       bg=COLORS["bg"], fg=COLORS["text"],
                                       insertbackground=COLORS["text"],
                                       relief="flat", bd=8)
        self.file_enc_name.pack(fill="x", ipady=6)

        tk.Label(enc_card, text="Selected File",
                 font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(8,2))

        file_row = tk.Frame(enc_card, bg=COLORS["card"])
        file_row.pack(fill="x")
        self.file_enc_path = tk.Entry(file_row, font=("Segoe UI", 9),
                                       bg=COLORS["bg"], fg=COLORS["muted"],
                                       insertbackground=COLORS["text"],
                                       relief="flat", bd=8)
        self.file_enc_path.pack(side="left", fill="x", expand=True, ipady=6)
        tk.Button(file_row, text="📂 Browse",
                  font=("Segoe UI", 9),
                  bg=COLORS["border"], fg=COLORS["text"],
                  relief="flat", padx=10, pady=6,
                  cursor="hand2",
                  command=self.browse_file_encrypt).pack(side="left", padx=(8,0))

        tk.Label(enc_card, text="Expiry (days)",
                 font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(8,2))
        self.file_enc_expiry = tk.Entry(enc_card, font=("Segoe UI", 11),
                                         bg=COLORS["bg"], fg=COLORS["text"],
                                         insertbackground=COLORS["text"],
                                         relief="flat", bd=8)
        self.file_enc_expiry.insert(0, "30")
        self.file_enc_expiry.pack(fill="x", ipady=6)

        tk.Button(enc_card, text="🔒  Encrypt & Store File",
                  font=("Segoe UI", 11, "bold"),
                  bg=COLORS["accent"], fg="#ffffff",
                  relief="flat", pady=10, cursor="hand2",
                  command=self.run_file_encrypt).pack(fill="x", pady=(12,4))

        # ── Decrypt File Section ──
        dec_card = tk.Frame(f, bg=COLORS["card"],
                            highlightbackground=COLORS["border"],
                            highlightthickness=1)
        dec_card.pack(fill="x", ipady=12, ipadx=16)

        tk.Label(dec_card, text="🔓 Decrypt a File",
                 font=("Segoe UI", 11, "bold"),
                 bg=COLORS["card"], fg=COLORS["accent2"]).pack(anchor="w", pady=(8,8))

        tk.Label(dec_card, text="Bob's Master Password",
                 font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(4,2))
        self.file_dec_pass = tk.Entry(dec_card, font=("Segoe UI", 11),
                                       bg=COLORS["bg"], fg=COLORS["text"],
                                       insertbackground=COLORS["text"],
                                       relief="flat", bd=8, show="*")
        self.file_dec_pass.pack(fill="x", ipady=6)

        tk.Label(dec_card, text="Secret Name (file stored as)",
                 font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(8,2))
        self.file_dec_name = tk.Entry(dec_card, font=("Segoe UI", 11),
                                       bg=COLORS["bg"], fg=COLORS["text"],
                                       insertbackground=COLORS["text"],
                                       relief="flat", bd=8)
        self.file_dec_name.pack(fill="x", ipady=6)

        tk.Label(dec_card, text="Save Decrypted File To",
                 font=("Segoe UI", 9),
                 bg=COLORS["card"], fg=COLORS["muted"]).pack(anchor="w", pady=(8,2))

        out_row = tk.Frame(dec_card, bg=COLORS["card"])
        out_row.pack(fill="x")
        self.file_dec_outdir = tk.Entry(out_row, font=("Segoe UI", 9),
                                         bg=COLORS["bg"], fg=COLORS["muted"],
                                         insertbackground=COLORS["text"],
                                         relief="flat", bd=8)
        self.file_dec_outdir.insert(0, os.path.expanduser("~\\Desktop"))
        self.file_dec_outdir.pack(side="left", fill="x", expand=True, ipady=6)
        tk.Button(out_row, text="📂 Browse",
                  font=("Segoe UI", 9),
                  bg=COLORS["border"], fg=COLORS["text"],
                  relief="flat", padx=10, pady=6,
                  cursor="hand2",
                  command=self.browse_output_dir).pack(side="left", padx=(8,0))

        tk.Button(dec_card, text="🔓  Decrypt & Save File",
                  font=("Segoe UI", 11, "bold"),
                  bg=COLORS["accent2"], fg="#000000",
                  relief="flat", pady=10, cursor="hand2",
                  command=self.run_file_decrypt).pack(fill="x", pady=(12,4))

    def show_file_vault(self):
        self.clear_content()
        self.frames["File Vault"].pack(fill="both", expand=True)

    def browse_file_encrypt(self):
        path = filedialog.askopenfilename(
            title="Select file to encrypt",
            filetypes=[("All Files", "*.*")]
        )
        if path:
            self.file_enc_path.delete(0, tk.END)
            self.file_enc_path.insert(0, path)
            # Auto-fill secret name from filename
            if not self.file_enc_name.get():
                self.file_enc_name.insert(0, os.path.splitext(os.path.basename(path))[0])

    def browse_output_dir(self):
        directory = filedialog.askdirectory(title="Select output folder")
        if directory:
            self.file_dec_outdir.delete(0, tk.END)
            self.file_dec_outdir.insert(0, directory)

    def run_file_encrypt(self):
        ap = self.file_enc_pass.get()
        name = self.file_enc_name.get()
        path = self.file_enc_path.get()
        expiry = self.file_enc_expiry.get()
        if not ap or not name or not path:
            messagebox.showerror("Error", "All fields required.")
            return
        if not os.path.exists(path):
            messagebox.showerror("Error", "File not found.")
            return
        try:
            expiry_days = int(expiry)
        except ValueError:
            expiry_days = 30
        self.clear_log()
        threading.Thread(target=self._run_file_encrypt,
                        args=(ap, name, path, expiry_days), daemon=True).start()

    def _run_file_encrypt(self, ap, name, path, expiry_days):
        old = sys.stdout
        sys.stdout = PrintCapture(self.console)
        success = encrypt_file(name, path, ap, expiry_days)
        if success:
            log_action("alice", "ENCRYPT_FILE", name, ap)
        sys.stdout = old

    def run_file_decrypt(self):
        bp = self.file_dec_pass.get()
        name = self.file_dec_name.get()
        outdir = self.file_dec_outdir.get()
        if not bp or not name:
            messagebox.showerror("Error", "Password and secret name required.")
            return
        if not os.path.exists(outdir):
            messagebox.showerror("Error", "Output folder not found.")
            return
        self.clear_log()
        threading.Thread(target=self._run_file_decrypt,
                        args=(bp, name, outdir), daemon=True).start()

    def _run_file_decrypt(self, bp, name, outdir):
        old = sys.stdout
        sys.stdout = PrintCapture(self.console)
        result = decrypt_file(bp, name, output_dir=outdir)
        if result:
            log_action("bob", "DECRYPT_FILE", name, bp)
            self.root.after(30000, self.clear_log)
            self.log("[!] Console will auto-clear in 30 seconds for security.", "#ffa502")
        sys.stdout = old

    # ── SECRETS TAB ─────────────────────────────────────────────────────────

    def build_secrets(self):
        f = tk.Frame(self.content, bg=COLORS["bg"])
        self.frames["Secrets"] = f

    def show_secrets(self):
        self.clear_content()
        f = self.frames["Secrets"]
        for w in f.winfo_children():
            w.destroy()
        f.pack(fill="both", expand=True)

        header = tk.Frame(f, bg=COLORS["bg"])
        header.pack(fill="x", pady=(0,12))
        tk.Label(header, text="Stored Secrets",
                 font=("Segoe UI", 13, "bold"),
                 bg=COLORS["bg"], fg=COLORS["text"]).pack(side="left")
        tk.Button(header, text="⟳ Refresh",
                  font=("Segoe UI", 9),
                  bg=COLORS["card"], fg=COLORS["text"],
                  relief="flat", padx=12, pady=4,
                  cursor="hand2",
                  command=self.show_secrets).pack(side="right")

        secrets = list_secrets()

        if not secrets:
            tk.Label(f, text="No secrets stored yet.\nGo to Encrypt or File Vault tab to add one.",
                     font=("Segoe UI", 11),
                     bg=COLORS["bg"], fg=COLORS["muted"],
                     justify="center").pack(expand=True)
            return

        header_row = tk.Frame(f, bg=COLORS["border"])
        header_row.pack(fill="x", ipady=6)
        for col, width in [("Secret Name", 200), ("Type", 60), ("Version", 80), ("Created", 160), ("Expires", 160), ("Status", 80), ("Action", 80)]:
            tk.Label(header_row, text=col,
                     font=("Segoe UI", 9, "bold"),
                     bg=COLORS["border"], fg=COLORS["text"],
                     width=width//8).pack(side="left", padx=8)

        for secret in secrets:
            row = tk.Frame(f, bg=COLORS["card"],
                          highlightbackground=COLORS["border"],
                          highlightthickness=1)
            row.pack(fill="x", pady=2, ipady=8)
            status_color = COLORS["success"] if secret["status"] == "active" else COLORS["danger"]
            stype = "📁 file" if secret.get("type") == "file" else "📝 text"

            for text, width in [
                (secret["name"], 200),
                (stype, 60),
                (f"v{secret['version']}", 80),
                (secret["created_at"], 160),
                (secret["expires_at"], 160),
            ]:
                tk.Label(row, text=text,
                         font=("Segoe UI", 9),
                         bg=COLORS["card"], fg=COLORS["text"],
                         width=width//8).pack(side="left", padx=8)

            tk.Label(row, text=f"● {secret['status']}",
                     font=("Segoe UI", 9, "bold"),
                     bg=COLORS["card"], fg=status_color,
                     width=10).pack(side="left", padx=8)

            tk.Button(row, text="🗑 Delete",
                      font=("Segoe UI", 8),
                      bg=COLORS["danger"], fg="#ffffff",
                      relief="flat", padx=8, pady=2,
                      cursor="hand2",
                      command=lambda n=secret["name"]: self.delete_secret_action(n)).pack(side="left", padx=8)

    def delete_secret_action(self, name):
        if messagebox.askyesno("Confirm Delete", f"Delete secret '{name}'?"):
            self.clear_log()
            old = sys.stdout
            sys.stdout = PrintCapture(self.console)
            delete_secret(name)
            sys.stdout = old
            self.show_secrets()

    def build_audit(self):
        f = tk.Frame(self.content, bg=COLORS["bg"])
        self.frames["Audit Log"] = f

    def show_audit(self):
        self.clear_content()
        f = self.frames["Audit Log"]
        for w in f.winfo_children():
            w.destroy()
        f.pack(fill="both", expand=True)

        tk.Label(f, text="Signed Audit Log",
                 font=("Segoe UI", 13, "bold"),
                 bg=COLORS["bg"], fg=COLORS["text"]).pack(anchor="w", pady=(0,12))

        btn_row = tk.Frame(f, bg=COLORS["bg"])
        btn_row.pack(fill="x", pady=(0,12))
        for text, cmd, color in [
            ("📋 View Log", self.view_audit, COLORS["accent"]),
            ("✅ Verify Integrity", self.verify_audit, COLORS["accent2"]),
        ]:
            tk.Button(btn_row, text=text,
                      font=("Segoe UI", 10, "bold"),
                      bg=color, fg="#000000" if color == COLORS["accent2"] else "#ffffff",
                      relief="flat", padx=16, pady=8,
                      cursor="hand2",
                      command=cmd).pack(side="left", padx=(0,8))

        self.audit_display = tk.Text(f, font=("Consolas", 9),
                                      bg=COLORS["card"], fg=COLORS["text"],
                                      relief="flat", state="disabled",
                                      wrap="word", padx=12, pady=8)
        self.audit_display.pack(fill="both", expand=True)

    def view_audit(self):
        try:
            import json
            with open("audit_log.json", "r") as file:
                log = json.load(file)
            self.audit_display.config(state="normal")
            self.audit_display.delete(1.0, tk.END)
            for i, entry in enumerate(log["entries"]):
                self.audit_display.insert(tk.END,
                    f"Entry {i+1} | {entry['action']} by {entry['user']} | {entry['timestamp']}\n",
                    "header")
                self.audit_display.insert(tk.END,
                    f"  Secret: {entry['secret_name']}\n\n")
            self.audit_display.tag_config("header", foreground=COLORS["accent"])
            self.audit_display.config(state="disabled")
        except FileNotFoundError:
            messagebox.showinfo("Info", "No audit log found yet.")

    def verify_audit(self):
        self.clear_log()
        old = sys.stdout
        sys.stdout = PrintCapture(self.console)
        verify_log()
        sys.stdout = old


if __name__ == "__main__":
    root = tk.Tk()
    app = SecureVaultApp(root)
    root.mainloop()