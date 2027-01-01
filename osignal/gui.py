from __future__ import annotations


from .deps import Dict, Ed25519PrivateKey, Ed25519PublicKey, EllipticCurvePrivateKey, EllipticCurvePublicKey, HAVE_CRYPTO, List, Optional, Path, RSAPrivateKey, RSAPublicKey, base64, datetime, filedialog, hashlib, json, messagebox, scrolledtext, threading, time, tk, ttk
from .constants import ASCII_OWL, BG, BORDER, CY, DEV, DM, FONT_BOLD, FONT_LABEL, FONT_MONO, FONT_MONO_S, FONT_SMALL, GR, HASH_ALGOS, KEY_TYPES, MG, OR, RD, SB, SITE, TOOL_NAME, VERSION, WH, YEAR, YL
from .engine import SignalEngine

# ═══════════════════════════════════════════════════════════════
#  GUI
# ═══════════════════════════════════════════════════════════════

class OSignalGUI(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title(f"{TOOL_NAME}  —  Digital Signature Suite  ·  {SITE}")
        self.geometry("1300x880")
        self.minsize(1100, 720)
        self.configure(bg=BG)

        self._priv_key  = None
        self._pub_key   = None
        self._key_type  = ""
        self._last_sig  : Optional[bytes] = None
        self._history   : List[Dict] = []

        self._build_ui()

    # ─────────────────────────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        tk.Frame(body, bg=BORDER, width=1).pack(side="left", fill="y")
        self._build_main(body)
        self._build_statusbar()

    # ── HEADER ───────────────────────────────────────────────
    def _build_header(self):
        hdr = tk.Frame(self, bg=SB, height=64)
        hdr.pack(fill="x"); hdr.pack_propagate(False)
        lf = tk.Frame(hdr, bg=SB); lf.pack(side="left", padx=20)
        tk.Label(lf, text=TOOL_NAME,
                 font=("Consolas", 20, "bold"), fg=CY, bg=SB).pack(side="left")
        tk.Label(lf, text=f"  Digital Signature Suite  ·  {VERSION}",
                 font=("Consolas", 11), fg=MG, bg=SB).pack(side="left", pady=4)
        rf = tk.Frame(hdr, bg=SB); rf.pack(side="right", padx=20)
        tk.Label(rf, text=f"{DEV}  ·  {SITE}  ·  {YEAR}",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="e")
        c = GR if HAVE_CRYPTO else RD
        t = "cryptography ✔" if HAVE_CRYPTO else "cryptography ✘  pip install cryptography"
        tk.Label(rf, text=t, font=FONT_SMALL, fg=c, bg=SB).pack(anchor="e")
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

    # ── SIDEBAR ──────────────────────────────────────────────
    def _build_sidebar(self, parent):
        sb = tk.Frame(parent, bg=SB, width=290)
        sb.pack(side="left", fill="y"); sb.pack_propagate(False)

        style = ttk.Style(); style.theme_use("clam")
        style.configure("OWL.TCombobox",
                         fieldbackground=BG, background=SB,
                         foreground=WH, selectbackground=BORDER,
                         selectforeground=CY, arrowcolor=CY)

        # ── KEY TYPE ──
        self._sec(sb, "KEY ALGORITHM")
        kf = tk.Frame(sb, bg=SB); kf.pack(fill="x", padx=12, pady=4)
        tk.Label(kf, text="Algorithm:", font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        self._v_keytype = tk.StringVar(value="RSA-2048")
        ttk.Combobox(kf, textvariable=self._v_keytype,
                     values=KEY_TYPES, style="OWL.TCombobox",
                     state="readonly", width=24).pack(fill="x", pady=4)

        tk.Label(kf, text="Hash algorithm:", font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        self._v_hash = tk.StringVar(value="SHA-256")
        ttk.Combobox(kf, textvariable=self._v_hash,
                     values=HASH_ALGOS, style="OWL.TCombobox",
                     state="readonly", width=24).pack(fill="x", pady=4)

        # ── KEY ACTIONS ──
        self._sec(sb, "KEY MANAGEMENT")
        km = tk.Frame(sb, bg=SB); km.pack(fill="x", padx=12, pady=4)
        self._make_btn(km, "🔑  Generate Key Pair",  GR,
                        self._gen_key).pack(fill="x", pady=2)
        self._make_btn(km, "📤  Export Private Key", DM,
                        self._export_priv).pack(fill="x", pady=2)
        self._make_btn(km, "📤  Export Public Key",  DM,
                        self._export_pub).pack(fill="x", pady=2)
        self._make_btn(km, "📥  Import Private Key", DM,
                        self._import_priv).pack(fill="x", pady=2)
        self._make_btn(km, "📥  Import Public Key",  DM,
                        self._import_pub).pack(fill="x", pady=2)

        # ── KEY STATUS ──
        self._sec(sb, "ACTIVE KEY")
        ks = tk.Frame(sb, bg=SB); ks.pack(fill="x", padx=12, pady=4)
        self._key_status = tk.Label(
            ks, text="No key loaded",
            font=FONT_SMALL, fg=DM, bg=SB,
            justify="left", wraplength=240)
        self._key_status.pack(anchor="w")

        # ── SIGN / VERIFY ──
        self._sec(sb, "OPERATIONS")
        op = tk.Frame(sb, bg=SB); op.pack(fill="x", padx=12, pady=4)
        self._make_btn(op, "✍️  Sign Text",        GR,
                        self._sign_text).pack(fill="x", pady=2)
        self._make_btn(op, "✅  Verify Text",       CY,
                        self._verify_text).pack(fill="x", pady=2)
        self._make_btn(op, "📁  Sign File",         MG,
                        self._sign_file).pack(fill="x", pady=2)
        self._make_btn(op, "📁  Verify File",        YL,
                        self._verify_file).pack(fill="x", pady=2)

        # ── SIGNATURE ──
        self._sec(sb, "SIGNATURE")
        sg = tk.Frame(sb, bg=SB); sg.pack(fill="x", padx=12, pady=4)
        self._make_btn(sg, "📋  Copy Signature B64", DM,
                        self._copy_sig_b64).pack(fill="x", pady=2)
        self._make_btn(sg, "💾  Export Signed Bundle",DM,
                        self._export_bundle).pack(fill="x", pady=2)
        self._make_btn(sg, "📥  Load Signature B64",  DM,
                        self._load_sig_b64).pack(fill="x", pady=2)

        # ── EXPORT ──
        self._sec(sb, "HISTORY")
        ex = tk.Frame(sb, bg=SB); ex.pack(fill="x", padx=12, pady=4)
        self._make_btn(ex, "💾  Export History JSON", DM,
                        self._exp_json).pack(fill="x", pady=2)
        self._make_btn(ex, "🗑   Clear History",       OR,
                        self._clear_hist).pack(fill="x", pady=2)

    # ── MAIN ─────────────────────────────────────────────────
    def _build_main(self, parent):
        main = tk.Frame(parent, bg=BG)
        main.pack(side="left", fill="both", expand=True)
        nb = ttk.Notebook(main); nb.pack(fill="both", expand=True)
        style = ttk.Style()
        style.configure("TNotebook",     background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=SB, foreground=DM,
                         font=FONT_BOLD, padding=[14, 6], borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", BG)],
                  foreground=[("selected", CY)])

        t1 = tk.Frame(nb, bg=BG); nb.add(t1, text="  SIGN / VERIFY  ")
        self._build_signverify_tab(t1)

        t2 = tk.Frame(nb, bg=BG); nb.add(t2, text="  KEY INSPECTOR  ")
        self._build_keyinspect_tab(t2)

        t3 = tk.Frame(nb, bg=BG); nb.add(t3, text="  SIGNATURE VIEWER  ")
        self._build_sigviewer_tab(t3)

        t4 = tk.Frame(nb, bg=BG); nb.add(t4, text="  HISTORY  ")
        self._build_history_tab(t4)

        t5 = tk.Frame(nb, bg=BG); nb.add(t5, text="  REFERENCE  ")
        self._build_ref_tab(t5)

        t6 = tk.Frame(nb, bg=BG); nb.add(t6, text="  ABOUT  ")
        self._build_about_tab(t6)

    # ── SIGN / VERIFY TAB ────────────────────────────────────
    def _build_signverify_tab(self, parent):
        top = tk.Frame(parent, bg=SB, height=30)
        top.pack(fill="x"); top.pack_propagate(False)
        self._sv_lbl = tk.Label(
            top, text="+-- SIGN / VERIFY  ·  No key loaded",
            font=FONT_BOLD, fg=YL, bg=SB, padx=12)
        self._sv_lbl.pack(side="left", pady=4)

        panes = tk.PanedWindow(parent, orient="vertical",
                                bg=BG, sashwidth=4,
                                sashrelief="flat")
        panes.pack(fill="both", expand=True, padx=14, pady=8)

        # ── Input ──
        in_f = tk.Frame(panes, bg=BG)
        panes.add(in_f, stretch="always")
        ih = tk.Frame(in_f, bg=BG); ih.pack(fill="x")
        tk.Label(ih, text="INPUT TEXT", font=FONT_BOLD, fg=CY, bg=BG).pack(side="left")
        self._lbl_in_chars = tk.Label(ih, text="0 chars",
                                       font=FONT_SMALL, fg=DM, bg=BG)
        self._lbl_in_chars.pack(side="left", padx=8)
        self._make_btn(ih, "Clear", DM,
                        lambda: (self._input.delete("1.0","end"),
                                 self._upd_chars())).pack(side="right")
        self._make_btn(ih, "📋 Paste", DM, self._paste_input).pack(side="right", padx=4)

        self._input = scrolledtext.ScrolledText(
            in_f, font=FONT_MONO, bg=SB, fg=WH,
            insertbackground=CY, relief="flat",
            padx=10, pady=6, height=8,
            highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=CY)
        self._input.pack(fill="both", expand=True, pady=(4,0))
        self._input.bind("<KeyRelease>", lambda e: self._upd_chars())

        # ── Output ──
        out_f = tk.Frame(panes, bg=BG)
        panes.add(out_f, stretch="always")
        oh = tk.Frame(out_f, bg=BG); oh.pack(fill="x")
        tk.Label(oh, text="OUTPUT / SIGNATURE",
                 font=FONT_BOLD, fg=MG, bg=BG).pack(side="left")
        self._make_btn(oh, "📋 Copy", DM,
                        self._copy_output).pack(side="right")

        self._output = scrolledtext.ScrolledText(
            out_f, font=FONT_MONO, bg=SB, fg=GR,
            insertbackground=CY, relief="flat",
            padx=10, pady=6, height=8,
            highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=MG,
            state="disabled")
        self._output.pack(fill="both", expand=True, pady=(4,0))
        self._output.tag_config("sig",    foreground=CY,  font=FONT_MONO_S)
        self._output.tag_config("ok",     foreground=GR,  font=FONT_BOLD)
        self._output.tag_config("fail",   foreground=RD,  font=FONT_BOLD)
        self._output.tag_config("head",   foreground=YL,  font=FONT_BOLD)
        self._output.tag_config("detail", foreground=DM)

    # ── KEY INSPECTOR TAB ────────────────────────────────────
    def _build_keyinspect_tab(self, parent):
        top = tk.Frame(parent, bg=SB, height=30)
        top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text="+-- KEY INSPECTOR",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=12).pack(side="left", pady=4)

        btn_row = tk.Frame(parent, bg=BG)
        btn_row.pack(fill="x", padx=14, pady=8)
        self._make_btn(btn_row, "🔍  Inspect Active Key",  CY,
                        self._inspect_key).pack(side="left")
        self._make_btn(btn_row, "🔍  Inspect PEM from Text", DM,
                        self._inspect_pem_text).pack(side="left", padx=8)

        self._inspect_area = scrolledtext.ScrolledText(
            parent, font=FONT_MONO_S, bg=BG, fg=WH,
            relief="flat", padx=14, pady=8, state="disabled")
        self._inspect_area.pack(fill="both", expand=True)
        self._inspect_area.tag_config("head",  foreground=YL, font=FONT_BOLD)
        self._inspect_area.tag_config("key",   foreground=CY, font=FONT_BOLD)
        self._inspect_area.tag_config("val",   foreground=WH)
        self._inspect_area.tag_config("fp",    foreground=MG, font=FONT_MONO_S)
        self._inspect_area.tag_config("pem",   foreground=DM, font=FONT_MONO_S)
        self._inspect_area.tag_config("good",  foreground=GR, font=FONT_BOLD)
        self._inspect_area.tag_config("warn",  foreground=OR)

    # ── SIGNATURE VIEWER TAB ─────────────────────────────────
    def _build_sigviewer_tab(self, parent):
        top = tk.Frame(parent, bg=SB, height=30)
        top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text="+-- SIGNATURE VIEWER",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=12).pack(side="left", pady=4)

        btn_row = tk.Frame(parent, bg=BG)
        btn_row.pack(fill="x", padx=14, pady=8)
        self._make_btn(btn_row, "🔍  Inspect Last Signature", CY,
                        self._view_sig).pack(side="left")
        self._make_btn(btn_row, "🔍  Inspect B64 from Input",  DM,
                        self._view_sig_input).pack(side="left", padx=8)

        self._sigview_area = scrolledtext.ScrolledText(
            parent, font=FONT_MONO_S, bg=BG, fg=WH,
            relief="flat", padx=14, pady=8, state="disabled")
        self._sigview_area.pack(fill="both", expand=True)
        self._sigview_area.tag_config("head", foreground=YL, font=FONT_BOLD)
        self._sigview_area.tag_config("key",  foreground=CY, font=FONT_BOLD)
        self._sigview_area.tag_config("val",  foreground=WH)
        self._sigview_area.tag_config("hex",  foreground=DM, font=FONT_MONO_S)
        self._sigview_area.tag_config("sep",  foreground=BORDER)

    # ── HISTORY TAB ──────────────────────────────────────────
    def _build_history_tab(self, parent):
        top = tk.Frame(parent, bg=SB, height=30)
        top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text="+-- SIGNATURE HISTORY",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=12).pack(side="left", pady=4)

        style = ttk.Style()
        style.configure("Hist.Treeview",
                         background=BG, foreground=WH,
                         fieldbackground=BG, rowheight=22,
                         font=FONT_SMALL)
        style.configure("Hist.Treeview.Heading",
                         background=SB, foreground=YL,
                         font=FONT_BOLD, relief="flat")
        style.map("Hist.Treeview",
                  background=[("selected", BORDER)],
                  foreground=[("selected", CY)])

        cols = ("ts","op","key_type","hash","source","result","sig_len")
        self._hist_tree = ttk.Treeview(
            parent, columns=cols, show="headings",
            style="Hist.Treeview")
        for col, hdr, w in [
            ("ts",      "Timestamp",  140),
            ("op",      "Operation",   80),
            ("key_type","Key Type",   120),
            ("hash",    "Hash",        80),
            ("source",  "Source",     180),
            ("result",  "Result",      90),
            ("sig_len", "Sig len",     80),
        ]:
            self._hist_tree.heading(col, text=hdr)
            self._hist_tree.column(col, width=w, anchor="w")
        self._hist_tree.pack(fill="both", expand=True)
        self._hist_tree.tag_configure("ok",   foreground=GR)
        self._hist_tree.tag_configure("fail", foreground=RD)
        self._hist_tree.tag_configure("sign", foreground=CY)

    # ── REFERENCE TAB ────────────────────────────────────────
    def _build_ref_tab(self, parent):
        top = tk.Frame(parent, bg=SB, height=30)
        top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text="+-- ALGORITHM REFERENCE",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=12).pack(side="left", pady=4)

        ref = scrolledtext.ScrolledText(
            parent, font=FONT_MONO_S, bg=BG, fg=WH,
            relief="flat", padx=14, pady=10, state="normal")
        ref.pack(fill="both", expand=True)
        ref.tag_config("head", foreground=YL, font=FONT_BOLD)
        ref.tag_config("key",  foreground=CY, font=FONT_BOLD)
        ref.tag_config("body", foreground=DM)

        entries = [
            ("RSA-2048 / RSA-4096  (PSS padding)",
             "Standard : PKCS#1 v2.1  /  RSASSA-PSS\n"
             "Padding  : PSS with MGF1 (randomised — preferred over PKCS1v15)\n"
             "Key size : 2048 (standard) or 4096 (high security)\n"
             "Hash     : SHA-256 / SHA-384 / SHA-512\n"
             "Sig size : 256B (RSA-2048)  /  512B (RSA-4096)\n"
             "Use when : Legacy compat, TLS, email (S/MIME), code signing"),
            ("ECDSA P-256 / P-384 / P-521",
             "Standard : FIPS 186-4  /  RFC 6979 (deterministic k)\n"
             "Curve    : NIST P-256 (secp256r1)  /  P-384  /  P-521\n"
             "Hash     : SHA-256 / SHA-384 / SHA-512\n"
             "Sig size : ~71B (P-256)  ~103B (P-384)  ~139B (P-521)\n"
             "Use when : TLS 1.3, JWT, mobile/IoT, smaller signatures"),
            ("Ed25519  (Edwards-curve DSA)",
             "Standard : RFC 8032\n"
             "Curve    : Curve25519 (twisted Edwards form)\n"
             "Hash     : SHA-512 internally (no external hash param)\n"
             "Sig size : 64 bytes (fixed)\n"
             "Use when : SSH keys, OpenPGP, modern protocols, fastest option"),
            ("Signature Format  (this tool)",
             "Text sign  → Base64url-encoded DER signature\n"
             "File sign  → .sig sidecar file (hex + metadata JSON header)\n"
             "Bundle     → JSON with {data_b64, sig_b64, pub_pem, algo, ts}\n"
             "Verify     → loads bundle or paste sig + original text"),
        ]

        for title, body in entries:
            ref.insert("end", f"\n  {title}\n", "head")
            ref.insert("end", "  " + "─"*58 + "\n", "body")
            for line in body.splitlines():
                ref.insert("end", f"  {line}\n", "body")
        ref.config(state="disabled")

    # ── ABOUT TAB ────────────────────────────────────────────
    def _build_about_tab(self, parent):
        f = tk.Frame(parent, bg=BG); f.pack(expand=True)
        tk.Label(f, text=ASCII_OWL,
                 font=("Consolas", 14), fg=CY, bg=BG,
                 justify="center").pack(pady=20)
        tk.Label(f, text=TOOL_NAME,
                 font=("Consolas", 28, "bold"), fg=CY, bg=BG).pack()
        tk.Label(f, text="Digital Signature Suite",
                 font=("Consolas", 13), fg=MG, bg=BG).pack(pady=4)
        for label, val in [
            ("Version",    VERSION), ("Developer", DEV),
            ("Website",    SITE),    ("Year",      YEAR),
            ("Algorithms", "RSA-PSS · ECDSA · Ed25519"),
            ("Key sizes",  "2048 · 4096 · P-256 · P-384 · P-521 · 255-bit"),
            ("Library",    "cryptography" if HAVE_CRYPTO else "NOT INSTALLED"),
        ]:
            row = tk.Frame(f, bg=BG); row.pack()
            tk.Label(row, text=f"{label}:", font=FONT_BOLD,
                     fg=DM, bg=BG, width=14, anchor="e").pack(side="left")
            tk.Label(row, text=val, font=FONT_LABEL,
                     fg=WH if HAVE_CRYPTO else RD, bg=BG).pack(side="left")

    # ── STATUS BAR ───────────────────────────────────────────
    def _build_statusbar(self):
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        bar = tk.Frame(self, bg=SB, height=24)
        bar.pack(fill="x"); bar.pack_propagate(False)
        self._dot = tk.Label(bar, text="●", font=FONT_SMALL, fg=GR, bg=SB)
        self._dot.pack(side="left", padx=(10, 4))
        self._status_lbl = tk.Label(bar, text="Ready",
                                     font=FONT_SMALL, fg=DM, bg=SB)
        self._status_lbl.pack(side="left")
        tk.Label(bar, text=f"{TOOL_NAME}  ·  {DEV}  ·  {SITE}",
                 font=FONT_SMALL, fg=BORDER, bg=SB).pack(side="right", padx=10)

    # ── HELPERS ──────────────────────────────────────────────
    def _sec(self, parent, text):
        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", padx=10, pady=(8,0))
        tk.Label(parent, text=f"+-- {text}",
                 font=FONT_BOLD, fg=YL, bg=SB,
                 padx=10).pack(anchor="w", pady=(2,1))

    def _make_btn(self, parent, text, colour, cmd) -> tk.Button:
        btn = tk.Button(
            parent, text=text, font=FONT_BOLD,
            fg=colour, bg=BG,
            activeforeground=WH, activebackground=colour,
            relief="flat", cursor="hand2",
            bd=0, highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=colour,
            padx=8, pady=5, command=cmd)
        btn.bind("<Enter>", lambda e: btn.config(bg=colour, fg=BG))
        btn.bind("<Leave>", lambda e: btn.config(bg=BG,     fg=colour))
        return btn

    def _set_status(self, text, col=DM):
        self._dot.config(fg=col)
        self._status_lbl.config(text=text, fg=col)

    def _set_output(self, text, tag=""):
        self._output.config(state="normal")
        self._output.delete("1.0","end")
        self._output.insert("end", text, tag)
        self._output.config(state="disabled")

    def _append_output(self, text, tag=""):
        self._output.config(state="normal")
        self._output.insert("end", text, tag)
        self._output.config(state="disabled")

    def _upd_chars(self):
        n = len(self._input.get("1.0","end").rstrip("\n"))
        self._lbl_in_chars.config(text=f"{n} chars")

    def _get_input(self) -> str:
        return self._input.get("1.0","end").rstrip("\n")

    def _update_key_status(self):
        if not self._priv_key:
            self._key_status.config(text="No key loaded", fg=DM)
            self._sv_lbl.config(text="+-- SIGN / VERIFY  ·  No key loaded")
            return
        info = SignalEngine.key_info(self._priv_key)
        kt   = info.get("type","?")
        ks   = info.get("key_size","?")
        fp   = info.get("fingerprint_sha256","?")[:29]
        txt  = (f"Type : {kt}\n"
                f"Size : {ks}-bit\n"
                f"FP   : {fp}…")
        self._key_status.config(text=txt, fg=GR)
        self._sv_lbl.config(
            text=f"+-- SIGN / VERIFY  ·  {self._key_type}  ·  {ks}-bit")

    def _require_key(self, need_priv: bool = True) -> bool:
        if not HAVE_CRYPTO:
            messagebox.showerror("OSignal",
                "cryptography library not found.\npip install cryptography")
            return False
        if need_priv and not self._priv_key:
            messagebox.showwarning("OSignal","No private key loaded. Generate or import one.")
            return False
        if not need_priv and not self._pub_key:
            messagebox.showwarning("OSignal","No public key loaded.")
            return False
        return True

    def _add_history(self, op, source, result, sig_len=0):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        rec = {"ts":ts,"op":op,"key_type":self._key_type,
               "hash":self._v_hash.get(),"source":source,
               "result":result,"sig_len":sig_len}
        self._history.append(rec)
        tag = "sign" if op=="SIGN" else ("ok" if result=="VALID" else "fail")
        self._hist_tree.insert("", "end",
            values=(ts,op,self._key_type,self._v_hash.get(),
                    source,result,sig_len),
            tags=(tag,))

    # ── KEY GENERATION ───────────────────────────────────────
    def _gen_key(self):
        if not HAVE_CRYPTO:
            messagebox.showerror("OSignal",
                "cryptography not found.\npip install cryptography"); return
        kt = self._v_keytype.get()
        self._set_status(f"Generating {kt} key pair …", OR)

        def _work():
            try:
                t0  = time.time()
                priv = SignalEngine.gen_key(kt)
                pub  = priv.public_key()
                elapsed = time.time() - t0
                self.after(0, lambda: self._finish_gen(priv, pub, kt, elapsed))
            except Exception as e:
                self.after(0, lambda err=e: self._set_status(
                    f"Key generation error: {err}", RD))

        threading.Thread(target=_work, daemon=True).start()

    def _finish_gen(self, priv, pub, kt, elapsed):
        self._priv_key = priv
        self._pub_key  = pub
        self._key_type = kt
        self._update_key_status()
        self._set_status(
            f"Key pair generated  ·  {kt}  ·  {elapsed*1000:.0f}ms", GR)
        # auto-inspect
        self._inspect_key()

    # ── KEY EXPORT / IMPORT ──────────────────────────────────
    def _export_priv(self):
        if not self._require_key(): return
        fn = filedialog.asksaveasfilename(
            defaultextension=".pem",
            filetypes=[("PEM","*.pem"),("All","*.*")],
            initialfile=f"osignal_private_{self._key_type.replace(' ','_').lower()}.pem")
        if not fn: return
        pem = SignalEngine.priv_to_pem(self._priv_key)
        Path(fn).write_text(pem)
        self._set_status(f"Private key exported → {fn}", GR)

    def _export_pub(self):
        if not self._priv_key:
            messagebox.showwarning("OSignal","No key loaded."); return
        fn = filedialog.asksaveasfilename(
            defaultextension=".pem",
            filetypes=[("PEM","*.pem"),("All","*.*")],
            initialfile=f"osignal_public_{self._key_type.replace(' ','_').lower()}.pem")
        if not fn: return
        pem = SignalEngine.pub_to_pem(self._pub_key)
        Path(fn).write_text(pem)
        self._set_status(f"Public key exported → {fn}", GR)

    def _import_priv(self):
        fn = filedialog.askopenfilename(
            title="Import Private Key PEM",
            filetypes=[("PEM","*.pem"),("All","*.*")])
        if not fn: return
        try:
            pem  = Path(fn).read_text()
            priv = SignalEngine.pem_to_priv(pem)
            pub  = priv.public_key()
            # detect type
            if isinstance(priv, RSAPrivateKey):
                kt = f"RSA-{priv.key_size}"
            elif isinstance(priv, EllipticCurvePrivateKey):
                kt = f"ECDSA {priv.curve.name}"
            elif isinstance(priv, Ed25519PrivateKey):
                kt = "Ed25519"
            else:
                kt = "Unknown"
            self._priv_key = priv
            self._pub_key  = pub
            self._key_type = kt
            self._update_key_status()
            self._set_status(f"Private key imported  ·  {kt}", GR)
            self._inspect_key()
        except Exception as e:
            self._set_status(f"Import error: {e}", RD)

    def _import_pub(self):
        fn = filedialog.askopenfilename(
            title="Import Public Key PEM",
            filetypes=[("PEM","*.pem"),("All","*.*")])
        if not fn: return
        try:
            pem = Path(fn).read_text()
            pub = SignalEngine.pem_to_pub(pem)
            self._pub_key = pub
            if not self._priv_key:
                if isinstance(pub, RSAPublicKey):
                    self._key_type = f"RSA-{pub.key_size}"
                elif isinstance(pub, EllipticCurvePublicKey):
                    self._key_type = f"ECDSA {pub.curve.name}"
                elif isinstance(pub, Ed25519PublicKey):
                    self._key_type = "Ed25519"
                self._update_key_status()
            self._set_status(f"Public key imported  ·  {self._key_type}", CY)
        except Exception as e:
            self._set_status(f"Import error: {e}", RD)

    # ── SIGN TEXT ────────────────────────────────────────────
    def _sign_text(self):
        if not self._require_key(): return
        text = self._get_input()
        if not text.strip():
            self._set_status("Input is empty.", OR); return
        try:
            data = text.encode()
            sig, method = SignalEngine.sign_data(
                data, self._priv_key, self._v_hash.get())
            self._last_sig = sig
            sig_b64 = base64.urlsafe_b64encode(sig).decode()

            self._set_output("")
            self._append_output(f"  ✍  SIGNED  ·  {method}\n", "head")
            self._append_output(f"  {'─'*58}\n", "detail")
            self._append_output(f"  Algorithm : ", "key")
            self._append_output(f"{method}\n", "val")
            self._append_output(f"  Sig len   : ", "key")
            self._append_output(f"{len(sig)} bytes\n", "val")
            self._append_output(f"  Key type  : ", "key")
            self._append_output(f"{self._key_type}\n", "val")
            self._append_output(f"\n  Signature (Base64url):\n", "head")
            self._append_output(f"  {sig_b64}\n", "sig")

            self._add_history("SIGN", f"text ({len(data)}B)",
                               "SIGNED", len(sig))
            self._set_status(
                f"Signed  ·  {len(sig)}B signature  ·  {method}", GR)
        except Exception as e:
            self._set_status(f"Sign error: {e}", RD)

    # ── VERIFY TEXT ──────────────────────────────────────────
    def _verify_text(self):
        if not self._pub_key:
            messagebox.showwarning("OSignal","No public key loaded."); return
        if not HAVE_CRYPTO: return

        # sig_b64 from output or clipboard
        out = self._output.get("1.0","end").strip()
        sig_b64 = ""
        for line in out.splitlines():
            ln = line.strip()
            if len(ln) > 40 and all(
                    c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                         "0123456789+/=_-" for c in ln):
                sig_b64 = ln
                break

        if not sig_b64:
            sig_b64 = self._get_input().strip()
            if not sig_b64:
                messagebox.showwarning(
                    "OSignal",
                    "Paste the Base64 signature in the input box, "
                    "then paste the original text in a second step, "
                    "or use 'Load Signature B64' from sidebar."); return
            # sig is in input, need original text
            orig = tk.simpledialog.askstring(
                "Verify", "Enter the original text to verify against:",
                parent=self)
            if orig is None: return
            data = orig.encode()
        else:
            data = self._get_input().encode()

        try:
            sig  = base64.urlsafe_b64decode(sig_b64 + "===")
            ok   = SignalEngine.verify_data(
                data, sig, self._pub_key, self._v_hash.get())
            self._set_output("")
            if ok:
                self._append_output(
                    f"\n  ✅  SIGNATURE VALID\n", "ok")
                self._append_output(
                    f"  The signature matches the provided data.\n", "detail")
            else:
                self._append_output(
                    f"\n  ✖  SIGNATURE INVALID\n", "fail")
                self._append_output(
                    f"  The signature does NOT match. "
                    f"Wrong key, wrong data, or tampered.\n", "detail")
            self._append_output(f"\n  Key type  : ", "key")
            self._append_output(f"{self._key_type}\n", "val")
            self._append_output(f"  Hash      : ", "key")
            self._append_output(f"{self._v_hash.get()}\n", "val")
            self._append_output(f"  Data size : ", "key")
            self._append_output(f"{len(data)} bytes\n", "val")
            self._append_output(f"  Sig len   : ", "key")
            self._append_output(f"{len(sig)} bytes\n", "val")

            result = "VALID" if ok else "INVALID"
            self._add_history("VERIFY", f"text ({len(data)}B)",
                               result, len(sig))
            col = GR if ok else RD
            self._set_status(f"Verification: {result}", col)
        except Exception as e:
            self._set_status(f"Verify error: {e}", RD)

    # ── SIGN FILE ────────────────────────────────────────────
    def _sign_file(self):
        if not self._require_key(): return
        fp = filedialog.askopenfilename(title="Select file to sign")
        if not fp: return

        def _work():
            try:
                data = Path(fp).read_bytes()
                sig, method = SignalEngine.sign_data(
                    data, self._priv_key, self._v_hash.get())
                self._last_sig = sig

                # write .sig sidecar
                sig_path = fp + ".sig"
                bundle = {
                    "tool":     TOOL_NAME,
                    "version":  VERSION,
                    "ts":       datetime.now().isoformat(),
                    "file":     Path(fp).name,
                    "file_sha256": hashlib.sha256(data).hexdigest(),
                    "algorithm": method,
                    "key_type": self._key_type,
                    "sig_b64":  base64.urlsafe_b64encode(sig).decode(),
                    "pub_pem":  SignalEngine.pub_to_pem(self._pub_key),
                }
                Path(sig_path).write_text(json.dumps(bundle, indent=2))

                self.after(0, lambda: self._finish_sign_file(
                    fp, sig, method, sig_path))
            except Exception as e:
                self.after(0, lambda err=e: self._set_status(
                    f"File sign error: {err}", RD))

        threading.Thread(target=_work, daemon=True).start()
        self._set_status(f"Signing {Path(fp).name} …", OR)

    def _finish_sign_file(self, fp, sig, method, sig_path):
        self._set_output("")
        self._append_output(f"  ✍  FILE SIGNED\n", "head")
        self._append_output(f"  {'─'*58}\n", "detail")
        self._append_output(f"  File      : ", "key")
        self._append_output(f"{Path(fp).name}\n", "val")
        self._append_output(f"  Sidecar   : ", "key")
        self._append_output(f"{Path(sig_path).name}\n", "val")
        self._append_output(f"  Algorithm : ", "key")
        self._append_output(f"{method}\n", "val")
        self._append_output(f"  Sig len   : ", "key")
        self._append_output(f"{len(sig)} bytes\n", "val")
        self._add_history("SIGN", Path(fp).name, "SIGNED", len(sig))
        self._set_status(
            f"File signed  ·  {Path(fp).name}  ·  {len(sig)}B  ·  {sig_path}", GR)

    # ── VERIFY FILE ──────────────────────────────────────────
    def _verify_file(self):
        if not HAVE_CRYPTO: return
        sig_path = filedialog.askopenfilename(
            title="Select .sig sidecar file",
            filetypes=[("SIG sidecar","*.sig"),("JSON","*.json"),("All","*.*")])
        if not sig_path: return

        def _work():
            try:
                bundle   = json.loads(Path(sig_path).read_text())
                sig      = base64.urlsafe_b64decode(bundle["sig_b64"] + "===")
                pub_pem  = bundle.get("pub_pem","")
                hash_algo= bundle.get("algorithm","").split("+")[-1].strip()
                if hash_algo not in HASH_ALGOS:
                    hash_algo = self._v_hash.get()

                # find original file
                orig_path = Path(sig_path).with_suffix("")
                if not orig_path.exists():
                    orig_path_str = filedialog.askopenfilename(
                        title=f"Locate original file: {orig_path.name}")
                    if not orig_path_str:
                        return
                    orig_path = Path(orig_path_str)

                data = orig_path.read_bytes()
                sha  = hashlib.sha256(data).hexdigest()

                # use embedded pub key if no key loaded
                pub_key = self._pub_key
                if not pub_key and pub_pem:
                    pub_key = SignalEngine.pem_to_pub(pub_pem)
                if not pub_key:
                    self.after(0, lambda: messagebox.showwarning(
                        "OSignal","No public key available for verification."))
                    return

                ok = SignalEngine.verify_data(data, sig, pub_key, hash_algo)
                # also check sha256 matches bundle
                expected_sha = bundle.get("file_sha256","")
                sha_ok = (sha == expected_sha) if expected_sha else None

                self.after(0, lambda: self._finish_verify_file(
                    orig_path, bundle, ok, sha, sha_ok, sig, hash_algo))
            except Exception as e:
                self.after(0, lambda err=e: self._set_status(
                    f"File verify error: {err}", RD))

        threading.Thread(target=_work, daemon=True).start()
        self._set_status("Verifying file …", OR)

    def _finish_verify_file(self, orig_path, bundle, ok,
                             sha, sha_ok, sig, hash_algo):
        self._set_output("")
        tag_res = "ok" if ok else "fail"
        self._append_output(
            f"\n  {'✅  SIGNATURE VALID' if ok else '✖  SIGNATURE INVALID'}\n",
            tag_res)
        self._append_output(f"  {'─'*58}\n", "detail")
        self._append_output(f"  File      : ", "key")
        self._append_output(f"{orig_path.name}\n", "val")
        self._append_output(f"  Algorithm : ", "key")
        self._append_output(f"{bundle.get('algorithm','?')}\n", "val")
        self._append_output(f"  Key type  : ", "key")
        self._append_output(f"{bundle.get('key_type','?')}\n", "val")
        self._append_output(f"  Signed at : ", "key")
        self._append_output(f"{bundle.get('ts','?')}\n", "val")
        self._append_output(f"  SHA-256   : ", "key")
        self._append_output(f"{sha[:32]}…\n", "val")
        if sha_ok is not None:
            self._append_output(f"  Hash match: ", "key")
            self._append_output(
                f"{'✔ YES' if sha_ok else '✖ NO (file modified!)'}\n",
                "ok" if sha_ok else "fail")

        result = "VALID" if ok else "INVALID"
        self._add_history("VERIFY", orig_path.name, result, len(sig))
        self._set_status(f"File verification: {result}", GR if ok else RD)

    # ── KEY INSPECTOR ────────────────────────────────────────
    def _inspect_key(self):
        if not self._priv_key:
            self._set_status("No key loaded.", OR); return
        info = SignalEngine.key_info(self._priv_key)
        pub_pem = SignalEngine.pub_to_pem(self._pub_key)
        priv_pem_preview = SignalEngine.priv_to_pem(
            self._priv_key)[:80] + "…"
        self._write_inspect(info, pub_pem, priv_pem_preview)
        self._set_status("Key inspected.", CY)

    def _inspect_pem_text(self):
        pem = self._get_input().strip()
        if not pem:
            self._set_status("Paste PEM in input box first.", OR); return
        try:
            if "PRIVATE" in pem:
                priv = SignalEngine.pem_to_priv(pem)
                pub  = priv.public_key()
                info = SignalEngine.key_info(priv)
                pub_pem = SignalEngine.pub_to_pem(pub)
                self._write_inspect(info, pub_pem, pem[:80]+"…")
            else:
                pub  = SignalEngine.pem_to_pub(pem)
                if isinstance(pub, RSAPublicKey):
                    kt = f"RSA-{pub.key_size}"
                elif isinstance(pub, EllipticCurvePublicKey):
                    kt = f"ECDSA {pub.curve.name}"
                elif isinstance(pub, Ed25519PublicKey):
                    kt = "Ed25519"
                else:
                    kt = "Unknown"
                fp256 = SignalEngine.fingerprint(pub, "SHA-256")
                fpmd5 = SignalEngine.fingerprint(pub, "MD5")
                info  = {"type": kt, "fingerprint_sha256": fp256,
                          "fingerprint_md5": fpmd5}
                self._write_inspect(info, pem, "")
            self._set_status("PEM inspected.", CY)
        except Exception as e:
            self._set_status(f"PEM parse error: {e}", RD)

    def _write_inspect(self, info: Dict, pub_pem: str, priv_preview: str):
        t = self._inspect_area
        t.config(state="normal"); t.delete("1.0","end")

        def w(txt, tag="val"): t.insert("end", txt, tag)

        w(f"\n  ╔{'═'*54}╗\n", "head")
        w(f"  ║  OSignal Key Inspector{'':31}║\n", "head")
        w(f"  ╚{'═'*54}╝\n\n", "head")

        for label, key in [("Type",     "type"),
                             ("Key Size", "key_size"),
                             ("Curve",    "curve"),
                             ("Exponent", "exponent"),
                             ("Modulus",  "modulus_hex")]:
            if key in info:
                w(f"  {label:<12}: ", "key")
                w(f"{info[key]}\n", "val")

        # Strength assessment
        ks = info.get("key_size", 0)
        kt = info.get("type","")
        if kt == "RSA":
            ok = ks >= 2048
            strength = "Strong (≥2048-bit)" if ks >= 2048 else "WEAK (<2048-bit)"
        elif kt == "ECDSA":
            ok = ks >= 256
            strength = "Strong" if ks >= 256 else "Marginal"
        else:
            ok = True
            strength = "Strong (Ed25519)"
        w(f"\n  {'─'*54}\n", "head")
        w(f"  Strength      : ", "key")
        w(f"{strength}\n", "good" if ok else "warn")

        w(f"\n  Fingerprints\n", "head")
        w(f"  {'─'*54}\n", "head")
        w(f"  SHA-256  : ", "key")
        w(f"{info.get('fingerprint_sha256','?')}\n", "fp")
        w(f"  MD5      : ", "key")
        w(f"{info.get('fingerprint_md5','?')}\n", "fp")

        w(f"\n  Public Key PEM\n", "head")
        w(f"  {'─'*54}\n", "head")
        for line in pub_pem.splitlines():
            w(f"  {line}\n", "pem")

        if priv_preview:
            w(f"\n  Private Key (preview)\n", "head")
            w(f"  {'─'*54}\n", "head")
            w(f"  {priv_preview}\n", "pem")

        t.config(state="disabled")

    # ── SIGNATURE VIEWER ─────────────────────────────────────
    def _view_sig_bytes(self, sig: bytes, label: str):
        t = self._sigview_area
        t.config(state="normal"); t.delete("1.0","end")

        def w(txt, tag="val"): t.insert("end", txt, tag)

        w(f"\n  ╔{'═'*54}╗\n", "head")
        w(f"  ║  OSignal Signature Viewer  ·  {label:<23}║\n", "head")
        w(f"  ╚{'═'*54}╝\n\n", "head")

        w(f"  Length   : ", "key"); w(f"{len(sig)} bytes\n", "val")
        w(f"  Base64   : ", "key")
        w(f"{base64.urlsafe_b64encode(sig).decode()[:60]}…\n", "val")

        w(f"\n  Hex dump:\n", "head")
        for i in range(0, len(sig), 16):
            chunk = sig[i:i+16]
            hex_  = " ".join(f"{b:02X}" for b in chunk)
            asc   = "".join(chr(b) if 32<=b<127 else "." for b in chunk)
            w(f"  {i:04X}  {hex_:<47}  {asc}\n", "hex")

        w(f"\n  SHA-256 of signature:\n", "head")
        w(f"  {hashlib.sha256(sig).hexdigest()}\n", "hex")

        t.config(state="disabled")

    def _view_sig(self):
        if not self._last_sig:
            self._set_status("No signature yet.", OR); return
        self._view_sig_bytes(self._last_sig, "Last Signature")
        self._set_status("Signature viewed.", CY)

    def _view_sig_input(self):
        txt = self._get_input().strip()
        if not txt:
            self._set_status("Input is empty.", OR); return
        try:
            sig = base64.urlsafe_b64decode(txt + "===")
            self._view_sig_bytes(sig, "From Input")
            self._set_status("Signature viewed.", CY)
        except Exception as e:
            self._set_status(f"Not valid Base64: {e}", RD)

    # ── SIG CLIPBOARD OPS ────────────────────────────────────
    def _copy_sig_b64(self):
        if not self._last_sig:
            self._set_status("No signature yet.", OR); return
        b64 = base64.urlsafe_b64encode(self._last_sig).decode()
        self.clipboard_clear(); self.clipboard_append(b64)
        self._set_status("Signature (Base64) copied to clipboard.", CY)

    def _load_sig_b64(self):
        try:
            clip = self.clipboard_get().strip()
            self._input.delete("1.0","end")
            self._input.insert("end", clip)
            self._set_status("Signature pasted into input.", CY)
        except Exception:
            self._set_status("Clipboard empty.", OR)

    def _paste_input(self):
        try:
            clip = self.clipboard_get()
            self._input.delete("1.0","end")
            self._input.insert("end", clip)
            self._upd_chars()
        except Exception:
            pass

    def _copy_output(self):
        out = self._output.get("1.0","end").strip()
        if not out: return
        self.clipboard_clear(); self.clipboard_append(out)
        self._set_status("Output copied.", CY)

    # ── BUNDLE EXPORT ────────────────────────────────────────
    def _export_bundle(self):
        if not self._last_sig:
            messagebox.showinfo("OSignal","No signature yet."); return
        text = self._get_input()
        if not text.strip():
            messagebox.showwarning("OSignal","Input text is empty."); return
        fn = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON","*.json")],
            initialfile=f"osignal_bundle_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        if not fn: return
        bundle = {
            "tool":      TOOL_NAME,
            "version":   VERSION,
            "ts":        datetime.now().isoformat(),
            "key_type":  self._key_type,
            "hash_algo": self._v_hash.get(),
            "data_b64":  base64.urlsafe_b64encode(text.encode()).decode(),
            "sig_b64":   base64.urlsafe_b64encode(self._last_sig).decode(),
            "pub_pem":   SignalEngine.pub_to_pem(self._pub_key)
                         if self._pub_key else "",
        }
        Path(fn).write_text(json.dumps(bundle, indent=2))
        self._set_status(f"Bundle exported → {fn}", GR)

    # ── HISTORY EXPORT ───────────────────────────────────────
    def _exp_json(self):
        if not self._history:
            messagebox.showinfo("OSignal","No history."); return
        fn = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON","*.json")],
            initialfile=f"osignal_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        if not fn: return
        Path(fn).write_text(json.dumps({
            "tool": TOOL_NAME, "version": VERSION,
            "dev": DEV, "site": SITE,
            "exported": datetime.now().isoformat(),
            "records": self._history}, indent=2))
        self._set_status(f"History exported → {fn}", GR)

    def _clear_hist(self):
        self._history.clear()
        for item in self._hist_tree.get_children():
            self._hist_tree.delete(item)
        self._set_status("History cleared.", DM)
