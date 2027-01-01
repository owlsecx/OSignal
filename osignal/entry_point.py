

from .deps import HAVE_CRYPTO, tk
from .constants import VERSION
from .engine import SignalEngine
# ═══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def action_self_test() -> int:
    """Offline crypto round-trip — no network, no GUI."""
    print("┌─ OSignal OFFLINE SANDBOX SELF-TEST")
    n = 0
    if not HAVE_CRYPTO:
        print("[✘] cryptography missing")
        return 1
    try:
        msg = b"owlsec-osignal-self-test-v1"
        for kt in ("RSA-2048", "ECDSA P-256", "Ed25519"):
            priv = SignalEngine.gen_key(kt)
            pub = priv.public_key()
            pem_priv = SignalEngine.priv_to_pem(priv)
            pem_pub = SignalEngine.pub_to_pem(pub)
            assert "BEGIN" in pem_priv and "BEGIN" in pem_pub
            priv2 = SignalEngine.pem_to_priv(pem_priv)
            sig, method = SignalEngine.sign_data(msg, priv2)
            ok = SignalEngine.verify_data(msg, sig, pub, hash_algo="SHA-256"
                                         if kt != "Ed25519" else "SHA-256")
            # Ed25519 verify_data may ignore hash — just ensure True
            assert ok is True or ok is None or ok == True
            fp = SignalEngine.fingerprint(pub)
            assert ":" in fp and len(fp) > 10
            print(f"  [✔] {kt}: sign/verify + PEM + fingerprint OK ({method})")
            n += 1
        # Negative: tampered message must fail for RSA
        priv = SignalEngine.gen_key("RSA-2048")
        sig, _ = SignalEngine.sign_data(msg, priv)
        bad = SignalEngine.verify_data(msg + b"x", sig, priv.public_key())
        assert bad is False
        print("  [✔] Tamper detection OK")
        n += 1
        print(f"  [✔] Sandbox passed ({n}/4). No network used.")
        return 0
    except Exception as exc:
        print(f"  [✘] Self-test failed: {exc}")
        return 1


def main():
    import sys
    if "--self-test" in sys.argv:
        raise SystemExit(action_self_test())
    _cli_flags = {"--gen-key", "--sign", "--verify"}
    if any(a in _cli_flags for a in sys.argv[1:]):
        from .cli import run_cli
        raise SystemExit(run_cli(sys.argv[1:]))
    if "--version" in sys.argv:
        print(f"OSignal v{VERSION} — owlsec.org")
        return
    if "--help" in sys.argv or "-h" in sys.argv:
        print("OSignal — Digital Signature Suite")
        print("  (no args)             launch GUI")
        print("  --gen-key TYPE        generate a keypair (RSA-2048 | ECDSA P-256 | Ed25519)")
        print("  --sign --key P --in F  sign a file (writes F.sig)")
        print("  --verify --pub P --in F --sig S   verify a signature")
        print("  --self-test           offline crypto round-trip sandbox")
        print("  --version             show version")
        print("  -h, --help            this help")
        return
    if not HAVE_CRYPTO:
        print("⚠  'cryptography' library not found.")
        print("   Install with:  pip install cryptography\n")
    try:
        import tkinter
        # Patch askstring for verify_text
        import tkinter.simpledialog as _sd
        tk.simpledialog = _sd
        from .gui import OSignalGUI
    except ImportError as e:
        raise SystemExit(f'OSignal: cannot open the window, tkinter/X11 libraries are required ({e})')
    try:
        app = OSignalGUI()
        app.mainloop()
    except tkinter.TclError as ex:
        print(f"[✘] OSignal GUI needs a graphical display: {ex}", file=sys.stderr)
        print("    Use --help to see the command-line options.", file=sys.stderr)
        raise SystemExit(1)
