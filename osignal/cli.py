from __future__ import annotations

# cli.py — scriptable sign / verify / key-generation for OSignal, so the whole
# signature workflow can run without the GUI. Offline only.

import argparse
import base64
import sys

from .engine import SignalEngine
from .deps import HAVE_CRYPTO


def run_cli(argv) -> int:
    p = argparse.ArgumentParser(
        prog="OSignal",
        description="OSignal — Digital Signature Suite (owlsec.org)")
    p.add_argument("--gen-key", metavar="TYPE",
                   help="Generate a keypair: 'RSA-2048' | 'ECDSA P-256' | 'Ed25519'")
    p.add_argument("--sign", action="store_true", help="Sign --in with --key")
    p.add_argument("--verify", action="store_true",
                   help="Verify --in against --sig using --pub")
    p.add_argument("--key", metavar="PEM", help="Private-key PEM file (for --sign)")
    p.add_argument("--pub", metavar="PEM", help="Public-key PEM file (for --verify)")
    p.add_argument("--in", dest="src", metavar="FILE", help="Input data file")
    p.add_argument("--sig", metavar="FILE", help="Signature file (base64)")
    p.add_argument("--out", metavar="PREFIX", help="Output prefix for --gen-key")
    p.add_argument("--hash", default="SHA-256", help="Hash algorithm (default SHA-256)")
    args = p.parse_args(argv)

    if not HAVE_CRYPTO:
        print("[\u2718] 'cryptography' library not found.", file=sys.stderr)
        return 2

    if args.gen_key:
        priv = SignalEngine.gen_key(args.gen_key)
        pub = priv.public_key()
        prefix = args.out or "osignal_key"
        ppriv, ppub = prefix + "_private.pem", prefix + "_public.pem"
        with open(ppriv, "w", encoding="ascii") as f:
            f.write(SignalEngine.priv_to_pem(priv))
        with open(ppub, "w", encoding="ascii") as f:
            f.write(SignalEngine.pub_to_pem(pub))
        print(f"{args.gen_key} keypair generated:")
        print(f"  private    : {ppriv}")
        print(f"  public     : {ppub}")
        print(f"  fingerprint: {SignalEngine.fingerprint(pub)}")
        return 0

    if args.sign:
        if not args.key or not args.src:
            print("[\u2718] --sign needs --key PEM and --in FILE", file=sys.stderr)
            return 2
        with open(args.key, encoding="ascii") as f:
            priv = SignalEngine.pem_to_priv(f.read())
        with open(args.src, "rb") as f:
            data = f.read()
        sig, method = SignalEngine.sign_data(data, priv, args.hash)
        outp = args.sig or (args.src + ".sig")
        with open(outp, "w", encoding="ascii") as f:
            f.write(base64.b64encode(sig).decode("ascii"))
        print(f"signed ({method}) \u2192 {outp}")
        return 0

    if args.verify:
        if not args.pub or not args.src or not args.sig:
            print("[\u2718] --verify needs --pub PEM, --in FILE and --sig FILE", file=sys.stderr)
            return 2
        with open(args.pub, encoding="ascii") as f:
            pub = SignalEngine.pem_to_pub(f.read())
        with open(args.src, "rb") as f:
            data = f.read()
        with open(args.sig, encoding="ascii") as f:
            sig = base64.b64decode(f.read().strip())
        ok = SignalEngine.verify_data(data, sig, pub, args.hash)
        print("[\u2714] signature VALID" if ok else "[\u2718] signature INVALID")
        return 0 if ok else 1

    return 0
