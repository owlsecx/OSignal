try:
    import tkinter as tk
    from tkinter import ttk, scrolledtext, filedialog, messagebox
except ImportError:
    tk = None
    ttk = None
    scrolledtext = None
    filedialog = None
    messagebox = None
import os, json, base64, hashlib, threading, time
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, List, Tuple

try:
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, padding
    from cryptography.hazmat.primitives.asymmetric.rsa import (
        RSAPrivateKey, RSAPublicKey)
    from cryptography.hazmat.primitives.asymmetric.ec import (
        EllipticCurvePrivateKey, EllipticCurvePublicKey, SECP256R1,
        SECP384R1, SECP521R1, ECDSA)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.backends import default_backend
    from cryptography.exceptions import InvalidSignature
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
    rsa = ec = ed25519 = padding = hashes = serialization = default_backend = None
    RSAPrivateKey = RSAPublicKey = None
    EllipticCurvePrivateKey = EllipticCurvePublicKey = ECDSA = None
    SECP256R1 = SECP384R1 = SECP521R1 = None
    Ed25519PrivateKey = Ed25519PublicKey = InvalidSignature = None
