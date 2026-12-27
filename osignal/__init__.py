#!/usr/bin/env python3
# ============================================================
#  Tool      : OSignal — Digital Signature Suite
#  Category  : OCipher / Cryptography
#  Purpose   : RSA & ECDSA digital signatures, key management,
#              certificate inspection, and signature audit
#  Developer : khaled.s.haddad
#  Website   : owlsec.org
#  Version   : 2.0.0
#  Year      : 2026
# ============================================================
#
#  Features  : RSA-2048 / RSA-4096 key pair generation
#              ECDSA P-256 / P-384 / P-521 key generation
#              Ed25519 key generation
#              Sign text / files (PSS + SHA-256/384/512)
#              Verify signatures (text & file)
#              PEM key export / import
#              Key inspector (type / size / fingerprint)
#              Signature hex viewer
#              Key fingerprint (SHA-256 / MD5)
#              Signature history log
#              Export signed bundle (JSON)
#              Full OWLSec dark theme
#
#  Requires  : pip install cryptography
#
# ============================================================

from .entry_point import main
