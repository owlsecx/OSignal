

from .deps import Dict, ECDSA, Ed25519PrivateKey, Ed25519PublicKey, EllipticCurvePrivateKey, EllipticCurvePublicKey, InvalidSignature, Optional, RSAPrivateKey, RSAPublicKey, SECP256R1, SECP384R1, SECP521R1, Tuple, default_backend, ec, hashes, hashlib, padding, rsa, serialization

# ═══════════════════════════════════════════════════════════════
#  CRYPTO ENGINE
# ═══════════════════════════════════════════════════════════════

class SignalEngine:

    # ── Key Generation ────────────────────────────────────────
    @staticmethod
    def gen_key(key_type: str):
        if key_type == "RSA-2048":
            return rsa.generate_private_key(
                public_exponent=65537, key_size=2048,
                backend=default_backend())
        if key_type == "RSA-4096":
            return rsa.generate_private_key(
                public_exponent=65537, key_size=4096,
                backend=default_backend())
        if key_type == "ECDSA P-256":
            return ec.generate_private_key(SECP256R1(), default_backend())
        if key_type == "ECDSA P-384":
            return ec.generate_private_key(SECP384R1(), default_backend())
        if key_type == "ECDSA P-521":
            return ec.generate_private_key(SECP521R1(), default_backend())
        if key_type == "Ed25519":
            return Ed25519PrivateKey.generate()
        raise ValueError(f"Unknown key type: {key_type}")

    # ── PEM Serialization ─────────────────────────────────────
    @staticmethod
    def priv_to_pem(key, password: Optional[str] = None) -> str:
        enc = (serialization.BestAvailableEncryption(password.encode())
               if password else serialization.NoEncryption())
        return key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=enc).decode()

    @staticmethod
    def pub_to_pem(key) -> str:
        return key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    @staticmethod
    def pem_to_priv(pem: str, password: Optional[str] = None):
        pw = password.encode() if password else None
        return serialization.load_pem_private_key(
            pem.encode(), password=pw, backend=default_backend())

    @staticmethod
    def pem_to_pub(pem: str):
        return serialization.load_pem_public_key(
            pem.encode(), backend=default_backend())

    # ── Fingerprint ───────────────────────────────────────────
    @staticmethod
    def fingerprint(pub_key, algo: str = "SHA-256") -> str:
        der = pub_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo)
        if algo == "SHA-256":
            h = hashlib.sha256(der).digest()
        else:
            h = hashlib.md5(der).digest()
        return ":".join(f"{b:02X}" for b in h)

    # ── Key Info ──────────────────────────────────────────────
    @staticmethod
    def key_info(priv_key) -> Dict:
        pub = priv_key.public_key()
        info: Dict = {}
        if isinstance(priv_key, RSAPrivateKey):
            info["type"]     = "RSA"
            info["key_size"] = priv_key.key_size
            pub_n = pub.public_numbers()
            info["modulus_hex"] = f"{pub_n.n:x}"[:32] + "…"
            info["exponent"]    = pub_n.e
        elif isinstance(priv_key, EllipticCurvePrivateKey):
            info["type"]   = "ECDSA"
            info["curve"]  = priv_key.curve.name
            info["key_size"] = priv_key.key_size
        elif isinstance(priv_key, Ed25519PrivateKey):
            info["type"]     = "Ed25519"
            info["key_size"] = 256
        info["fingerprint_sha256"] = SignalEngine.fingerprint(pub, "SHA-256")
        info["fingerprint_md5"]    = SignalEngine.fingerprint(pub, "MD5")
        info["pub_pem_preview"]    = SignalEngine.pub_to_pem(pub)[:64] + "…"
        return info

    # ── Hash helper ───────────────────────────────────────────
    @staticmethod
    def _hash_algo(name: str):
        return {"SHA-256": hashes.SHA256(),
                "SHA-384": hashes.SHA384(),
                "SHA-512": hashes.SHA512()}[name]

    # ── Sign ──────────────────────────────────────────────────
    @staticmethod
    def sign_data(data: bytes, priv_key,
                  hash_algo: str = "SHA-256") -> Tuple[bytes, str]:
        h = SignalEngine._hash_algo(hash_algo)
        if isinstance(priv_key, RSAPrivateKey):
            sig = priv_key.sign(data, padding.PSS(
                mgf=padding.MGF1(h),
                salt_length=padding.PSS.MAX_LENGTH), h)
            method = f"RSA-PSS + {hash_algo}"
        elif isinstance(priv_key, EllipticCurvePrivateKey):
            sig = priv_key.sign(data, ECDSA(h))
            method = f"ECDSA + {hash_algo}"
        elif isinstance(priv_key, Ed25519PrivateKey):
            sig = priv_key.sign(data)
            method = "Ed25519 (no hash param)"
        else:
            raise ValueError("Unsupported key type for signing")
        return sig, method

    # ── Verify ────────────────────────────────────────────────
    @staticmethod
    def verify_data(data: bytes, sig: bytes,
                    pub_key, hash_algo: str = "SHA-256") -> bool:
        h = SignalEngine._hash_algo(hash_algo)
        try:
            if isinstance(pub_key, RSAPublicKey):
                pub_key.verify(sig, data, padding.PSS(
                    mgf=padding.MGF1(h),
                    salt_length=padding.PSS.MAX_LENGTH), h)
            elif isinstance(pub_key, EllipticCurvePublicKey):
                pub_key.verify(sig, data, ECDSA(h))
            elif isinstance(pub_key, Ed25519PublicKey):
                pub_key.verify(sig, data)
            else:
                return False
            return True
        except InvalidSignature:
            return False
        except Exception:
            return False
