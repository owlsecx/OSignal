<h1 align="center">🦉 OSignal</h1>

<p align="center"><b>Digital Signature Suite</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCipher-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCipher"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSignal/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSignal is a digital-signature suite for RSA and ECDSA key management, signing, verification and certificate inspection. It generates RSA-2048/4096, ECDSA P-256/384/521 and Ed25519 key pairs, signs text and files with PSS and SHA-256/384/512, and verifies signatures with full key and fingerprint inspection. It ships as a themed desktop application built on the cryptography library.

---

## ✨ Features

- RSA-2048/4096, ECDSA P-256/P-384/P-521 and Ed25519 key-pair generation
- Sign text and files using RSA-PSS with SHA-256/384/512
- Verify signatures for both text and files, with clear valid/invalid results
- PEM key import/export plus a key inspector (type, size, fingerprint)
- Signature hex viewer, SHA-256/MD5 fingerprints and a session signature history log
- Export signed bundles as JSON, all in a dark OWLSec theme
- **Scriptable CLI** — `--gen-key TYPE`, `--sign --key PEM --in FILE` and
  `--verify --pub PEM --in FILE --sig FILE` run the whole workflow without the GUI

---

## ⚙️ Requirements

- **Linux** with a desktop session (GUI); `--self-test` needs no display
- **Python 3.8+** with `tkinter` (on some distributions install the `python3-tk` package) and the `cryptography` package

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSignal.git
cd OSignal
pip install .          # installs the `OSignal` command
# or run it without installing:
python3 -m osignal
```

## 🚀 Usage

```bash
OSignal                      # launch the GUI
OSignal --self-test          # offline crypto round-trip self-test
OSignal --help

# without installing:
python3 -m osignal --help
```

## 🗂️ Project layout

A Python package (`osignal/`): `constants`, `deps`, `engine`, `entry_point`, `gui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSignal/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
