<h1 align="center">🦉 OSudoAudit</h1>

<p align="center"><b>Offline Sudoers Policy Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSudoAudit is an offline, strictly read-only sudoers policy auditor that parses Defaults, aliases, Runas specs, tags, digests and includes with full continuation and quoting support. It runs 60+ checks mapped to CWE and MITRE ATT&CK T1548.003, backed by a GTFOBins-style escape knowledge base of 150+ binaries, and detects duplicate or conflicting rules. It produces a risk grade and exports TXT, Markdown, JSON, CSV or SARIF for CI gating.

---

## ✨ Features

- Tolerant offline sudoers parser (Defaults, aliases, tags, digests, includes, continuations, quotes)
- Collected-tree mode (--root) with absolute path remapping for forensic images
- 60+ checks mapped to CWE and MITRE ATT&CK T1548.003
- GTFOBins-style privilege-escalation knowledge base covering 150+ binaries
- Duplicate / conflict detection with risk grade and CI gate (--fail-on)
- Export to TXT, Markdown, JSON, CSV and SARIF 2.1.0 plus a --demo self-test

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSudoAudit.git
cd OSudoAudit
pip install .          # installs the `OSudoAudit` command
# or run it without installing:
python3 -m osudoaudit
```

## 🚀 Usage

```bash
OSudoAudit                                  # interactive menu
OSudoAudit --file /etc/sudoers --format sarif -o sudo.sarif
OSudoAudit --scan --gtfo ALL
OSudoAudit --root /mnt/image --fail-on high
OSudoAudit --demo
OSudoAudit --help

# without installing:
python3 -m osudoaudit --help
```

## 🗂️ Project layout

A Python package (`osudoaudit/`): `cli`, `config`, `constants`, `demo`, `deps`, `entry_point`, `export`, `finding_model`, `interactive`, `knowledge`, `menu`, `parser`, `render`, `rules`, `ui`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
