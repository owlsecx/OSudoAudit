<h1 align="center">🦉 OSudoAudit</h1>

<p align="center"><b>Offline Sudoers Policy Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSudoAudit/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSudoAudit is an offline, strictly read-only sudoers policy auditor that parses Defaults, aliases, Runas specs, tags, digests and includes with full continuation and quoting support. It runs 60+ checks mapped to CWE and MITRE ATT&CK T1548.003, backed by a GTFOBins-style escape knowledge base of 150+ binaries, and detects duplicate or conflicting rules. It produces a risk grade and exports HTML, TXT, Markdown, JSON, CSV or SARIF for CI gating.

---

## ✨ Features

- Tolerant offline sudoers parser (Defaults, aliases, tags, digests, includes, continuations, quotes)
- Collected-tree mode (--root) with absolute path remapping for forensic images
- 60+ checks mapped to CWE and MITRE ATT&CK T1548.003
- GTFOBins-style privilege-escalation knowledge base covering 150+ binaries
- Duplicate / conflict detection with risk grade and CI gate (--fail-on)
- Export to HTML, TXT, Markdown, JSON, CSV and SARIF 2.1.0 plus a --demo self-test
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any sudoers setting is refused instead of graded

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
OSudoAudit --root ./image -o report.html            # the file name decides the format
OSudoAudit --root ./image --accept accepted.json    # known exceptions, see below
OSudoAudit --root ./image --baseline old.json       # new and resolved findings
OSudoAudit --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is no sudoers policy, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "SUDO-R012", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`osudoaudit/`): `cli`, `config`, `constants`, `demo`, `deps`, `entry_point`, `export`, `finding_model`, `interactive`, `knowledge`, `menu`, `parser`, `render`, `rules`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `recognise`, `view`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSudoAudit/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
