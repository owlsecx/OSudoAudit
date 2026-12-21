#!/usr/bin/env python3
# ============================================================
#            OSudoAudit — Offline Sudoers Policy Auditor
#    Parse | Defaults | Aliases | Runas | Tags | GTFOBins
#     Includes | Conflicts | CWE / ATT&CK | SARIF | CI Gate
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Tolerant offline sudoers parser (Defaults, aliases,
#          tags, digests, includes, continuations, quotes)
#   [NEW]  Collected-tree mode (--root) with absolute remap
#   [NEW]  60+ checks → CWE + MITRE ATT&CK T1548.003
#   [NEW]  GTFOBins-style escape knowledge base (150+)
#   [NEW]  Duplicate/conflict detection, risk grade, CI gate
#   [NEW]  Export TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  --demo self-test; strictly read-only
# ============================================================
#
# License: GPL-3.0 (c) 2026 khaled.s.haddad — see owlsec.org

from .entry_point import main
