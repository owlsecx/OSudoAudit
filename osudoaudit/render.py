

from __future__ import annotations
from .accepted import accepted_text
from .deps import Any, Dict, List, Optional
from .finding_model import SEVERITIES, sev_at_least, sev_label
from .knowledge import GTFO, _GTFO_CLASS_NAMES
from .parser import cmd_label, grade_color, runas_label, users_label
from .rules import CATEGORY_NAMES, RULES
from .ui import C, color, hint, info, ok, print_header, section, table, wrap_print

# ═══════════════════════════════════════════════════════════════
# REPORT RENDERING
# ═══════════════════════════════════════════════════════════════

def filter_findings(findings: List[Dict[str, str]], min_sev: str = "info",
                    categories: Optional[List[str]] = None,
                    rule_ids: Optional[List[str]] = None) -> List[Dict[str, str]]:
    out = []
    for f in findings:
        if not sev_at_least(f.get("severity", "info"), min_sev):
            continue
        if categories and f.get("category") not in categories:
            continue
        if rule_ids and f.get("id") not in rule_ids:
            continue
        out.append(f)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    out.sort(key=lambda x: (order.get(x.get("severity", "info"), 99),
                            x.get("id", ""), x.get("location", "")))
    return out

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * score / 100.0))
    bar = "█" * filled + "░" * (width - filled)
    return color(bar, C.CYAN)

def render_grade(report: Dict[str, Any]) -> None:
    section("Risk Score")
    g = report.get("grade", "?")
    sc = report.get("score", 0)
    print(f"  │ Grade  {grade_color(g)}    Score {color(str(sc), C.BOLD)}/100  {score_bar(sc)}")
    scounts = report.get("severity_counts") or {}
    parts = []
    for s in SEVERITIES:
        if s == "pass":
            continue
        n = scounts.get(s, 0)
        if n:
            parts.append(sev_label(s) + " " + color(str(n), C.WHITE))
    if parts:
        print("  │ " + "   ".join(parts))
    counts = report.get("counts") or {}
    print(f"  │ Files {color(str(report.get('files_scanned', 0)), C.CYAN)}   "
          f"Rules {color(str(counts.get('rules', 0)), C.CYAN)}   "
          f"Defaults {color(str(counts.get('defaults', 0)), C.CYAN)}   "
          f"Aliases {color(str(counts.get('aliases', 0)), C.CYAN)}")

def render_findings(report: Dict[str, Any], min_sev: str = "info",
                    categories: Optional[List[str]] = None,
                    show_detail: bool = True) -> None:
    findings = filter_findings(report.get("findings") or [], min_sev, categories)
    section("Findings  (" + str(len(findings)) + ")")
    if not findings:
        ok("No findings at this severity threshold.")
        return
    for f in findings:
        print(f"  {sev_label(f.get('severity', 'info'))} "
              f"{color(f.get('id', ''), C.CYAN)}  "
              f"{color(f.get('title', ''), C.WHITE)}")
        cat = CATEGORY_NAMES.get(f.get("category", ""), f.get("category", ""))
        meta = "category=" + cat
        if f.get("cwe"):
            meta += "  " + f["cwe"]
        if f.get("attack"):
            meta += "  ATT&CK " + f["attack"]
        print(f"      {color(meta, C.DIM)}")
        if f.get("evidence"):
            wrap_print("evidence: " + f["evidence"], indent=6, clr=C.ORANGE)
        if f.get("location"):
            wrap_print("at: " + f["location"], indent=6, clr=C.DIM)
        if show_detail and f.get("detail"):
            wrap_print(f["detail"], indent=6, clr=C.DIM)
        if show_detail and f.get("fix"):
            wrap_print("fix: " + f["fix"], indent=6, clr=C.GREEN)

def render_defaults(policy: Dict[str, Any]) -> None:
    section("Defaults (" + str(len(policy.get('defaults') or [])) + ")")
    rows = []
    for d in policy.get("defaults") or []:
        scope = d.get("scope", "global")
        sval = d.get("scope_value") or ""
        scope_s = scope if scope == "global" else scope + ":" + sval
        for opt in d.get("options") or []:
            name = opt.get("name", "")
            if opt.get("negated"):
                val = "!" + name
            elif opt.get("op") in ("assign", "append", "remove"):
                op = {"assign": "=", "append": "+=", "remove": "-="}.get(opt["op"], "=")
                val = name + op + str(opt.get("value"))
            else:
                val = name
            rows.append([scope_s, val[:60],
                         (d.get("source") or "").rsplit("/", 1)[-1]
                         + ":" + str(d.get("line"))])
    if not rows:
        info("No Defaults lines found.")
        return
    table(["SCOPE", "OPTION", "WHERE"], rows, max_col=56)

def render_aliases(policy: Dict[str, Any]) -> None:
    section("Aliases")
    any_alias = False
    for kind in ("User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias"):
        bucket = (policy.get("aliases") or {}).get(kind) or {}
        if not bucket:
            continue
        any_alias = True
        print(f"  {color(kind, C.CYAN + C.BOLD)}")
        for name, ad in bucket.items():
            members = []
            for m in ad.get("members") or []:
                pref = "!" if m.get("negated") else ""
                members.append(pref + (m.get("raw") or m.get("name") or "?"))
            loc = (ad.get("source") or "").rsplit("/", 1)[-1] + ":" + str(ad.get("line"))
            print(f"    {color(name, C.WHITE):<24} = {color(', '.join(members), C.DIM)}")
            print(f"      {color(loc, C.DIM)}")
    if not any_alias:
        info("No aliases defined.")

def render_rules(policy: Dict[str, Any], limit: int = 0) -> None:
    rules = policy.get("rules") or []
    section("User Specifications (" + str(len(rules)) + ")")
    if not rules:
        info("No user specifications found.")
        return
    rows = []
    for i, rule in enumerate(rules):
        if limit and i >= limit:
            break
        users = users_label(rule.get("users") or [])
        hosts = ",".join(h.get("raw", "") for h in (rule.get("hosts") or []))
        runas = runas_label(rule.get("runas") or {})
        cmds = ", ".join(cmd_label(c) for c in (rule.get("commands") or [])[:4])
        if len(rule.get("commands") or []) > 4:
            cmds += ", …"
        loc = (rule.get("source") or "").rsplit("/", 1)[-1] + ":" + str(rule.get("line"))
        rows.append([users[:28], hosts[:16], runas[:18], cmds[:48], loc[:24]])
    table(["USERS", "HOSTS", "RUNAS", "COMMANDS", "WHERE"], rows, max_col=48)

def render_gtfo_list(filter_class: str = "") -> None:
    section("GTFOBins-style Escape Knowledge Base (" + str(len(GTFO)) + ")")
    rows = []
    for name in sorted(GTFO.keys()):
        klass, tech = GTFO[name]
        if filter_class and klass != filter_class:
            continue
        rows.append([name, _GTFO_CLASS_NAMES.get(klass, klass), tech[:60]])
    table(["COMMAND", "CLASS", "TECHNIQUE"], rows, max_col=60)
    print()
    hint("Classes: " + ", ".join(sorted(_GTFO_CLASS_NAMES)))

def render_rule_catalog() -> None:
    section("Audit Rule Catalog (" + str(len(RULES)) + ")")
    rows = []
    for rid in sorted(RULES.keys()):
        r = RULES[rid]
        rows.append([rid, r["severity"].upper(), r["category"],
                     r["cwe"], r["attack"], r["title"][:42]])
    table(["ID", "SEV", "CAT", "CWE", "ATT&CK", "TITLE"], rows, max_col=42)

def render_report(report: Dict[str, Any], min_sev: str = "info",
                  show_policy: bool = False) -> None:
    print_header("OSudoAudit Report")
    info("Main    : " + str(report.get("main", "")))
    if report.get("root"):
        info("Root    : " + str(report.get("root")))
    info("When    : " + str(report.get("generated", "")))
    info("Sources : " + str(report.get("files_scanned", 0)) + " file(s)")
    render_grade(report)
    if show_policy:
        pol = report.get("policy") or {}
        render_defaults(pol)
        render_aliases(pol)
        render_rules(pol)
    render_findings(report, min_sev=min_sev)
    print(accepted_text(report), end="")
