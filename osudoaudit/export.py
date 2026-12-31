

from __future__ import annotations
from .accepted import accepted_text
from .html_report import report_to_html
from .deps import Any, Dict, List, Path, csv, datetime, io, json, subprocess, sys
from .config import CONFIG, _APP_DIR
from .constants import __author__, __version__, __website__
from .finding_model import SEVERITIES, _SARIF_LEVEL
from .parser import cmd_label, runas_label, users_label
from .render import filter_findings
from .rules import RULES
from .ui import C, color, err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════

def report_to_txt(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("=" * 72)
    lines.append("OSudoAudit — Offline Sudoers Policy Auditor  v" + __version__)
    lines.append("Author: " + __author__ + "  |  " + __website__)
    lines.append("=" * 72)
    lines.append("Generated : " + str(report.get("generated", "")))
    lines.append("Main      : " + str(report.get("main", "")))
    if report.get("root"):
        lines.append("Root      : " + str(report.get("root")))
    lines.append("Files     : " + str(report.get("files_scanned", 0)))
    lines.append("Grade     : " + str(report.get("grade"))
                 + "   Score: " + str(report.get("score")) + "/100")
    sc = report.get("severity_counts") or {}
    lines.append("Findings  : " + ", ".join(
        s + "=" + str(sc.get(s, 0)) for s in SEVERITIES if s != "pass"))
    lines.append("")
    lines.append("-" * 72)
    lines.append("FINDINGS")
    lines.append("-" * 72)
    for f in filter_findings(report.get("findings") or [], "info"):
        lines.append("")
        lines.append("[" + f.get("severity", "").upper() + "] "
                     + f.get("id", "") + " — " + f.get("title", ""))
        lines.append("  CWE: " + f.get("cwe", "")
                     + "   ATT&CK: " + f.get("attack", ""))
        lines.append("  Category: " + f.get("category", ""))
        if f.get("evidence"):
            lines.append("  Evidence: " + f["evidence"])
        if f.get("location"):
            lines.append("  Location: " + f["location"])
        if f.get("detail"):
            lines.append("  Detail  : " + f["detail"])
        if f.get("fix"):
            lines.append("  Fix     : " + f["fix"])
    lines.append("")
    lines.append("-" * 72)
    lines.append("POLICY SUMMARY")
    lines.append("-" * 72)
    pol = report.get("policy") or {}
    lines.append("Defaults : " + str(len(pol.get("defaults") or [])))
    lines.append("Aliases  : " + str(sum(len(v) for v in (pol.get("aliases") or {}).values())))
    lines.append("Rules    : " + str(len(pol.get("rules") or [])))
    lines.append("Includes : " + str(len(pol.get("includes") or [])))
    lines.append("")
    lines.append("Sources:")
    for s in report.get("sources") or []:
        lines.append("  - " + s)
    lines.append("")
    lines.append("End of report.")
    return "\n".join(lines) + "\n" + accepted_text(report)

def report_to_md(report: Dict[str, Any]) -> str:
    lines: List[str] = [
        "# OSudoAudit Report", "",
        "- **Tool**: OSudoAudit v" + __version__,
        "- **Generated**: " + str(report.get("generated", "")),
        "- **Main**: `" + str(report.get("main", "")) + "`",
    ]
    if report.get("root"):
        lines.append("- **Root**: `" + str(report.get("root")) + "`")
    lines.append("- **Grade**: **" + str(report.get("grade"))
                 + "** (" + str(report.get("score")) + "/100)")
    sc = report.get("severity_counts") or {}
    lines.append("- **Findings**: " + ", ".join(
        "**" + s + "**=" + str(sc.get(s, 0))
        for s in SEVERITIES if s != "pass" and sc.get(s, 0)))
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    for f in filter_findings(report.get("findings") or [], "info"):
        lines.append("### " + f.get("id", "") + " — " + f.get("title", ""))
        lines.append("")
        lines.append("| Field | Value |")
        lines.append("|---|---|")
        lines.append("| Severity | " + f.get("severity", "") + " |")
        lines.append("| Category | " + f.get("category", "") + " |")
        lines.append("| CWE | " + f.get("cwe", "") + " |")
        lines.append("| ATT&CK | " + f.get("attack", "") + " |")
        lines.append("| Location | `" + (f.get("location") or "").replace("|", "\\|") + "` |")
        lines.append("")
        if f.get("evidence"):
            lines.append("**Evidence**: `" + f["evidence"].replace("`", "'") + "`")
            lines.append("")
        if f.get("detail"):
            lines.append(f["detail"]); lines.append("")
        if f.get("fix"):
            lines.append("> **Remediation**: " + f["fix"]); lines.append("")
    lines.append("## Sources"); lines.append("")
    for s in report.get("sources") or []:
        lines.append("- `" + s + "`")
    lines.append("")
    return "\n".join(lines) + accepted_text(report, "md")

def report_to_json(report: Dict[str, Any]) -> str:
    # Drop the heavy nested policy object for export, keep a summary
    export = {k: v for k, v in report.items() if k != "policy"}
    pol = report.get("policy") or {}
    export["policy_summary"] = {
        "defaults": [
            {"scope": d.get("scope"), "scope_value": d.get("scope_value"),
             "options": [o.get("raw") for o in d.get("options") or []],
             "source": d.get("source"), "line": d.get("line")}
            for d in (pol.get("defaults") or [])
        ],
        "aliases": {
            kind: {name: [m.get("raw") for m in (ad.get("members") or [])]
                   for name, ad in bucket.items()}
            for kind, bucket in (pol.get("aliases") or {}).items()
        },
        "rules": [
            {"users": users_label(r.get("users") or []),
             "hosts": [h.get("raw") for h in (r.get("hosts") or [])],
             "runas": runas_label(r.get("runas") or {}),
             "commands": [cmd_label(c) for c in (r.get("commands") or [])],
             "source": r.get("source"), "line": r.get("line"), "raw": r.get("raw")}
            for r in (pol.get("rules") or [])
        ],
        "includes": pol.get("includes") or [],
        "sources": pol.get("sources") or [],
    }
    return json.dumps(export, indent=2, default=str)

def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "severity", "category", "title", "cwe", "attack",
                "evidence", "location", "detail", "fix"])
    for f in filter_findings(report.get("findings") or [], "info"):
        w.writerow([f.get("id", ""), f.get("severity", ""), f.get("category", ""),
                    f.get("title", ""), f.get("cwe", ""), f.get("attack", ""),
                    f.get("evidence", ""), f.get("location", ""),
                    f.get("detail", ""), f.get("fix", "")])
    return buf.getvalue()

def report_to_sarif(report: Dict[str, Any]) -> str:
    rules_arr = []
    for rid, meta in sorted(RULES.items()):
        rules_arr.append({
            "id": rid,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["why"]},
            "help": {"text": meta["fix"], "markdown": meta["fix"]},
            "defaultConfiguration": {
                "level": _SARIF_LEVEL.get(meta["severity"], "note"),
            },
            "properties": {
                "tags": ["security", "sudo", meta["category"],
                         meta.get("cwe", ""), meta.get("attack", "")],
                "cwe": meta.get("cwe", ""),
                "attack": meta.get("attack", ""),
            },
        })
    results = []
    for f in filter_findings(report.get("findings") or [], "info"):
        loc = f.get("location") or report.get("main") or "sudoers"
        path, _, lns = loc.partition(":")
        try:
            ln = int(lns.split(",")[0].split(":")[0]) if lns else 1
        except ValueError:
            ln = 1
        results.append({
            "ruleId": f.get("id", ""),
            "level": _SARIF_LEVEL.get(f.get("severity", "info"), "note"),
            "message": {
                "text": (f.get("title", "") + " — " + (f.get("evidence") or ""))[:1000],
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": max(1, ln)},
                }
            }],
            "properties": {
                "cwe": f.get("cwe", ""),
                "attack": f.get("attack", ""),
                "severity": f.get("severity", ""),
            },
        })
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "OSudoAudit",
                    "version": __version__,
                    "informationUri": "https://" + __website__,
                    "rules": rules_arr,
                }
            },
            "results": results,
            "properties": {
                "grade": report.get("grade"),
                "score": report.get("score"),
                "main": report.get("main"),
            },
        }],
    }
    return json.dumps(doc, indent=2)

_FORMATTERS = {
    "txt": ("txt", report_to_txt),
    "md": ("md", report_to_md),
    "markdown": ("md", report_to_md),
    "json": ("json", report_to_json),
    "csv": ("csv", report_to_csv),
    "sarif": ("sarif.json", report_to_sarif),
    "html": ("html", report_to_html),
}

def offer_export(report: Dict[str, Any], label: str = "") -> None:
    if not report:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  SARIF 2.1.0")
    print(f"  {color('[6]', C.GREEN)}  HTML")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "osudoaudit-" + (label or "report") + "-" + ts
    mapping = {"1": "txt", "2": "md", "3": "json", "4": "csv", "5": "sarif", "6": "html"}
    key = mapping.get(fmt, "txt")
    ext, fn = _FORMATTERS[key]
    data = fn(report)
    offer_save(data, base + "." + ext, ask_first=False)

# Re-use offer_save / offer_clipboard from the template (already inlined above)
def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
