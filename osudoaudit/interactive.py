

from __future__ import annotations
from .export import offer_save
from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .accepted import load_accepted
from .accepted import apply_accepted
from .deps import Any, Dict, List, Optional, Path, Tuple, cf, sys, time
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __edition__, __license__, __version__, __website__
from .demo import run_demo
from .export import offer_export
from .finding_model import sev_label
from .knowledge import GTFO, _GTFO_CLASS_NAMES
from .parser import audit_policy, load_policy
from .render import render_aliases, render_defaults, render_findings, render_gtfo_list, render_report, render_rule_catalog, render_rules
from .rules import CATEGORY_NAMES, RULES
from .ui import C, _NO_COLOR, ask, color, confirm, err, hint, info, ok, print_header, section, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None, "policy": None}

def _remember(report: Dict[str, Any]) -> None:
    _LAST["report"] = report
    _LAST["policy"] = report.get("policy")

def _ask_target() -> Tuple[Optional[str], Optional[str]]:
    print(f"  {color('[1]', C.GREEN)}  Local /etc/sudoers (live host)")
    print(f"  {color('[2]', C.GREEN)}  Specific sudoers file")
    print(f"  {color('[3]', C.GREEN)}  Collected filesystem tree (--root)")
    print(f"  {color('[4]', C.GREEN)}  File + root (remap absolute includes)")
    ch = ask("Choose", "1")
    if ch == "1":
        return "/etc/sudoers", None
    if ch == "2":
        p = ask("Path to sudoers file", CONFIG.get("sudoers_path", "/etc/sudoers"))
        return (p or None), None
    if ch == "3":
        r = ask("Path to collected root directory")
        return None, (r or None)
    if ch == "4":
        p = ask("Path to sudoers file")
        r = ask("Path to collected root directory")
        return (p or None), (r or None)
    err("Invalid choice.")
    return None, None

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return rep


def _run_audit(sudoers: Optional[str], root: Optional[str]) -> Optional[Dict[str, Any]]:
    info("Loading policy (read-only) ...")
    t0 = time.time()
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    result: Dict[str, Any] = {}
    error: List[BaseException] = []

    def work() -> None:
        try:
            pol = load_policy(
                sudoers=sudoers, root=root,
                follow=bool(CONFIG.get("follow_includes", True)),
                max_depth=int(CONFIG.get("max_include_depth", 8)),
            )
            result["report"] = audit_policy(pol)
        except BaseException as e:
            error.append(e)

    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(work)
        i = 0
        while not fut.done():
            if not _NO_COLOR:
                sys.stdout.write(
                    "\r  " + color(frames[i % len(frames)], C.CYAN) + " "
                    + color("parsing… " + f"{time.time()-t0:4.1f}s", C.DIM)
                )
                sys.stdout.flush()
            i += 1
            time.sleep(0.08)
        if not _NO_COLOR:
            sys.stdout.write("\r" + " " * 42 + "\r")
        fut.result()
    if error:
        err(str(error[0]))
        return None
    rep = result.get("report")
    why = why_unknown(rep["main"]) if rep else ""
    if why:
        err("Not graded: " + why)
        return None
    if rep:
        rep = _without_accepted(rep)
        ok("Audited in " + f"{time.time()-t0:.2f}s — grade "
           + str(rep.get("grade")) + " (" + str(rep.get("score")) + "/100)")
        _remember(rep)
    return rep

def module_scan() -> None:
    print_header("Full Policy Audit")
    sudoers, root = _ask_target()
    if not sudoers and not root:
        return
    if sudoers is None and root is None:
        return
    rep = _run_audit(sudoers, root)
    if not rep:
        return
    render_report(rep, min_sev=CONFIG.get("min_severity", "info"), show_policy=False)
    offer_export(rep)

def module_defaults() -> None:
    print_header("Defaults Inspector")
    pol = _LAST.get("policy")
    if not pol or not confirm("Use last loaded policy?", True):
        sudoers, root = _ask_target()
        if not sudoers and not root:
            return
        rep = _run_audit(sudoers, root)
        if not rep:
            return
        pol = rep.get("policy")
        render_findings(rep, categories=["defaults"])
    render_defaults(pol or {})

def module_aliases() -> None:
    print_header("Alias Inspector")
    pol = _LAST.get("policy")
    if not pol or not confirm("Use last loaded policy?", True):
        sudoers, root = _ask_target()
        if not sudoers and not root:
            return
        rep = _run_audit(sudoers, root)
        if not rep:
            return
        pol = rep.get("policy")
        render_findings(rep, categories=["aliases"])
    render_aliases(pol or {})

def module_rules() -> None:
    print_header("User Specification Dump")
    pol = _LAST.get("policy")
    if not pol or not confirm("Use last loaded policy?", True):
        sudoers, root = _ask_target()
        if not sudoers and not root:
            return
        rep = _run_audit(sudoers, root)
        if not rep:
            return
        pol = rep.get("policy")
    render_rules(pol or {})
    if _LAST.get("report"):
        render_findings(_LAST["report"], categories=["rules", "gtfo", "conflicts"])

def module_gtfo() -> None:
    print_header("GTFOBins Escape Reference")
    print(f"  {color('[1]', C.GREEN)}  List all")
    print(f"  {color('[2]', C.GREEN)}  Filter by class")
    print(f"  {color('[3]', C.GREEN)}  Look up a command")
    ch = ask("Choose", "1")
    if ch == "2":
        print()
        for k, n in sorted(_GTFO_CLASS_NAMES.items()):
            print(f"    {color(k, C.CYAN):<12} {n}")
        klass = ask("Class").strip().lower()
        render_gtfo_list(klass)
    elif ch == "3":
        name = ask("Command basename").strip().lower()
        if name in GTFO:
            klass, tech = GTFO[name]
            ok(name + " — " + _GTFO_CLASS_NAMES.get(klass, klass))
            wrap_print(tech, indent=6, clr=C.ORANGE)
        else:
            warn("'" + name + "' is not in the escape knowledge base.")
            hint("That does NOT mean it is safe — only that no well-known "
                 "escape is catalogued here.")
    else:
        render_gtfo_list()

def module_findings() -> None:
    print_header("Findings Browser")
    rep = _LAST.get("report")
    if not rep:
        warn("No report in memory — running a new scan.")
        module_scan()
        return
    print(f"  {color('[1]', C.GREEN)}  All findings")
    print(f"  {color('[2]', C.GREEN)}  Critical + High only")
    print(f"  {color('[3]', C.GREEN)}  Export")
    ch = ask("Choose", "1")
    if ch == "2":
        render_findings(rep, min_sev="high")
    elif ch == "3":
        offer_export(rep)
    else:
        render_findings(rep, min_sev=CONFIG.get("min_severity", "info"))

def module_demo() -> None:
    rc = run_demo(verbose=True)
    if rc == 0:
        ok("Self-test PASSED.")
    elif rc == 3:
        err("Self-test FAILED — expected detections missing (exit 3).")
    else:
        err("Self-test errored.")

def module_catalog() -> None:
    print_header("Audit Rule Catalog")
    render_rule_catalog()
    rid = ask("Show details for rule ID (empty to skip)")
    if rid and rid.upper() in RULES:
        r = RULES[rid.upper()]
        section(r["id"] + " — " + r["title"])
        print(f"  │ Severity : {sev_label(r['severity'])}")
        print(f"  │ CWE/ATT&CK: {r['cwe']}  {r['attack']}")
        wrap_print(r["why"], indent=6)
        wrap_print("fix: " + r["fix"], indent=6, clr=C.GREEN)
    elif rid:
        err("Unknown rule ID.")


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OSudoAudit; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "osudoaudit-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} "
                  f"{color(str(CONFIG[k])[:50], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear()
            CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG)
            ok("Defaults restored.")
            continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice.")
            continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask("New value for " + k, str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                elif isinstance(cur, int):
                    nv = int(v)
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err("Invalid value: " + str(e))
                continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok("Save dir → " + str(Path(CONFIG[k]).expanduser().resolve()))
                except OSError as e:
                    err("Cannot create directory: " + str(e))
        if save_config(CONFIG):
            ok(k + " = " + str(CONFIG[k]))

def module_about() -> None:
    print_header("About OSudoAudit")
    print()
    info("Version : " + __version__ + " — " + __edition__)
    info("Author  : " + __author__)
    info("Website : " + __website__)
    info("License : " + __license__)
    info("Config  : " + str(_CONFIG_FILE))
    print()
    section("What it does")
    wrap_print(
        "OSudoAudit is an offline sudoers / sudo policy auditor. It hand-parses "
        "sudoers grammar, flags dangerous patterns (NOPASSWD ALL, SETENV, GTFOBins, "
        "!authenticate, writable targets, conflicts), and maps findings to CWE + "
        "MITRE ATT&CK T1548.003. It never modifies policy.",
        indent=4, clr=C.WHITE)
    print()
    section("Rule categories")
    for k, n in CATEGORY_NAMES.items():
        nrules = sum(1 for r in RULES.values() if r["category"] == k)
        print(f"  │ {color(k, C.CYAN):<12} {n:<28} {color(str(nrules)+' rules', C.DIM)}")
    print()
    hint("Read-only. Prefer auditing a collected copy (--root) over the live host.")
    hint("ATT&CK technique: T1548.003 Abuse Elevation Control Mechanism: Sudo.")
