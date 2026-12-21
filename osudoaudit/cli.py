

from __future__ import annotations
from .deps import List, Optional, Path, argparse, os, sys
from .config import CONFIG
from .constants import __edition__, __version__
from .demo import run_demo
from .export import _FORMATTERS
from .finding_model import SEVERITIES, sev_at_least
from .interactive import _remember
from .parser import audit_policy, load_policy
from .render import render_aliases, render_defaults, render_findings, render_grade, render_gtfo_list, render_rule_catalog, render_rules
from . import ui
from .ui import info, print_header

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSudoAudit --scan
  OSudoAudit --file /etc/sudoers --scan
  OSudoAudit --root /mnt/evidence --scan
  OSudoAudit --file sudoers --root /mnt --scan
  OSudoAudit --scan --defaults --aliases --rules
  OSudoAudit --gtfo [CLASS]   |  --list-rules
  OSudoAudit --scan --min-severity high --fail-on critical
  OSudoAudit --scan --format sarif -o out.sarif
  OSudoAudit --demo           # self-test (exit 3 on miss)
  OSudoAudit --no-color --scan
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print("[+] written " + str(p) + " (" + str(p.stat().st_size) + " bytes)",
                  file=sys.stderr)
        except OSError as e:
            print("[ERROR] cannot write " + str(out) + ": " + str(e), file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OSudoAudit",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=("OSudoAudit — offline sudoers / sudo policy auditor "
                     "(Defaults, aliases, rules, GTFOBins, CWE/ATT&CK)"),
    )
    parser.add_argument("--file", "-f", metavar="SUDOERS",
                        help="path to main sudoers file (default /etc/sudoers)")
    parser.add_argument("--root", "-r", metavar="DIR",
                        help="offline collected filesystem root; remaps absolute includes")
    parser.add_argument("--scan", action="store_true",
                        help="run the full audit and print the report")
    parser.add_argument("--defaults", action="store_true",
                        help="dump parsed Defaults lines")
    parser.add_argument("--aliases", action="store_true",
                        help="dump User/Host/Runas/Cmnd aliases")
    parser.add_argument("--rules", action="store_true",
                        help="dump user specifications")
    parser.add_argument("--gtfo", metavar="CLASS", nargs="?", const="ALL",
                        help="list GTFOBins-style escape commands (optional class filter)")
    parser.add_argument("--list-rules", action="store_true",
                        help="print the audit rule catalog (SUDO-*)")
    parser.add_argument("--demo", action="store_true",
                        help="build a temp vulnerable tree, audit, verify detections")
    parser.add_argument("--min-severity", metavar="SEV",
                        choices=SEVERITIES,
                        help="only show findings at this severity or higher")
    parser.add_argument("--fail-on", metavar="SEV",
                        choices=["critical", "high", "medium", "low", "info"],
                        help="exit 2 if any finding reaches this severity (CI gate)")
    parser.add_argument("--format", choices=list(_FORMATTERS.keys()),
                        help="export format (txt|md|json|csv|sarif)")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write report to FILE")
    parser.add_argument("--no-includes", action="store_true",
                        help="do not follow #include / #includedir")
    parser.add_argument("--max-depth", type=int, default=None,
                        help="maximum include recursion depth (default 8)")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colours")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="suppress non-finding chatter")
    parser.add_argument("--version", action="version",
                        version="OSudoAudit " + __version__ + " — " + __edition__)
    args = parser.parse_args(argv)

    if args.no_color:
        ui._NO_COLOR = True
        os.environ["NO_COLOR"] = "1"

    if args.min_severity:
        CONFIG["min_severity"] = args.min_severity
    if args.fail_on:
        CONFIG["fail_on"] = args.fail_on
    if args.no_includes:
        CONFIG["follow_includes"] = False
    if args.max_depth is not None:
        CONFIG["max_include_depth"] = max(0, min(32, args.max_depth))

    # ── standalone info commands (no policy needed) ──
    if args.list_rules:
        render_rule_catalog()
        return 0

    if args.gtfo is not None:
        klass = "" if args.gtfo == "ALL" else args.gtfo.lower()
        render_gtfo_list(klass)
        return 0

    if args.demo:
        return run_demo(verbose=not args.quiet)

    need_policy = args.scan or args.defaults or args.aliases or args.rules or args.format or args.output
    if not need_policy:
        # no action flags → help (unless we were meant to enter menu; CLI path only)
        parser.print_help()
        return 0

    sudoers = args.file
    root = args.root
    if not sudoers and not root:
        sudoers = CONFIG.get("sudoers_path") or "/etc/sudoers"

    try:
        policy = load_policy(
            sudoers=sudoers, root=root,
            follow=bool(CONFIG.get("follow_includes", True)),
            max_depth=int(CONFIG.get("max_include_depth", 8)),
        )
    except Exception as e:
        print("[ERROR] failed to load policy: " + str(e), file=sys.stderr)
        return 1

    report = audit_policy(policy)
    _remember(report)

    min_sev = CONFIG.get("min_severity", "info")

    # Structured export takes precedence for -o / --format
    if args.format or args.output:
        fmt = args.format or "txt"
        if fmt not in _FORMATTERS:
            print("[ERROR] unknown format " + fmt, file=sys.stderr)
            return 1
        _ext, fn = _FORMATTERS[fmt]
        rc = _emit(fn(report), args.output)
    else:
        rc = 0
        if not args.quiet:
            print_header("OSudoAudit")
            info("Main : " + str(report.get("main")))
            if report.get("root"):
                info("Root : " + str(report.get("root")))
            render_grade(report)
        if args.defaults:
            render_defaults(policy)
        if args.aliases:
            render_aliases(policy)
        if args.rules:
            render_rules(policy)
        if args.scan or not (args.defaults or args.aliases or args.rules):
            render_findings(report, min_sev=min_sev)

    # CI gate
    fail_on = CONFIG.get("fail_on") or args.fail_on
    if fail_on:
        hits = [f for f in (report.get("findings") or [])
                if sev_at_least(f.get("severity", "info"), fail_on)]
        if hits:
            print("[FAIL] " + str(len(hits)) + " finding(s) at severity >= "
                  + fail_on, file=sys.stderr)
            return 2
    return rc
