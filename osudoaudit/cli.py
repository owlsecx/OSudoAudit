

from __future__ import annotations
from .recognise import why_unknown
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import accepted_text
from .accepted import apply_accepted
from .accepted import load_accepted
from .ui import _strip_ansi
import io
import contextlib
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
  OSudoAudit --scan -o report.html --accept accepted.json
  OSudoAudit --scan --baseline old.json    what is new, what was resolved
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
                        help="run the full audit and print the report (default with --file or --root)")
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
                        help="export format (txt|md|json|csv|sarif|html)")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write report to FILE")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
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

    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = args.format or (by_name if by_name in _FORMATTERS else "txt")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)

    # ── standalone info commands (no policy needed) ──
    if args.list_rules:
        render_rule_catalog()
        return 0

    if args.gtfo is not None:
        klass = "" if args.gtfo == "ALL" else args.gtfo.lower()
        render_gtfo_list(klass)
        return 0

    if args.demo:
        if not args.output:
            return run_demo(verbose=not args.quiet)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(verbose=not args.quiet)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc

    need_policy = args.accept or args.baseline or args.file or args.root or args.scan or args.defaults or args.aliases or args.rules or args.format or args.output
    if not need_policy:
        # no action flags → help (unless we were meant to enter menu; CLI path only)
        parser.print_help()
        return 0

    sudoers = args.file
    root = args.root
    if not sudoers and not root:
        sudoers = CONFIG.get("sudoers_path") or "/etc/sudoers"

    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    try:
        policy = load_policy(
            sudoers=sudoers, root=root,
            follow=bool(CONFIG.get("follow_includes", True)),
            max_depth=int(CONFIG.get("max_include_depth", 8)),
        )
    except Exception as e:
        print("[ERROR] failed to load policy: " + str(e), file=sys.stderr)
        return 1

    why = why_unknown(policy["main"])
    if why:
        print("[ERROR] not graded: " + policy["main"] + " (" + why + ")", file=sys.stderr)
        return 1
    report = audit_policy(policy)
    if accepted:
        report = apply_accepted(report, accepted)
    _remember(report)
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), report)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)

    min_sev = CONFIG.get("min_severity", "info")

    # Structured export takes precedence for -o / --format
    if args.format or args.output:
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
            print(accepted_text(report), end="")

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
