

from __future__ import annotations
from .interactive import module_compare
from .deps import sys, time
from .constants import __website__
from .interactive import module_about, module_aliases, module_catalog, module_defaults, module_demo, module_findings, module_gtfo, module_rules, module_scan, module_settings
from .ui import C, _NO_COLOR, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",         "parse + every check + grade"),
    ("2",  C.GREEN,   "Defaults View",      "inspect Defaults lines & findings"),
    ("3",  C.CYAN,    "Aliases View",       "User / Host / Runas / Cmnd aliases"),
    ("4",  C.CYAN,    "Rules Dump",         "list user specifications"),
    ("5",  C.CYAN,    "Findings Browser",   "filter / export last report"),
    ("6",  C.MAGENTA, "GTFOBins Reference", "shell-escape capable commands"),
    ("7",  C.MAGENTA, "Rule Catalog",       "all SUDO-* checks with CWE/ATT&CK"),
    ("8",  C.MAGENTA, "Demo / Self-Test",   "generate + audit a temp tree"),
    ("C",  C.CYAN,    "Compare Reports",    "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",           "paths, severity, save dir ..."),
    ("A",  C.YELLOW,  "About",              "version & methodology"),
    ("X",  C.RED,     "Exit",               ""),
]

_DISPATCH = {
    "1": module_scan,
    "2": module_defaults,
    "3": module_aliases,
    "4": module_rules,
    "5": module_findings,
    "6": module_gtfo,
    "7": module_catalog,
    "8": module_demo,
    "C": module_compare,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear()
        banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color("─ " + desc, C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}"
                  f"{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print()
            return
        if choice == "X":
            print(color("\n  [✔] Goodbye! — " + __website__ + "\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                return
        else:
            err("Unknown option '" + choice + "'.")
            time.sleep(1)
