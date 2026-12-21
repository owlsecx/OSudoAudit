

from __future__ import annotations
from .deps import List, Path, shutil, tempfile, traceback
from .parser import audit_policy, load_policy
from .render import render_report
from .ui import C, color, err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SUDOERS = """\
# OSudoAudit demo sudoers — intentionally vulnerable
# Host aliases & user aliases
User_Alias  ADMINS = alice, bob
User_Alias  DEVS = carol
Cmnd_Alias  SHELLS = /bin/bash, /bin/sh
Cmnd_Alias  SERVICES = /bin/systemctl
Host_Alias  WEBSERVERS = web1, web2

# Clean Defaults (should PASS env_reset + secure_path presence)
Defaults    env_reset
Defaults    secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults    timestamp_timeout=5
Defaults    use_pty

# Dangerous Defaults
Defaults    !authenticate
Defaults    env_keep += "LD_PRELOAD PYTHONPATH"
Defaults    pwfeedback
Defaults    insults
Defaults    timestamp_timeout=120

# Includes
#includedir /etc/sudoers.d

# Broad / dangerous rules
alice ALL=(ALL) NOPASSWD: ALL
bob ALL=(ALL:ALL) SETENV: ALL
carol ALL=(root) NOPASSWD: /usr/bin/vim
dave ALL=(root) /bin/bash
%users ALL=(ALL) ALL
ADMINS ALL=(ALL) /usr/bin/docker
www-data ALL=(root) NOPASSWD: /usr/bin/find
ops ALL=(root) /usr/bin/python3 /home/ops/scripts/backup.py
editor ALL=(root) sudoedit /etc/passwd
broad ALL=(ALL) /usr/bin/cat /var/log/*
reluser ALL=(root) systemctl
# Duplicate / conflicting
alice ALL=(ALL) PASSWD: ALL
alice ALL=(ALL) NOPASSWD: ALL
"""

_DEMO_DROPIN = """\
# drop-in — more issues
Defaults:alice !env_reset
eve ALL=(ALL) NOPASSWD: /usr/bin/less, /usr/bin/nmap
# ignored because of the dot in the name? (this file itself is ok — no dot)
"""

def build_demo_tree() -> Path:
    root = Path(tempfile.mkdtemp(prefix="osudoaudit-demo-"))
    etc = root / "etc"
    d = etc / "sudoers.d"
    d.mkdir(parents=True, exist_ok=True)
    (etc / "sudoers").write_text(_DEMO_SUDOERS, encoding="utf-8")
    (d / "99-demo").write_text(_DEMO_DROPIN, encoding="utf-8")
    # A file that should be IGNORED by includedir (contains a dot)
    (d / "ignored.conf").write_text(
        "nobody ALL=(ALL) NOPASSWD: ALL\n", encoding="utf-8")
    # A world-writable "binary" target for R010 (optional — may not trigger offline)
    bin_dir = root / "usr" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    fake = bin_dir / "vim"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    try:
        fake.chmod(0o777)
    except OSError:
        pass
    return root

def expected_demo_detections() -> List[str]:
    return [
        "SUDO-R001",  # alice NOPASSWD ALL
        "SUDO-R003",  # bob SETENV ALL
        "SUDO-R005",  # vim / less / nmap / find GTFO (or R006 if NOPASSWD)
        "SUDO-R006",  # carol vim NOPASSWD / eve less NOPASSWD / find NOPASSWD
        "SUDO-R007",  # dave /bin/bash
        "SUDO-D004",  # !authenticate
        "SUDO-D005",  # env_keep LD_PRELOAD
        "SUDO-D001",  # !env_reset scoped (alice)
        "SUDO-D006",  # timestamp_timeout=120
        "SUDO-D011",  # pwfeedback
        "SUDO-C002",  # conflicting alice tags  OR C001 duplicate
        "SUDO-I004",  # ignored.conf in includedir
        "SUDO-I005",  # legacy #includedir
        "SUDO-R020",  # docker
        "SUDO-R008",  # cat /var/log/*
        "SUDO-R015",  # sudoedit /etc/passwd
        "SUDO-R012",  # (ALL) runas
        "SUDO-R024",  # %users broad group
    ]

def run_demo(verbose: bool = True) -> int:
    root = None
    try:
        if verbose:
            print_header("Demo / Self-Test")
            info("Building temporary sudoers tree ...")
        root = build_demo_tree()
        if verbose:
            ok("Demo tree → " + str(root))
        policy = load_policy(sudoers=str(root / "etc" / "sudoers"),
                             root=str(root), follow=True)
        report = audit_policy(policy)
        if verbose:
            render_report(report, min_sev="info", show_policy=True)

        found_ids = {f.get("id") for f in (report.get("findings") or [])}
        # R005 and R006 are alternatives for GTFO — accept either family presence
        required = expected_demo_detections()
        missing = []
        for rid in required:
            if rid in ("SUDO-R005", "SUDO-R006"):
                continue  # checked jointly below
            if rid == "SUDO-C002":
                if "SUDO-C002" not in found_ids and "SUDO-C001" not in found_ids:
                    missing.append(rid)
                continue
            if rid not in found_ids:
                missing.append(rid)
        if "SUDO-R005" not in found_ids and "SUDO-R006" not in found_ids:
            missing.append("SUDO-R005|SUDO-R006")

        if verbose:
            section("Self-Test Result")
            ok("Detected " + str(len(found_ids)) + " distinct rule IDs")
            if missing:
                for m in missing:
                    err("MISSING expected detection: " + m)
            else:
                ok("All expected detections present.")
            # Show which required were hit
            for rid in required:
                if rid in ("SUDO-R005", "SUDO-R006"):
                    hit = rid in found_ids
                elif rid == "SUDO-C002":
                    hit = "SUDO-C002" in found_ids or "SUDO-C001" in found_ids
                else:
                    hit = rid in found_ids
                mark = color("[✔]", C.GREEN) if hit else color("[✘]", C.RED)
                print(f"  {mark} {rid}")

        return 3 if missing else 0
    except Exception as e:
        if verbose:
            err("Demo failed: " + str(e))
            traceback.print_exc()
        return 1
    finally:
        if root is not None:
            try:
                shutil.rmtree(root, ignore_errors=True)
                if verbose:
                    info("Cleaned up " + str(root))
            except OSError:
                pass
