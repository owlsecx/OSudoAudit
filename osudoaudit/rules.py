

from __future__ import annotations
from .deps import Dict

# ═══════════════════════════════════════════════════════════════
# RULE CATALOG  (id → metadata)
# ═══════════════════════════════════════════════════════════════

ATTACK_SUDO = "T1548.003"   # Abuse Elevation Control Mechanism: Sudo and Sudo Caching
ATTACK_ENV  = "T1574.006"   # Hijack Execution Flow: Dynamic Linker Hijacking
ATTACK_PATH = "T1574.007"   # Hijack Execution Flow: Path Interception by PATH Env Var
ATTACK_PERM = "T1222.002"   # File and Directory Permissions Modification: Linux
ATTACK_IND  = "T1070"       # Indicator Removal
ATTACK_VAL  = "T1078.003"   # Valid Accounts: Local Accounts

RULES: Dict[str, Dict[str, str]] = {}

def _rule(rid: str, sev: str, cat: str, title: str, cwe: str, attack: str,
          why: str, fix: str) -> None:
    RULES[rid] = {"id": rid, "severity": sev, "category": cat, "title": title,
                  "cwe": cwe, "attack": attack, "why": why, "fix": fix}

# ── Rule specifications ─────────────────────────────────────────
_rule("SUDO-R001", "critical", "rules", "NOPASSWD: ALL as root",
      "CWE-250", ATTACK_SUDO,
      "Principal can run any command as root without re-authenticating; account compromise equals silent root.",
      "Remove NOPASSWD or restrict to exact absolute-path binaries; prefer narrow Cmnd_Alias entries.")
_rule("SUDO-R002", "high", "rules", "Unrestricted ALL command as root (password required)",
      "CWE-269", ATTACK_SUDO,
      "Principal is a full administrator; password prompt is the sole barrier to root.",
      "Restrict to a small admin group (%sudo/%wheel), require MFA via PAM, delegate narrow aliases elsewhere.")
_rule("SUDO-R003", "critical", "rules", "SETENV with ALL commands",
      "CWE-426", ATTACK_ENV,
      "SETENV preserves LD_PRELOAD/LD_LIBRARY_PATH/PYTHONPATH etc., turning any command into root RCE.",
      "Drop SETENV; whitelist needed vars with Defaults!/path/cmd env_keep+=\"VAR\".")
_rule("SUDO-R004", "high", "rules", "SETENV on a specific command",
      "CWE-426", ATTACK_ENV,
      "SETENV allows LD_PRELOAD/interpreter-path injection on the allowed command.",
      "Remove SETENV; pass only required variables with a scoped env_keep.")
_rule("SUDO-R005", "high", "gtfo", "Shell-escape-capable binary allowed (GTFOBins)",
      "CWE-78", ATTACK_SUDO,
      "Allowed program can spawn a shell or execute arbitrary commands (editor :!sh, pager !sh, -exec, etc.).",
      "Replace with a wrapper that performs only the intended action, or use sudoedit; NOEXEC is defence in depth.")
_rule("SUDO-R006", "critical", "gtfo", "Shell-escape binary allowed with NOPASSWD",
      "CWE-78", ATTACK_SUDO,
      "GTFOBins-style binary allowed without a password; any process of this user can get a root shell non-interactively.",
      "Remove the rule or replace with a narrowly-scoped wrapper and require a password.")
_rule("SUDO-R007", "critical", "rules", "Direct shell or su allowed",
      "CWE-250", ATTACK_SUDO,
      "Command list includes a shell (sh/bash/zsh) or su/sudo itself — a full root shell.",
      "Remove shells from command lists; grant specific commands instead.")
_rule("SUDO-R008", "high", "rules", "Wildcard in command path or arguments",
      "CWE-155", ATTACK_SUDO,
      "sudo wildcards match across spaces/slashes; '/bin/cat /var/log/*' also matches '../../etc/shadow'.",
      "Avoid wildcards; enumerate exact paths or use a validating wrapper; use \"\" to forbid arguments.")
_rule("SUDO-R009", "high", "rules", "Relative or non-absolute command path",
      "CWE-427", ATTACK_PATH,
      "Bare command names rely on PATH; with weak secure_path this permits binary planting.",
      "Use absolute paths for every command (e.g. /usr/bin/systemctl).")
_rule("SUDO-R010", "high", "files", "Allowed command or its directory is writable by non-root",
      "CWE-732", ATTACK_PERM,
      "If the target binary/script (or a parent dir) is writable by the invoking user, they can replace it.",
      "chown root:root and chmod 0755 (or stricter) the file and every parent directory.")
_rule("SUDO-R011", "high", "rules", "Command located in a user-writable location",
      "CWE-732", ATTACK_PERM,
      "Command lives under /tmp, /var/tmp, /dev/shm, /home or similar user-controlled paths.",
      "Move the program to a root-owned directory such as /usr/local/sbin.")
_rule("SUDO-R012", "medium", "rules", "Runas ALL / any target user",
      "CWE-269", ATTACK_SUDO,
      "(ALL) or (ALL:ALL) lets the caller become any user/group, including service accounts.",
      "Specify the exact target user, e.g. (www-data) or (postgres).")
_rule("SUDO-R013", "medium", "rules", "sudoedit target uses wildcard or writable directory",
      "CWE-59", ATTACK_SUDO,
      "sudoedit with wildcards or writable parents has a history of symlink/arg abuse (CVE-2023-22809).",
      "Pin sudoedit to exact files in root-owned dirs; keep sudo >= 1.9.12p2; leave checkdir on.")
_rule("SUDO-R014", "critical", "rules", "visudo or sudoers editing allowed",
      "CWE-269", ATTACK_SUDO,
      "Permission to run visudo or edit /etc/sudoers(.d) is equivalent to unrestricted root.",
      "Remove; policy changes should flow through configuration management.")
_rule("SUDO-R015", "high", "rules", "Sensitive file editable via sudoedit / editor",
      "CWE-269", ATTACK_SUDO,
      "Editing passwd/shadow/crontab/systemd/PAM/sshd grants a straightforward path to root.",
      "Remove editing rights to authentication, scheduling and service files.")
_rule("SUDO-R016", "medium", "rules", "Negated command in an ALL list (blacklist)",
      "CWE-184", ATTACK_SUDO,
      "'ALL, !/bin/su' blacklists are bypassed by copying/renaming the binary or using another shell.",
      "Use explicit allow-lists instead of negations.")
_rule("SUDO-R017", "low", "rules", "NOEXEC not applied to escape-prone command",
      "CWE-78", ATTACK_SUDO,
      "NOEXEC blocks many shell escapes from dynamically linked pagers/editors.",
      "Add NOEXEC: to those rules, or set Defaults noexec.")
_rule("SUDO-R018", "medium", "rules", "Explicit EXEC tag overrides noexec",
      "CWE-693", ATTACK_SUDO,
      "EXEC: disables NOEXEC protection for the commands that follow.",
      "Remove EXEC: unless the command legitimately has to spawn children.")
_rule("SUDO-R019", "medium", "rules", "Command allowed with unrestricted arguments",
      "CWE-88", ATTACK_SUDO,
      "No argument list means any args; systemctl/tar/git/docker etc. accept options that execute code.",
      "Pin arguments (e.g. '/usr/bin/systemctl restart nginx') or use \"\" to forbid any.")
_rule("SUDO-R020", "high", "rules", "Container / VM management tool allowed",
      "CWE-250", ATTACK_SUDO,
      "docker/podman/lxc/kubectl/virsh can mount the host FS into a privileged container (= host root).",
      "Do not delegate container runtimes via sudo; use rootless runtimes or a restricted API.")
_rule("SUDO-R021", "high", "rules", "Package manager allowed",
      "CWE-250", ATTACK_SUDO,
      "apt/dpkg/yum/dnf/rpm/pip/npm run install hooks as root and can install crafted packages.",
      "Restrict to exact argument-pinned operations or use unattended-upgrades.")
_rule("SUDO-R022", "medium", "rules", "chmod/chown/cp/mv/tee/dd/install on arbitrary paths",
      "CWE-732", ATTACK_PERM,
      "File-manipulation utilities with free args can overwrite passwd/sudoers or set SUID bits.",
      "Pin exact source/destination arguments or replace with a validated wrapper.")
_rule("SUDO-R023", "low", "rules", "Rule uses Host ALL",
      "CWE-1188", ATTACK_SUDO,
      "Host ALL makes the rule valid on every machine that receives this policy.",
      "Scope rules to specific hosts or a Host_Alias where practical.")
_rule("SUDO-R024", "medium", "rules", "Group-wide rule for a broad group",
      "CWE-269", ATTACK_SUDO,
      "Granting rights to a large group (users/staff/domain users) expands the blast radius.",
      "Grant rights to a dedicated, minimal role group.")
_rule("SUDO-R025", "info", "rules", "Logging tags present (LOG_INPUT / LOG_OUTPUT)",
      "CWE-778", ATTACK_IND,
      "I/O logging is enabled for this rule — good for forensics.",
      "Ensure iolog_dir is protected and rotated.")
_rule("SUDO-R026", "medium", "rules", "Command digest missing on interpreted script",
      "CWE-494", ATTACK_SUDO,
      "Scripts allowed via sudo can be modified between review and use; a sha256 digest pins content.",
      "Add sha256:<digest> before the command or make the script root-owned and immutable.")
_rule("SUDO-R027", "medium", "rules", "Interpreter with script argument",
      "CWE-94", ATTACK_SUDO,
      "Allowing an interpreter to run a script trusts the script, its imports and module search path as root.",
      "Make the script executable and root-owned; allow the script path, not the interpreter.")
_rule("SUDO-R028", "low", "rules", "Mixed NOPASSWD/PASSWD tags on one rule",
      "CWE-1188", ATTACK_SUDO,
      "Tags are sticky; later commands inherit the last tag, which is easy to misread.",
      "Split into separate rules with one tag set each.")
_rule("SUDO-R029", "high", "rules", "Runas root combined with user-controlled path",
      "CWE-73", ATTACK_SUDO,
      "Command argument references a user home or temporary directory the caller controls.",
      "Point to root-owned paths only.")
_rule("SUDO-R030", "medium", "rules", "Network / file transfer tool allowed",
      "CWE-250", ATTACK_SUDO,
      "curl/wget/scp/rsync/nc/socat can read or overwrite arbitrary files as root.",
      "Remove or pin to exact arguments.")
_rule("SUDO-R031", "info", "rules", "CHROOT / CWD option set on rule",
      "CWE-1188", ATTACK_SUDO,
      "Per-command CHROOT= or CWD= changes the execution context; CHROOT is deprecated since 1.9.16.",
      "Review the need; prefer namespaces/containers.")
_rule("SUDO-R032", "medium", "rules", "Rule grants rights to ALL users",
      "CWE-269", ATTACK_SUDO,
      "User list is ALL, so every local and directory account inherits the rule.",
      "Replace with a specific group.")
_rule("SUDO-D001", "high", "defaults", "env_reset disabled or missing",
      "CWE-454", ATTACK_ENV,
      "Without env_reset the caller's environment (LD_*, PATH, PYTHON*) flows into the privileged process.",
      "Add 'Defaults env_reset' (ensure it is not negated).")
_rule("SUDO-D002", "medium", "defaults", "secure_path not set",
      "CWE-427", ATTACK_PATH,
      "Without secure_path, sudo uses the caller's PATH and a planted binary may run as root.",
      "Defaults secure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"")
_rule("SUDO-D003", "high", "defaults", "secure_path contains writable / relative entries",
      "CWE-427", ATTACK_PATH,
      "A secure_path entry like '.', empty element, /tmp or a home directory allows PATH interception.",
      "Keep only root-owned system directories in secure_path.")
_rule("SUDO-D004", "critical", "defaults", "!authenticate set globally or broadly",
      "CWE-306", ATTACK_SUDO,
      "'Defaults !authenticate' disables password prompts for every matching rule.",
      "Remove the Defaults !authenticate line.")
_rule("SUDO-D005", "high", "defaults", "Dangerous variable preserved via env_keep",
      "CWE-454", ATTACK_ENV,
      "LD_PRELOAD, LD_LIBRARY_PATH, PYTHONPATH, PERL5LIB, BASH_ENV, ENV, PS4, PATH inject code.",
      "Remove the variable from env_keep.")
_rule("SUDO-D006", "medium", "defaults", "Excessive timestamp_timeout",
      "CWE-613", ATTACK_SUDO,
      "Long or negative (infinite) credential cache lets malware ride an existing sudo session.",
      "Use timestamp_timeout of 5 minutes or less; consider 0 for high-value hosts.")
_rule("SUDO-D007", "low", "defaults", "Global timestamp_type / tty_tickets weakened",
      "CWE-613", ATTACK_SUDO,
      "timestamp_type=global or !tty_tickets shares a sudo session across all terminals.",
      "Use timestamp_type=tty (default) or ppid.")
_rule("SUDO-D008", "low", "defaults", "use_pty not enabled",
      "CWE-1188", ATTACK_SUDO,
      "Without use_pty a root command can inject keystrokes into the user's terminal (TIOCSTI).",
      "Add 'Defaults use_pty'.")
_rule("SUDO-D009", "low", "defaults", "No sudo logging (logfile / syslog / log_output)",
      "CWE-778", ATTACK_IND,
      "Neither a logfile nor syslog destination is configured.",
      "Add 'Defaults logfile=\"/var/log/sudo.log\"' and/or 'Defaults log_output'.")
_rule("SUDO-D010", "info", "defaults", "insults enabled",
      "CWE-1188", ATTACK_SUDO,
      "Cosmetic; historically combined with pwfeedback in CVE-2019-18634.",
      "Prefer 'Defaults !insults' on production systems.")
_rule("SUDO-D011", "high", "defaults", "pwfeedback enabled",
      "CWE-120", ATTACK_SUDO,
      "pwfeedback triggered CVE-2019-18634 (stack overflow → root) and leaks password length.",
      "Remove 'Defaults pwfeedback'.")
_rule("SUDO-D012", "medium", "defaults", "env_reset bypass-prone setting",
      "CWE-454", ATTACK_ENV,
      "Subtracting from env_delete/env_check or scoped !env_reset re-opens environment injection.",
      "Do not subtract from env_delete / env_check.")
_rule("SUDO-D013", "medium", "defaults", "passwd_tries / passwd_timeout weakened",
      "CWE-307", ATTACK_SUDO,
      "Very high passwd_tries eases brute force of the user's password through sudo.",
      "Keep passwd_tries at 3 (default).")
_rule("SUDO-D014", "medium", "defaults", "rootpw / targetpw / runaspw authentication change",
      "CWE-1188", ATTACK_SUDO,
      "Changes whose password is requested; targetpw with (ALL) means knowing root's password unlocks everything.",
      "Prefer the invoking user's password plus MFA.")
_rule("SUDO-D015", "low", "defaults", "sudoedit_follow / !sudoedit_checkdir set",
      "CWE-59", ATTACK_SUDO,
      "Allows sudoedit to follow symlinks or edit files in writable directories.",
      "Remove; defaults are safe.")
_rule("SUDO-D016", "info", "defaults", "Unknown Defaults option",
      "CWE-1188", ATTACK_SUDO,
      "Option is not known to this auditor (typo or newer sudo); visudo -c would reject unknowns.",
      "Verify the spelling with 'sudo -V' / sudoers(5).")
_rule("SUDO-D017", "medium", "defaults", "mail_badpass / mail_no_user disabled with no logging",
      "CWE-778", ATTACK_IND,
      "Failed sudo attempts are not reported.",
      "Enable logging of failures (syslog, logfile or log_denied).")
_rule("SUDO-D018", "high", "defaults", "Dangerous runtime option (closefrom_override / env_editor)",
      "CWE-15", ATTACK_SUDO,
      "closefrom_override lets the caller keep extra fds; env_editor weakens visudo editor control.",
      "Remove the option unless strictly required.")
_rule("SUDO-A001", "medium", "aliases", "Overly broad Cmnd_Alias",
      "CWE-269", ATTACK_SUDO,
      "Cmnd_Alias contains ALL, a shell, or many escape-prone binaries; every rule using it inherits that.",
      "Split the alias into narrow, task-specific aliases.")
_rule("SUDO-A002", "low", "aliases", "Alias defined but never used",
      "CWE-1164", ATTACK_SUDO,
      "Dead aliases complicate review and may be re-used accidentally.",
      "Remove unused aliases.")
_rule("SUDO-A003", "medium", "aliases", "Alias used but not defined",
      "CWE-1188", ATTACK_SUDO,
      "Undefined alias is treated as a literal; the rule probably does not do what was intended.",
      "Define the alias or fix the typo.")
_rule("SUDO-A004", "medium", "aliases", "Alias defined more than once / circular",
      "CWE-1188", ATTACK_SUDO,
      "Redefinition or cycles make policy ambiguous; visudo rejects these.",
      "Keep a single definition and remove circular references.")
_rule("SUDO-A005", "low", "aliases", "Invalid alias name",
      "CWE-1188", ATTACK_SUDO,
      "Alias names must start with an upper-case letter and contain only A-Z, 0-9 and _.",
      "Rename the alias.")
_rule("SUDO-I001", "high", "includes", "Include target missing or unreadable",
      "CWE-1188", ATTACK_SUDO,
      "Referenced include does not exist; a later-created file at that path would silently become policy.",
      "Remove stale include lines or create the target root-owned.")
_rule("SUDO-I002", "high", "includes", "Policy file has unsafe ownership or permissions",
      "CWE-732", ATTACK_PERM,
      "sudoers files must be owned by root and not writable by group/other.",
      "chown root:root and chmod 0440.")
_rule("SUDO-I003", "medium", "includes", "Include recursion / depth exceeded",
      "CWE-674", ATTACK_SUDO,
      "Includes form a loop or nest too deeply.",
      "Flatten the include hierarchy.")
_rule("SUDO-I004", "low", "includes", "includedir contains ignored files",
      "CWE-1188", ATTACK_SUDO,
      "Files ending in '~' or containing '.' are ignored by #includedir (e.g. admins.conf).",
      "Rename files to names without dots or tildes, or delete them.")
_rule("SUDO-I005", "info", "includes", "Legacy #include syntax",
      "CWE-1188", ATTACK_SUDO,
      "'#include' is still supported but '@include' (sudo >= 1.9.1) avoids confusion with comments.",
      "Prefer '@include' / '@includedir'.")
_rule("SUDO-C001", "medium", "conflicts", "Duplicate rule",
      "CWE-1041", ATTACK_SUDO,
      "The same user/host/runas/command grant appears more than once.",
      "Keep a single authoritative rule.")
_rule("SUDO-C002", "high", "conflicts", "Conflicting tags for same grant (last match wins)",
      "CWE-1041", ATTACK_SUDO,
      "Same grant with different tags; sudo uses the LAST matching rule, so a later permissive entry wins.",
      "Remove the conflicting entry; order restrictive rules last if overlap is intended.")
_rule("SUDO-C003", "medium", "conflicts", "Rule shadowed by later ALL rule",
      "CWE-561", ATTACK_SUDO,
      "A narrower rule is fully overridden by a later ALL grant for the same principal.",
      "Remove the redundant rule or the broad one.")
_rule("SUDO-C004", "medium", "conflicts", "Conflicting Defaults values",
      "CWE-1041", ATTACK_SUDO,
      "Same Defaults option set to different values; the last one parsed wins.",
      "Keep one definition per option and scope.")
_rule("SUDO-P001", "low", "parse", "Syntax error / unparsable line",
      "CWE-20", ATTACK_SUDO,
      "Line could not be parsed; visudo -c would reject the file (lock-out risk).",
      "Fix the syntax and validate with 'visudo -cf <file>'.")
_rule("SUDO-P002", "info", "parse", "No user specifications found",
      "CWE-1188", ATTACK_SUDO,
      "Policy grants no rights (or all rules are in unreadable includes).",
      "Confirm this is intended.")


CATEGORY_NAMES: Dict[str, str] = {
    "rules": "User Specifications", "gtfo": "Shell Escapes (GTFOBins)",
    "defaults": "Defaults", "aliases": "Aliases", "includes": "Includes & Files",
    "conflicts": "Duplicates & Conflicts", "parse": "Parser",
}
