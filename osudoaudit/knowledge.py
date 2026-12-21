

from __future__ import annotations
from .deps import Dict, Set, Tuple

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE — GTFOBins-style escape-prone binaries
# ═══════════════════════════════════════════════════════════════
# name → (class, technique summary)
# classes: shell, editor, pager, interp, exec, file, net, archive,
#          container, pkg, debug, sys, misc

GTFO: Dict[str, Tuple[str, str]] = {
    "sh": ("shell", "is a shell"), "bash": ("shell", "is a shell"),
    "dash": ("shell", "is a shell"), "zsh": ("shell", "is a shell"),
    "ksh": ("shell", "is a shell"), "csh": ("shell", "is a shell"),
    "su": ("shell", "su -"), "sudo": ("shell", "nested sudo -s"),
    "doas": ("shell", "doas sh"), "pkexec": ("shell", "pkexec /bin/sh"),
    "runuser": ("shell", "runuser -u root sh"),
    "setsid": ("exec", "setsid /bin/sh"), "script": ("exec", "script -q /dev/null"),
    "screen": ("exec", "screen spawns a shell"), "tmux": ("exec", "tmux spawns a shell"),
    "env": ("exec", "env /bin/sh"), "nice": ("exec", "nice /bin/sh"),
    "ionice": ("exec", "ionice /bin/sh"), "timeout": ("exec", "timeout 7d /bin/sh"),
    "stdbuf": ("exec", "stdbuf -i0 /bin/sh"), "taskset": ("exec", "taskset 1 /bin/sh"),
    "chroot": ("exec", "chroot / /bin/sh"), "nohup": ("exec", "nohup /bin/sh"),
    "xargs": ("exec", "xargs -a /dev/null sh"), "flock": ("exec", "flock -u / /bin/sh"),
    "unshare": ("exec", "unshare /bin/sh"), "nsenter": ("exec", "nsenter /bin/sh"),
    "capsh": ("exec", "capsh --"), "watch": ("exec", "watch -x sh -c sh"),
    "time": ("exec", "time /bin/sh"), "make": ("exec", "make --eval exec"),
    "expect": ("exec", "expect spawn /bin/sh"), "rlwrap": ("exec", "rlwrap /bin/sh"),
    "logsave": ("exec", "logsave /dev/null /bin/sh"),
    "start-stop-daemon": ("exec", "start-stop-daemon -x /bin/sh"),
    "strace": ("debug", "strace -o /dev/null /bin/sh"),
    "ltrace": ("debug", "ltrace /bin/sh"), "gdb": ("debug", "gdb -ex '!sh'"),
    "valgrind": ("debug", "valgrind /bin/sh"), "perf": ("debug", "perf stat /bin/sh"),
    "find": ("exec", "find . -exec /bin/sh \\; -quit"),
    "awk": ("interp", "awk 'BEGIN {system(\"/bin/sh\")}'"),
    "gawk": ("interp", "gawk system"), "mawk": ("interp", "mawk system"),
    "nawk": ("interp", "nawk system"),
    "sed": ("interp", "sed -n '1e exec sh 1>&0'"),
    "ed": ("editor", "ed then !/bin/sh"), "ex": ("editor", "ex then !/bin/sh"),
    "vi": ("editor", "vi -c ':!/bin/sh'"), "vim": ("editor", "vim -c ':!/bin/sh'"),
    "vim.basic": ("editor", "vim -c ':!/bin/sh'"), "vim.tiny": ("editor", "vim escape"),
    "rvim": ("editor", "rvim :py os.execl"), "view": ("editor", "view -c ':!/bin/sh'"),
    "nvim": ("editor", "nvim -c ':!/bin/sh'"),
    "emacs": ("editor", "emacs --eval '(term \"/bin/sh\")'"),
    "nano": ("editor", "nano ^R^X reset; sh"), "pico": ("editor", "pico shell escape"),
    "joe": ("editor", "joe ^K! /bin/sh"), "mcedit": ("editor", "mcedit F11 shell"),
    "less": ("pager", "less then !/bin/sh"), "more": ("pager", "more then !/bin/sh"),
    "man": ("pager", "man then !/bin/sh"), "journalctl": ("pager", "journalctl pager !sh"),
    "systemctl": ("sys", "systemctl status pager / malicious unit"),
    "git": ("pager", "git help / git -p then !sh"),
    "mysql": ("interp", "mysql -e '\\! /bin/sh'"),
    "psql": ("interp", "psql \\! /bin/sh"),
    "sqlite3": ("interp", "sqlite3 '.shell /bin/sh'"),
    "ftp": ("net", "ftp then !/bin/sh"), "sftp": ("net", "sftp then !/bin/sh"),
    "tftp": ("net", "tftp put/get arbitrary files"),
    "ssh": ("net", "ssh -o ProxyCommand='/bin/sh'"),
    "scp": ("net", "scp -S script"), "rsync": ("net", "rsync -e 'sh -c sh'"),
    "nc": ("net", "nc -e /bin/sh"), "ncat": ("net", "ncat --exec /bin/sh"),
    "netcat": ("net", "netcat -e /bin/sh"), "socat": ("net", "socat stdin exec:/bin/sh"),
    "telnet": ("net", "telnet then !/bin/sh"),
    "curl": ("net", "curl file:// / -o overwrite"),
    "wget": ("net", "wget --use-askpass / -O overwrite"),
    "nmap": ("net", "nmap --interactive / --script os.execute"),
    "tcpdump": ("net", "tcpdump -z postrotate-command"),
    "openssl": ("net", "openssl read/write arbitrary files"),
    "openvpn": ("net", "openvpn --up /bin/sh"),
    "python": ("interp", "python -c os.system"), "python2": ("interp", "python -c os.system"),
    "python3": ("interp", "python3 -c os.system"),
    "perl": ("interp", "perl -e 'exec \"/bin/sh\"'"),
    "ruby": ("interp", "ruby -e 'exec \"/bin/sh\"'"), "irb": ("interp", "irb exec"),
    "lua": ("interp", "lua os.execute"), "php": ("interp", "php -r system"),
    "node": ("interp", "node child_process.spawn"), "nodejs": ("interp", "nodejs spawn"),
    "pip": ("pkg", "pip install malicious setup.py"), "pip3": ("pkg", "pip3 install"),
    "npm": ("pkg", "npm exec / install scripts"), "gem": ("pkg", "gem open -e sh"),
    "apt": ("pkg", "apt changelog pager / Pre-Invoke"),
    "apt-get": ("pkg", "apt-get Pre-Invoke=/bin/sh"),
    "aptitude": ("pkg", "aptitude changelog pager"),
    "dpkg": ("pkg", "dpkg -i crafted.deb"), "yum": ("pkg", "yum localinstall"),
    "dnf": ("pkg", "dnf install crafted rpm"),
    "rpm": ("pkg", "rpm --eval '%{lua:os.execute}'"),
    "snap": ("pkg", "snap install crafted snap"), "zypper": ("pkg", "zypper x"),
    "pacman": ("pkg", "pacman -U crafted"), "apk": ("pkg", "apk add crafted"),
    "docker": ("container", "docker run -v /:/mnt alpine chroot"),
    "podman": ("container", "podman run -v /:/mnt"),
    "lxc": ("container", "lxc with host root mount"),
    "lxd": ("container", "lxd with host root mount"),
    "kubectl": ("container", "kubectl run privileged / hostPath"),
    "virsh": ("container", "virsh device passthrough"),
    "systemd-run": ("sys", "systemd-run -t /bin/sh"),
    "service": ("sys", "service ../../bin/sh"),
    "mount": ("sys", "mount -o bind /bin/sh /bin/mount"),
    "crontab": ("sys", "crontab -e / schedule root job"),
    "at": ("sys", "echo /bin/sh | at now"),
    "insmod": ("sys", "insmod malicious module"),
    "modprobe": ("sys", "modprobe malicious module"),
    "ip": ("sys", "ip netns exec foo /bin/sh"),
    "iptables": ("sys", "iptables --modprobe=/bin/sh"),
    "ldconfig": ("sys", "ldconfig crafted conf"),
    "setcap": ("sys", "setcap cap_setuid+ep on interpreter"),
    "chmod": ("file", "chmod u+s /bin/bash"), "chown": ("file", "chown user /etc/shadow"),
    "cp": ("file", "cp over /etc/passwd"), "mv": ("file", "mv over /etc/sudoers"),
    "install": ("file", "install -m 4755 /bin/sh"), "tee": ("file", "tee -a /etc/sudoers"),
    "dd": ("file", "dd of=/etc/passwd"), "ln": ("file", "symlink attacks"),
    "chattr": ("file", "remove immutable flags"),
    "tar": ("archive", "tar --checkpoint-action=exec=/bin/sh"),
    "zip": ("archive", "zip -T -TT 'sh #'"), "unzip": ("archive", "unzip -K keep SUID"),
    "cpio": ("archive", "cpio --rsh-command /bin/sh"),
    "dmesg": ("pager", "dmesg -H pager !/bin/sh"),
    "dstat": ("interp", "dstat --plugin python"),
    "mail": ("exec", "mail --exec='!/bin/sh'"), "mutt": ("exec", "mutt !/bin/sh"),
    "gcc": ("exec", "gcc -wrapper /bin/sh,-s"), "cc": ("exec", "cc -wrapper /bin/sh,-s"),
    "ansible-playbook": ("exec", "run arbitrary playbook"),
    "puppet": ("exec", "puppet apply -e exec"),
    "vipw": ("editor", "editor on /etc/passwd"), "vigr": ("editor", "editor on /etc/group"),
    "visudo": ("editor", "edits sudoers"), "sudoedit": ("editor", "edits files as root"),
    "passwd": ("sys", "change root password"), "chpasswd": ("sys", "change any password"),
    "useradd": ("sys", "create uid 0 user"), "usermod": ("sys", "add self to sudo/wheel"),
    "adduser": ("sys", "add self to admin groups"), "gpasswd": ("sys", "add self to groups"),
}

# classes that give an interactive shell or arbitrary code (as opposed to file r/w)
_ESCAPE_CLASSES: Set[str] = {"shell", "editor", "pager", "interp", "exec", "debug",
                             "container", "pkg", "sys", "net", "archive"}
_SHELL_NAMES:  Set[str] = {k for k, v in GTFO.items() if v[0] == "shell"}
_EDITORS:      Set[str] = {k for k, v in GTFO.items() if v[0] == "editor"}
_PAGERS:       Set[str] = {k for k, v in GTFO.items() if v[0] == "pager"}
_INTERPRETERS: Set[str] = {"python", "python2", "python3", "perl", "ruby", "php", "node",
                           "nodejs", "lua", "tclsh", "bash", "sh", "zsh", "dash", "ksh",
                           "java", "irb"}
_PKG_TOOLS:    Set[str] = {k for k, v in GTFO.items() if v[0] == "pkg"}
_CONTAINER:    Set[str] = {k for k, v in GTFO.items() if v[0] == "container"}
_NET_TOOLS:    Set[str] = {k for k, v in GTFO.items() if v[0] == "net"}
_FILE_TOOLS:   Set[str] = {"chmod", "chown", "cp", "mv", "tee", "dd", "install", "ln",
                           "chattr", "truncate", "shred"}
_FREE_ARG_RISK: Set[str] = {"systemctl", "journalctl", "tar", "zip", "rsync", "git",
                            "docker", "find", "service", "mount", "ip", "tcpdump",
                            "openssl", "crontab", "kill", "pkill", "killall", "passwd",
                            "usermod", "useradd", "chpasswd", "less", "more", "cat"}
_SCRIPT_EXT = (".sh", ".py", ".pl", ".rb", ".php", ".js", ".bash", ".lua")

_GTFO_CLASS_NAMES: Dict[str, str] = {
    "shell": "Shell / privilege switch", "editor": "Editor (shell escape)",
    "pager": "Pager (shell escape)", "interp": "Interpreter / scriptable",
    "exec": "Exec wrapper", "debug": "Debugger / tracer", "net": "Network / transfer",
    "file": "File read / write", "archive": "Archive (exec hooks)",
    "container": "Container / VM runtime", "pkg": "Package manager",
    "sys": "System management", "misc": "Availability / misc",
}

_WRITABLE_PREFIXES: Tuple[str, ...] = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/",
                                       "/run/user/", "/var/www/", "/srv/", "/opt/",
                                       "/mnt/", "/media/", "~")

_SENSITIVE_FILES: Tuple[str, ...] = (
    "/etc/sudoers", "/etc/sudoers.d", "/etc/passwd", "/etc/shadow", "/etc/group",
    "/etc/gshadow", "/etc/crontab", "/etc/cron.", "/var/spool/cron", "/etc/systemd",
    "/lib/systemd", "/usr/lib/systemd", "/etc/pam.d", "/etc/ssh/sshd_config",
    "/root/", "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/profile", "/etc/bash.bashrc",
    "/etc/environment", "/etc/security", "/etc/polkit", "/etc/init.d", "/etc/rc.local",
    "/boot/", "/etc/fstab", "/etc/hosts.equiv", "/etc/doas.conf",
)

_BROAD_GROUPS: Set[str] = {"users", "staff", "everyone", "domain users", "domain^users",
                           "employees", "all", "nogroup", "guests"}

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE — Defaults options
# ═══════════════════════════════════════════════════════════════
# name → (type, description)    type: flag | int | str | list | bool_or_str

DEFAULTS_KB: Dict[str, Tuple[str, str]] = {
    "env_reset": ("flag", "reset environment to a minimal safe set"),
    "env_keep": ("list", "variables preserved across env_reset"),
    "env_check": ("list", "variables kept only if they contain no % or /"),
    "env_delete": ("list", "variables removed when env_reset is off"),
    "env_editor": ("flag", "allow EDITOR/VISUAL as any editor for visudo"),
    "secure_path": ("str", "PATH used for commands run via sudo"),
    "timestamp_timeout": ("int", "minutes the credential cache stays valid"),
    "timestamp_type": ("str", "tty | ppid | global | kernel"),
    "authenticate": ("flag", "require authentication"),
    "rootpw": ("flag", "prompt for root password"),
    "targetpw": ("flag", "prompt for the target user password"),
    "runaspw": ("flag", "prompt for the runas_default user password"),
    "use_pty": ("flag", "run commands in a pseudo-terminal"),
    "log_input": ("flag", "log all user input"),
    "log_output": ("flag", "log all command output"),
    "logfile": ("bool_or_str", "path to sudo log file"),
    "syslog": ("bool_or_str", "syslog facility"),
    "insults": ("flag", "insult the user on bad password"),
    "pwfeedback": ("flag", "show asterisks when typing password"),
    "passwd_tries": ("int", "password attempts allowed"),
    "passwd_timeout": ("int", "minutes before password prompt times out"),
    "noexec": ("flag", "apply NOEXEC to all commands"),
    "closefrom_override": ("flag", "allow user to override closefrom"),
    "sudoedit_checkdir": ("flag", "refuse to edit in user-writable dirs"),
    "sudoedit_follow": ("flag", "follow symlinks when editing"),
    "setenv": ("flag", "allow user to set any env var"),
}

# Variables that must never be preserved into a privileged environment
DANGEROUS_ENV: Dict[str, str] = {
    "LD_PRELOAD": "preloads an attacker library into every privileged process",
    "LD_LIBRARY_PATH": "redirects shared-library resolution",
    "LD_AUDIT": "loads an audit library",
    "LD_*": "all dynamic-linker variables",
    "PATH": "command lookup interception",
    "PYTHONPATH": "Python module hijack",
    "PYTHONSTARTUP": "Python code on interactive start",
    "PYTHONHOME": "Python stdlib hijack",
    "PERL5LIB": "Perl module hijack",
    "PERL5OPT": "Perl options (-M module load)",
    "PERLLIB": "Perl module hijack",
    "RUBYLIB": "Ruby library hijack",
    "RUBYOPT": "Ruby options",
    "NODE_OPTIONS": "Node.js --require injection",
    "NODE_PATH": "Node module hijack",
    "BASH_ENV": "bash sources this file for non-interactive shells",
    "ENV": "sh/ksh sources this file",
    "SHELLOPTS": "bash option injection (xtrace + PS4)",
    "PS4": "command substitution when xtrace is on",
    "IFS": "word-splitting manipulation",
    "GCONV_PATH": "glibc iconv module loading",
    "JAVA_TOOL_OPTIONS": "JVM -javaagent injection",
    "_JAVA_OPTIONS": "JVM option injection",
    "EDITOR": "editor substitution (CVE-2023-22809 for sudoedit)",
    "VISUAL": "editor substitution (CVE-2023-22809 for sudoedit)",
    "SUDO_EDITOR": "editor substitution (CVE-2023-22809)",
    "PAGER": "pager substitution",
    "LESSOPEN": "less input preprocessor command",
    "TMPDIR": "temporary path redirection",
    "HOME": "dotfile loading from user home",
}
