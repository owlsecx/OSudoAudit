

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, re, stat
from .constants import __version__
from .finding_model import SEVERITIES, _SEV_PENALTY
from .knowledge import DANGEROUS_ENV, DEFAULTS_KB, GTFO, _BROAD_GROUPS, _CONTAINER, _EDITORS, _ESCAPE_CLASSES, _FILE_TOOLS, _FREE_ARG_RISK, _INTERPRETERS, _NET_TOOLS, _PKG_TOOLS, _SCRIPT_EXT, _SENSITIVE_FILES, _SHELL_NAMES, _WRITABLE_PREFIXES
from .rules import ATTACK_SUDO, RULES
from .ui import C, color, stamp

# ═══════════════════════════════════════════════════════════════
# SUDOERS TOKENIZER / PARSER
# ═══════════════════════════════════════════════════════════════

_ALIAS_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_INCLUDE_RE = re.compile(
    r"^\s*(?:#|@)\s*(include(?:dir)?)\s+(\S+)\s*$", re.IGNORECASE
)
_ALIAS_KIND_RE = re.compile(
    r"^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)\s+(.+)$", re.IGNORECASE
)
_DEFAULTS_RE = re.compile(r"^Defaults(?:([:@>!])(\S+))?\s+(.+)$", re.IGNORECASE)
_TAG_RE = re.compile(
    r"^(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|"
    r"LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT):$"
)
_DIGEST_RE = re.compile(
    r"^(sha(224|256|384|512)|md5|sha1):\s*([0-9A-Fa-f]+)$", re.IGNORECASE
)
_OPT_RE = re.compile(
    r"^(CHROOT|CWD|ROLE|TYPE|PRIVS|LIMIT|TIMEOUT|APPARMOR_PROFILE)=(.+)$",
    re.IGNORECASE,
)

def _basename_cmd(path: str) -> str:
    p = path.rstrip("/")
    if not p:
        return ""
    return p.rsplit("/", 1)[-1].lower()

def _is_comment_or_blank(line: str) -> bool:
    s = line.lstrip()
    if not s:
        return True
    # #include / #includedir are directives, not comments
    if s.startswith("#") and not s.lower().startswith(("#include", "#includedir")):
        return True
    return False

def join_continuations(raw: str) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    buf = ""
    start = 1
    for i, ln in enumerate(raw.splitlines(), 1):
        if not buf:
            start = i
        if ln.endswith("\r"):
            ln = ln[:-1]
        if ln.endswith("\\") and not ln.endswith("\\\\"):
            buf += ln[:-1]
            continue
        buf += ln
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out

def split_csv_respecting_quotes(text: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    in_q = False
    qch = ""
    esc = False
    for ch in text:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and in_q:
            cur.append(ch)
            esc = True
            continue
        if in_q:
            cur.append(ch)
            if ch == qch:
                in_q = False
            continue
        if ch in ("'", '"'):
            in_q = True
            qch = ch
            cur.append(ch)
            continue
        if ch == "(":
            depth += 1
            cur.append(ch)
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
            continue
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur or parts:
        parts.append("".join(cur).strip())
    return [p for p in parts if p]

def unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s

def tokenize_ws(text: str) -> List[str]:
    toks: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        if text[i] in ("'", '"'):
            q = text[i]
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == q:
                    j += 1
                    break
                j += 1
            toks.append(text[i:j])
            i = j
            continue
        j = i
        while j < n and not text[j].isspace():
            j += 1
        toks.append(text[i:j])
        i = j
    return toks

# ── Data classes (plain dicts for JSON friendliness) ────────────

def _empty_policy() -> Dict[str, Any]:
    return {
        "files": [],           # [{path, lines, errors, mode, owner}]
        "includes": [],        # [{kind, target, source, line, resolved}]
        "defaults": [],        # DefaultsEntry
        "aliases": {           # kind → name → AliasDef
            "User_Alias": {}, "Runas_Alias": {},
            "Host_Alias": {}, "Cmnd_Alias": {},
        },
        "rules": [],           # UserSpec
        "parse_errors": [],
        "warnings": [],
        "sources": [],         # absolute paths of every file read
    }

def make_finding(rule_id: str, evidence: str = "", location: str = "",
                 extra_fix: str = "", override_sev: str = "") -> Dict[str, str]:
    meta = RULES.get(rule_id, {})
    sev = override_sev or meta.get("severity", "info")
    return {
        "id": rule_id,
        "severity": sev,
        "category": meta.get("category", "parse"),
        "title": meta.get("title", rule_id),
        "cwe": meta.get("cwe", ""),
        "attack": meta.get("attack", ATTACK_SUDO),
        "detail": meta.get("why", ""),
        "fix": (extra_fix + " " if extra_fix else "") + meta.get("fix", ""),
        "evidence": evidence,
        "location": location,
    }

# ── Parse Defaults ──────────────────────────────────────────────

def parse_defaults_opts(body: str) -> List[Dict[str, Any]]:
    opts: List[Dict[str, Any]] = []
    for piece in split_csv_respecting_quotes(body):
        piece = piece.strip()
        if not piece:
            continue
        entry: Dict[str, Any] = {
            "raw": piece, "name": "", "op": "set", "negated": False, "value": None,
        }
        if piece.startswith("!"):
            entry["negated"] = True
            piece = piece[1:].strip()
            entry["name"] = piece
            entry["op"] = "flag"
            opts.append(entry)
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(\+?=|-=|=)\s*(.*)$", piece)
        if m:
            entry["name"] = m.group(1)
            op = m.group(2)
            val = m.group(3).strip()
            entry["value"] = unquote(val)
            if op == "+=":
                entry["op"] = "append"
            elif op == "-=":
                entry["op"] = "remove"
            else:
                entry["op"] = "assign"
            opts.append(entry)
            continue
        entry["name"] = piece
        entry["op"] = "flag"
        opts.append(entry)
    return opts

def parse_defaults_line(line: str, source: str, lineno: int) -> Optional[Dict[str, Any]]:
    m = _DEFAULTS_RE.match(line)
    if not m:
        return None
    scope_type = m.group(1) or ""
    scope_val = m.group(2) or ""
    body = m.group(3)
    scope_map = {"": "global", ":": "user", "@": "host", ">": "runas", "!": "command"}
    return {
        "kind": "Defaults",
        "scope": scope_map.get(scope_type, "global"),
        "scope_value": scope_val,
        "options": parse_defaults_opts(body),
        "raw": line,
        "source": source,
        "line": lineno,
    }

# ── Parse Aliases ───────────────────────────────────────────────

def parse_alias_members(kind: str, body: str) -> List[Dict[str, Any]]:
    members: List[Dict[str, Any]] = []
    for piece in split_csv_respecting_quotes(body):
        piece = piece.strip()
        if not piece:
            continue
        neg = False
        if piece.startswith("!"):
            neg = True
            piece = piece[1:].strip()
        mem: Dict[str, Any] = {"raw": piece, "negated": neg, "type": "literal"}
        if kind == "Cmnd_Alias":
            toks = tokenize_ws(piece)
            dig = None
            if toks and _DIGEST_RE.match(toks[0]):
                dig = toks[0]
                toks = toks[1:]
            cmd = " ".join(toks) if toks else piece
            mem["type"] = "command"
            mem["digest"] = dig
            mem["command"] = cmd
            mem["basename"] = _basename_cmd(cmd.split()[0] if cmd else "")
        elif kind == "User_Alias":
            if piece.startswith("%:"):
                mem["type"] = "netgroup"
                mem["name"] = piece[2:]
            elif piece.startswith("%"):
                mem["type"] = "group"
                mem["name"] = piece[1:]
            elif piece.startswith("+"):
                mem["type"] = "netgroup"
                mem["name"] = piece[1:]
            elif piece.startswith("#") and piece[1:].isdigit():
                mem["type"] = "uid"
                mem["name"] = piece[1:]
            elif _ALIAS_NAME_RE.match(piece):
                mem["type"] = "alias"
                mem["name"] = piece
            else:
                mem["type"] = "user"
                mem["name"] = piece
        elif kind == "Host_Alias":
            if piece.startswith("+"):
                mem["type"] = "netgroup"
                mem["name"] = piece[1:]
            elif _ALIAS_NAME_RE.match(piece):
                mem["type"] = "alias"
                mem["name"] = piece
            else:
                mem["type"] = "host"
                mem["name"] = piece
        elif kind == "Runas_Alias":
            if piece.startswith("%"):
                mem["type"] = "group"
                mem["name"] = piece.lstrip("%")
            elif piece.startswith("#") and piece[1:].lstrip("-").isdigit():
                mem["type"] = "uid"
                mem["name"] = piece[1:]
            elif _ALIAS_NAME_RE.match(piece):
                mem["type"] = "alias"
                mem["name"] = piece
            else:
                mem["type"] = "user"
                mem["name"] = piece
        members.append(mem)
    return members

def parse_alias_line(line: str, source: str, lineno: int) -> List[Dict[str, Any]]:
    m = _ALIAS_KIND_RE.match(line)
    if not m:
        return []
    kind = m.group(1)
    kind = kind[0].upper() + kind[1:].replace("_a", "_A").replace("_A", "_A")
    for k in ("User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias"):
        if kind.lower() == k.lower():
            kind = k
            break
    rest = m.group(2)
    defs: List[Dict[str, Any]] = []
    for chunk in re.split(r"\s*:\s*(?=[A-Z][A-Z0-9_]*\s*=)", rest):
        chunk = chunk.strip()
        if not chunk:
            continue
        mm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", chunk)
        if not mm:
            continue
        name = mm.group(1)
        body = mm.group(2)
        defs.append({
            "kind": kind,
            "name": name,
            "members": parse_alias_members(kind, body),
            "raw": line,
            "source": source,
            "line": lineno,
            "valid_name": bool(_ALIAS_NAME_RE.match(name)),
        })
    return defs

# ── Parse user specifications ───────────────────────────────────

def _parse_user_list(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for piece in split_csv_respecting_quotes(text):
        piece = piece.strip()
        if not piece:
            continue
        neg = piece.startswith("!")
        if neg:
            piece = piece[1:].strip()
        entry: Dict[str, Any] = {"raw": piece, "negated": neg}
        if piece == "ALL":
            entry["type"] = "all"
            entry["name"] = "ALL"
        elif piece.startswith("%:"):
            entry["type"] = "netgroup"
            entry["name"] = piece[2:]
        elif piece.startswith("%"):
            entry["type"] = "group"
            entry["name"] = piece[1:]
        elif piece.startswith("+"):
            entry["type"] = "netgroup"
            entry["name"] = piece[1:]
        elif piece.startswith("#") and piece[1:].lstrip("-").isdigit():
            entry["type"] = "uid"
            entry["name"] = piece[1:]
        elif _ALIAS_NAME_RE.match(piece):
            entry["type"] = "alias"
            entry["name"] = piece
        else:
            entry["type"] = "user"
            entry["name"] = piece
        out.append(entry)
    return out

def _parse_host_list(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for piece in split_csv_respecting_quotes(text):
        piece = piece.strip()
        if not piece:
            continue
        neg = piece.startswith("!")
        if neg:
            piece = piece[1:].strip()
        entry: Dict[str, Any] = {"raw": piece, "negated": neg}
        if piece == "ALL":
            entry["type"] = "all"
            entry["name"] = "ALL"
        elif piece.startswith("+"):
            entry["type"] = "netgroup"
            entry["name"] = piece[1:]
        elif _ALIAS_NAME_RE.match(piece):
            entry["type"] = "alias"
            entry["name"] = piece
        else:
            entry["type"] = "host"
            entry["name"] = piece
        out.append(entry)
    return out

def _parse_runas(text: str) -> Dict[str, Any]:
    text = text.strip()
    if not (text.startswith("(") and text.endswith(")")):
        return {"users": [{"type": "user", "name": "root", "raw": "root", "negated": False}],
                "groups": [], "raw": "(root)"}
    inner = text[1:-1].strip()
    if not inner:
        return {"users": [{"type": "user", "name": "root", "raw": "root", "negated": False}],
                "groups": [], "raw": "()"}
    users_s, groups_s = inner, ""
    if ":" in inner:
        # split on first colon not inside something exotic
        idx = inner.find(":")
        users_s, groups_s = inner[:idx], inner[idx + 1:]
    users = _parse_user_list(users_s) if users_s.strip() else []
    groups = _parse_user_list(groups_s) if groups_s.strip() else []
    for g in groups:
        if g.get("type") == "user":
            g["type"] = "group"
        elif g.get("type") == "group":
            pass
    return {"users": users, "groups": groups, "raw": text}

_TAG_SPLIT_RE = re.compile(r"(?<![\w/])(" + _TAG_RE.pattern[2:-3] + r"):(?=[^\s:])")


def _spread_tags(text: str) -> str:
    """'NOPASSWD:ALL' and '(ALL)ALL' with the blanks that sudo does not need."""
    text = re.sub(r"^(\([^)]*\))(?=\S)", r"\1 ", text.strip())
    while True:
        spread = _TAG_SPLIT_RE.sub(r"\1: ", text)
        if spread == text:
            return text
        text = spread


def _parse_cmnd_list(tokens: List[str]) -> List[Dict[str, Any]]:
    cmds: List[Dict[str, Any]] = []
    tags: List[str] = []
    options: Dict[str, str] = {}
    digest: Optional[str] = None
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if _TAG_RE.match(tok):
            tags.append(tok.rstrip(":").upper())
            i += 1
            continue
        om = _OPT_RE.match(tok)
        if om:
            options[om.group(1).upper()] = unquote(om.group(2))
            i += 1
            continue
        if _DIGEST_RE.match(tok):
            digest = tok
            i += 1
            continue
        # tokens were already split on whitespace; rebuild by consuming until ',' boundary
        rem = " ".join(tokens[i:])
        pieces = split_csv_respecting_quotes(rem)
        for piece in pieces:
            piece = piece.strip()
            if not piece:
                continue
            subtoks = tokenize_ws(piece)
            local_tags = list(tags)
            local_opts = dict(options)
            local_dig = digest
            j = 0
            while j < len(subtoks):
                st = subtoks[j]
                if _TAG_RE.match(st):
                    local_tags.append(st.rstrip(":").upper())
                    j += 1
                    continue
                om2 = _OPT_RE.match(st)
                if om2:
                    local_opts[om2.group(1).upper()] = unquote(om2.group(2))
                    j += 1
                    continue
                if _DIGEST_RE.match(st):
                    local_dig = st
                    j += 1
                    continue
                break
            cmd_str = " ".join(subtoks[j:]) if j < len(subtoks) else ""
            neg = False
            if cmd_str.startswith("!"):
                neg = True
                cmd_str = cmd_str[1:].strip()
            is_sudoedit = False
            base_cmd = cmd_str
            args = ""
            if cmd_str.lower().startswith("sudoedit"):
                is_sudoedit = True
                rest = cmd_str[8:].lstrip()
                path0 = "sudoedit"
                args = rest
            else:
                parts = tokenize_ws(cmd_str)
                if not parts:
                    path0 = ""
                    args = ""
                else:
                    path0 = unquote(parts[0])
                    args = " ".join(parts[1:])
            basen = "sudoedit" if is_sudoedit else _basename_cmd(path0)
            cmds.append({
                "raw": piece,
                "command": path0,
                "args": args,
                "basename": basen,
                "negated": neg,
                "tags": list(local_tags),
                "options": dict(local_opts),
                "digest": local_dig,
                "sudoedit": is_sudoedit,
                "is_all": path0.upper() == "ALL" or basen.upper() == "ALL",
                "has_wildcard": ("*" in path0 or "?" in path0 or "[" in path0
                                 or "*" in args or "?" in args),
                "absolute": path0.startswith("/") or path0.upper() == "ALL" or is_sudoedit,
            })
            tags = local_tags
            options = local_opts
            digest = local_dig
        break  # we consumed the remainder
    return cmds

def parse_userspec_line(line: str, source: str, lineno: int) -> Optional[Dict[str, Any]]:
    if "=" not in line:
        return None
    head = line.split(None, 1)[0] if line.split() else ""
    if head.lower().startswith("defaults") or head.lower().endswith("_alias"):
        return None
    left, right = line.split("=", 1)
    left = left.strip()
    right = right.strip()
    # Split left into tokens; hosts are the final contiguous non-user-looking? 
    # Simpler & correct for common cases: split on whitespace into two halves —
    # everything but the last CSV group is users, last is hosts.
    ltoks = tokenize_ws(left)
    if len(ltoks) < 2:
        return None
    hosts_s = ltoks[-1]
    users_s = " ".join(ltoks[:-1])
    runas = {"users": [{"type": "user", "name": "root", "raw": "root", "negated": False}],
             "groups": [], "raw": "(root)"}
    cmnd_tokens: List[str]
    rtoks = tokenize_ws(_spread_tags(right))
    if rtoks and rtoks[0].startswith("("):
        buf = rtoks[0]
        k = 1
        while ")" not in buf and k < len(rtoks):
            buf += " " + rtoks[k]
            k += 1
        if ")" in buf:
            runas = _parse_runas(buf)
            cmnd_tokens = rtoks[k:]
        else:
            cmnd_tokens = rtoks
    else:
        cmnd_tokens = rtoks
    commands = _parse_cmnd_list(cmnd_tokens)
    return {
        "kind": "User_Spec",
        "users": _parse_user_list(users_s),
        "hosts": _parse_host_list(hosts_s),
        "runas": runas,
        "commands": commands,
        "raw": line,
        "source": source,
        "line": lineno,
    }

# ── File loading & include resolution ───────────────────────────

def _file_meta(path: Path) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"path": str(path), "exists": path.exists(),
                            "mode": None, "uid": None, "gid": None, "size": None}
    try:
        st = path.stat()
        meta["mode"] = stat.S_IMODE(st.st_mode)
        meta["uid"] = st.st_uid
        meta["gid"] = st.st_gid
        meta["size"] = st.st_size
        meta["mode_oct"] = oct(meta["mode"])
        meta["writable_others"] = bool(meta["mode"] & stat.S_IWOTH)
        meta["writable_group"] = bool(meta["mode"] & stat.S_IWGRP)
        meta["world_readable"] = bool(meta["mode"] & stat.S_IROTH)
    except OSError:
        pass
    return meta

def _resolve_include(target: str, source_file: Path, root: Optional[Path]) -> Path:
    t = Path(unquote(target))
    if t.is_absolute():
        if root is not None:
            try:
                rel = t.relative_to("/")
                return (root / rel).resolve()
            except ValueError:
                return (root / t.name).resolve()
        return t
    return (source_file.parent / t).resolve()

def _list_includedir(dirpath: Path) -> List[Path]:
    if not dirpath.is_dir():
        return []
    out: List[Path] = []
    try:
        for p in sorted(dirpath.iterdir()):
            if not p.is_file():
                continue
            name = p.name
            if name.endswith("~") or "." in name:
                continue
            out.append(p)
        return out
    except OSError:
        return []

def _ignored_includedir_files(dirpath: Path) -> List[str]:
    if not dirpath.is_dir():
        return []
    ignored: List[str] = []
    try:
        for p in sorted(dirpath.iterdir()):
            if p.is_file() and (p.name.endswith("~") or "." in p.name):
                ignored.append(p.name)
    except OSError:
        pass
    return ignored

def load_sudoers_file(path: Path, policy: Dict[str, Any], root: Optional[Path],
                      depth: int = 0, max_depth: int = 8,
                      follow: bool = True) -> None:
    ap = str(path.resolve()) if path.exists() else str(path)
    if ap in policy["sources"]:
        policy["warnings"].append({"msg": "include cycle detected", "path": ap})
        policy["parse_errors"].append(make_finding(
            "SUDO-I003", evidence="cycle at " + ap, location=ap))
        return
    if depth > max_depth:
        policy["parse_errors"].append(make_finding(
            "SUDO-I003", evidence="depth " + str(depth) + " at " + ap, location=ap))
        return

    meta = _file_meta(path)
    policy["files"].append(meta)
    policy["sources"].append(ap)

    if not path.is_file():
        policy["parse_errors"].append(make_finding(
            "SUDO-I001", evidence="missing: " + ap, location=ap))
        return

    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        policy["parse_errors"].append(make_finding(
            "SUDO-I001", evidence="unreadable: " + ap + " (" + str(e) + ")",
            location=ap))
        return

    for lineno, text in join_continuations(raw):
        line = text.strip()
        if not line:
            continue
        im = _INCLUDE_RE.match(text)
        if im:
            kind = im.group(1).lower()
            target = im.group(2)
            resolved = _resolve_include(target, path, root)
            legacy = text.lstrip().startswith("#")
            entry = {"kind": kind, "target": target, "resolved": str(resolved),
                     "source": ap, "line": lineno, "legacy": legacy}
            policy["includes"].append(entry)
            if legacy:
                policy["parse_errors"].append(make_finding(
                    "SUDO-I005",
                    evidence=text.strip(),
                    location=ap + ":" + str(lineno)))
            if follow:
                if kind == "includedir":
                    ignored = _ignored_includedir_files(resolved)
                    if ignored:
                        policy["parse_errors"].append(make_finding(
                            "SUDO-I004",
                            evidence=", ".join(ignored[:12]),
                            location=str(resolved)))
                    for child in _list_includedir(resolved):
                        load_sudoers_file(child, policy, root, depth + 1,
                                          max_depth, follow)
                else:
                    load_sudoers_file(resolved, policy, root, depth + 1,
                                      max_depth, follow)
            continue

        if _is_comment_or_blank(text):
            continue

        if line.lower().startswith("defaults"):
            d = parse_defaults_line(line, ap, lineno)
            if d:
                policy["defaults"].append(d)
            else:
                policy["parse_errors"].append(make_finding(
                    "SUDO-P001", evidence=line, location=ap + ":" + str(lineno)))
            continue

        if re.match(r"^(User|Runas|Host|Cmnd)_Alias\b", line, re.I):
            defs = parse_alias_line(line, ap, lineno)
            if not defs:
                policy["parse_errors"].append(make_finding(
                    "SUDO-P001", evidence=line, location=ap + ":" + str(lineno)))
                continue
            for d in defs:
                bucket = policy["aliases"][d["kind"]]
                if d["name"] in bucket:
                    policy["parse_errors"].append(make_finding(
                        "SUDO-A004",
                        evidence=d["kind"] + " " + d["name"],
                        location=ap + ":" + str(lineno)))
                bucket[d["name"]] = d
                if not d["valid_name"]:
                    policy["parse_errors"].append(make_finding(
                        "SUDO-A005",
                        evidence=d["name"],
                        location=ap + ":" + str(lineno)))
            continue

        if "=" in line:
            spec = parse_userspec_line(line, ap, lineno)
            if spec:
                policy["rules"].append(spec)
            else:
                policy["parse_errors"].append(make_finding(
                    "SUDO-P001", evidence=line, location=ap + ":" + str(lineno)))
            continue

        policy["parse_errors"].append(make_finding(
            "SUDO-P001", evidence=line, location=ap + ":" + str(lineno)))

def load_policy(sudoers: Optional[str] = None, root: Optional[str] = None,
                follow: bool = True, max_depth: int = 8) -> Dict[str, Any]:
    policy = _empty_policy()
    root_p: Optional[Path] = Path(root).expanduser().resolve() if root else None
    if sudoers:
        main = Path(sudoers).expanduser()
    elif root_p is not None:
        cand = root_p / "etc" / "sudoers"
        main = cand if cand.exists() else root_p / "sudoers"
    else:
        main = Path("/etc/sudoers")
    policy["main"] = str(main)
    policy["root"] = str(root_p) if root_p else ""
    policy["loaded_at"] = stamp()
    load_sudoers_file(main, policy, root_p, 0, max_depth, follow)
    return policy
# ═══════════════════════════════════════════════════════════════
# ═══════════════════════════════════════════════════════════════

def resolve_cmnd_alias(name: str, aliases: Dict[str, Any],
                       seen: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    if seen is None:
        seen = set()
    if name in seen:
        return []
    seen.add(name)
    ad = aliases.get("Cmnd_Alias", {}).get(name)
    if not ad:
        return [{"raw": name, "command": name, "args": "", "basename": name.lower(),
                 "negated": False, "tags": [], "options": {}, "digest": None,
                 "sudoedit": False, "is_all": name.upper() == "ALL",
                 "has_wildcard": False, "absolute": name.startswith("/"),
                 "from_alias": name}]
    out: List[Dict[str, Any]] = []
    for m in ad.get("members", []):
        if m.get("type") == "command":
            cmd = m.get("command", "")
            basen = m.get("basename") or _basename_cmd(cmd.split()[0] if cmd else "")
            if _ALIAS_NAME_RE.match(cmd.split()[0] if cmd else ""):
                out.extend(resolve_cmnd_alias(cmd.split()[0], aliases, seen))
                continue
            parts = tokenize_ws(cmd)
            path0 = unquote(parts[0]) if parts else ""
            args = " ".join(parts[1:]) if len(parts) > 1 else ""
            out.append({
                "raw": m.get("raw", cmd), "command": path0, "args": args,
                "basename": _basename_cmd(path0), "negated": m.get("negated", False),
                "tags": [], "options": {}, "digest": m.get("digest"),
                "sudoedit": path0.lower() == "sudoedit" or basen == "sudoedit",
                "is_all": path0.upper() == "ALL",
                "has_wildcard": ("*" in path0 or "?" in path0 or "*" in args or "?" in args),
                "absolute": path0.startswith("/") or path0.upper() == "ALL",
                "from_alias": name,
            })
        else:
            n = m.get("name") or m.get("raw", "")
            if _ALIAS_NAME_RE.match(n):
                out.extend(resolve_cmnd_alias(n, aliases, seen))
    return out

def expand_rule_commands(rule: Dict[str, Any], aliases: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for c in rule.get("commands", []):
        path0 = c.get("command", "")
        if (not c.get("is_all") and _ALIAS_NAME_RE.match(path0)
                and path0 in aliases.get("Cmnd_Alias", {})):
            for exp in resolve_cmnd_alias(path0, aliases):
                merged = dict(exp)
                merged["tags"] = list(c.get("tags") or []) + list(exp.get("tags") or [])
                merged["options"] = dict(c.get("options") or {})
                merged["options"].update(exp.get("options") or {})
                if c.get("negated"):
                    merged["negated"] = not merged.get("negated", False)
                out.append(merged)
        else:
            out.append(c)
    return out

def users_label(users: List[Dict[str, Any]]) -> str:
    if not users:
        return "?"
    parts = []
    for u in users:
        pref = "!" if u.get("negated") else ""
        t = u.get("type")
        n = u.get("name") or u.get("raw", "")
        if t == "group":
            parts.append(pref + "%" + n)
        elif t == "all":
            parts.append(pref + "ALL")
        else:
            parts.append(pref + n)
    return ",".join(parts)

def runas_label(runas: Dict[str, Any]) -> str:
    return runas.get("raw") or "(root)"

def cmd_label(c: Dict[str, Any]) -> str:
    tags = "".join(t + ":" for t in c.get("tags") or [])
    neg = "!" if c.get("negated") else ""
    body = c.get("command", "")
    if c.get("args"):
        body = body + " " + c["args"]
    return tags + neg + body

def rule_fingerprint(rule: Dict[str, Any], cmd: Dict[str, Any]) -> str:
    return "|".join([
        users_label(rule.get("users", [])),
        ",".join(h.get("raw", "") for h in rule.get("hosts", [])),
        runas_label(rule.get("runas", {})),
        (cmd.get("command") or "") + " " + (cmd.get("args") or ""),
    ])

def rule_location(rule: Dict[str, Any]) -> str:
    return (rule.get("source") or "?") + ":" + str(rule.get("line") or "?")

# ═══════════════════════════════════════════════════════════════
# ═══════════════════════════════════════════════════════════════

def _has_tag(cmd: Dict[str, Any], tag: str) -> bool:
    tags = [t.upper() for t in (cmd.get("tags") or [])]
    family = {
        "NOPASSWD": ("PASSWD", "NOPASSWD"),
        "PASSWD": ("PASSWD", "NOPASSWD"),
        "SETENV": ("SETENV", "NOSETENV"),
        "NOSETENV": ("SETENV", "NOSETENV"),
        "NOEXEC": ("EXEC", "NOEXEC"),
        "EXEC": ("EXEC", "NOEXEC"),
        "LOG_INPUT": ("LOG_INPUT", "NOLOG_INPUT"),
        "LOG_OUTPUT": ("LOG_OUTPUT", "NOLOG_OUTPUT"),
    }
    fam = family.get(tag.upper(), (tag.upper(),))
    last = None
    for t in tags:
        if t in fam:
            last = t
    return last == tag.upper()

def _runas_is_root(runas: Dict[str, Any]) -> bool:
    users = runas.get("users") or []
    if not users:
        return True  # default root
    for u in users:
        if u.get("negated"):
            continue
        n = (u.get("name") or "").lower()
        if u.get("type") == "all" or n in ("root", "all", "0"):
            return True
        if u.get("type") == "uid" and n == "0":
            return True
    return False

def _runas_is_any(runas: Dict[str, Any]) -> bool:
    for u in runas.get("users") or []:
        if not u.get("negated") and (u.get("type") == "all"
                                     or (u.get("name") or "").upper() == "ALL"):
            return True
    for g in runas.get("groups") or []:
        if not g.get("negated") and (g.get("type") == "all"
                                     or (g.get("name") or "").upper() == "ALL"):
            return True
    return False

def _users_include_all(users: List[Dict[str, Any]]) -> bool:
    return any(not u.get("negated") and u.get("type") == "all" for u in users)

def _users_broad_group(users: List[Dict[str, Any]]) -> Optional[str]:
    for u in users:
        if u.get("negated"):
            continue
        if u.get("type") == "group" and (u.get("name") or "").lower() in _BROAD_GROUPS:
            return u.get("name")
    return None

def _path_looks_user_writable(path: str) -> bool:
    if not path or path.upper() == "ALL":
        return False
    low = path.lower()
    for pref in _WRITABLE_PREFIXES:
        if low.startswith(pref) or ("/" + pref.strip("/") + "/") in low:
            return True
    return False

def _path_is_sensitive(path: str) -> bool:
    if not path:
        return False
    low = path.lower()
    for s in _SENSITIVE_FILES:
        if low == s.rstrip("/").lower() or low.startswith(s.lower()):
            return True
    return False

def _check_file_writable(path: str, root: Optional[str]) -> Optional[str]:
    if not path or path.upper() == "ALL" or not path.startswith("/"):
        return None
    if any(ch in path for ch in "*?["):
        return None
    p = Path(path)
    if root:
        try:
            p = Path(root) / path.lstrip("/")
        except Exception:
            return None
    try:
        if not p.exists():
            parent = p.parent
            if parent.is_dir():
                st = parent.stat()
                if st.st_uid != 0 and (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
                    return "parent dir " + str(parent) + " writable by non-root"
            return None
        st = p.stat()
        mode = stat.S_IMODE(st.st_mode)
        if mode & stat.S_IWOTH:
            return "world-writable (" + oct(mode) + ")"
        if mode & stat.S_IWGRP and st.st_gid != 0:
            return "group-writable by gid " + str(st.st_gid)
        if st.st_uid != 0:
            return "owned by uid " + str(st.st_uid) + " (not root)"
        cur = p.parent
        for _ in range(8):
            if not cur or str(cur) == cur.root:
                break
            try:
                pst = cur.stat()
            except OSError:
                break
            pm = stat.S_IMODE(pst.st_mode)
            if pm & stat.S_IWOTH and not (pm & stat.S_ISVTX):
                return "parent " + str(cur) + " is world-writable without sticky bit"
            if pst.st_uid != 0 and (pm & (stat.S_IWUSR | stat.S_IWGRP)):
                return "parent " + str(cur) + " owned/writable by non-root"
            cur = cur.parent
    except OSError:
        return None
    return None

def audit_defaults(policy: Dict[str, Any], findings: List[Dict[str, str]]) -> None:
    effective: Dict[str, Dict[str, Any]] = {}  # name → last option entry (+ meta)
    seen_opts: Dict[str, List[Tuple[Any, str]]] = {}  # for conflict detection

    for d in policy.get("defaults", []):
        loc = (d.get("source") or "?") + ":" + str(d.get("line") or "?")
        scope = d.get("scope", "global")
        for opt in d.get("options", []):
            name = (opt.get("name") or "").lower()
            if not name:
                continue
            key = name + "|" + scope + "|" + (d.get("scope_value") or "")
            seen_opts.setdefault(key, []).append((opt.get("value"), loc))
            if name not in DEFAULTS_KB:
                findings.append(make_finding(
                    "SUDO-D016", evidence=opt.get("raw", name), location=loc))
            if scope == "global":
                effective[name] = {
                    "opt": opt, "location": loc, "scope": scope,
                }

            if name == "authenticate" and opt.get("negated"):
                findings.append(make_finding(
                    "SUDO-D004",
                    evidence="Defaults" + ("!" + d["scope_value"] if scope != "global"
                                           else "") + " !authenticate",
                    location=loc))
            if name == "setenv" and not opt.get("negated") and opt.get("op") == "flag":
                findings.append(make_finding(
                    "SUDO-D004",  # reuse critical auth-bypass class via SETENV global
                    evidence="Defaults setenv (global SETENV)",
                    location=loc,
                    override_sev="critical",
                    extra_fix="Remove 'Defaults setenv'."))
            if name == "env_reset" and opt.get("negated"):
                findings.append(make_finding(
                    "SUDO-D001", evidence="!env_reset", location=loc))
            if name == "env_keep" and opt.get("op") in ("assign", "append"):
                val = str(opt.get("value") or "")
                for tok in re.split(r"[\s,]+", val):
                    tok = tok.strip().strip("\"'")
                    if not tok:
                        continue
                    up = tok.upper()
                    for danger, why in DANGEROUS_ENV.items():
                        if danger.endswith("*"):
                            if up.startswith(danger[:-1]):
                                findings.append(make_finding(
                                    "SUDO-D005",
                                    evidence="env_keep += " + tok + " (" + why + ")",
                                    location=loc))
                                break
                        elif up == danger.upper():
                            findings.append(make_finding(
                                "SUDO-D005",
                                evidence="env_keep += " + tok + " (" + why + ")",
                                location=loc))
                            break
            if name == "secure_path" and opt.get("op") == "assign":
                val = str(opt.get("value") or "")
                for part in val.split(":"):
                    part = part.strip()
                    if part == "" or part == "." or part.startswith("./"):
                        findings.append(make_finding(
                            "SUDO-D003",
                            evidence="secure_path contains empty/relative entry",
                            location=loc))
                    elif _path_looks_user_writable(part if part.endswith("/")
                                                    else part + "/"):
                        findings.append(make_finding(
                            "SUDO-D003",
                            evidence="secure_path entry '" + part + "' looks user-writable",
                            location=loc))
            if name == "timestamp_timeout" and opt.get("op") == "assign":
                try:
                    mins = float(str(opt.get("value")))
                    if mins < 0 or mins > 15:
                        findings.append(make_finding(
                            "SUDO-D006",
                            evidence="timestamp_timeout=" + str(opt.get("value")),
                            location=loc))
                except (TypeError, ValueError):
                    pass
            if name == "timestamp_type" and str(opt.get("value") or "").lower() == "global":
                findings.append(make_finding(
                    "SUDO-D007", evidence="timestamp_type=global", location=loc))
            if name == "tty_tickets" and opt.get("negated"):
                findings.append(make_finding(
                    "SUDO-D007", evidence="!tty_tickets", location=loc))
            if name == "pwfeedback" and not opt.get("negated"):
                findings.append(make_finding(
                    "SUDO-D011", evidence="pwfeedback", location=loc))
            if name == "insults" and not opt.get("negated"):
                findings.append(make_finding(
                    "SUDO-D010", evidence="insults", location=loc))
            if name in ("sudoedit_follow",) and not opt.get("negated"):
                findings.append(make_finding(
                    "SUDO-D015", evidence="sudoedit_follow", location=loc))
            if name == "sudoedit_checkdir" and opt.get("negated"):
                findings.append(make_finding(
                    "SUDO-D015", evidence="!sudoedit_checkdir", location=loc))
            if name in ("closefrom_override", "env_editor") and not opt.get("negated"):
                findings.append(make_finding(
                    "SUDO-D018", evidence=name, location=loc))
            if name == "passwd_tries" and opt.get("op") == "assign":
                try:
                    if int(str(opt.get("value"))) > 5:
                        findings.append(make_finding(
                            "SUDO-D013",
                            evidence="passwd_tries=" + str(opt.get("value")),
                            location=loc))
                except (TypeError, ValueError):
                    pass
            if name in ("targetpw", "rootpw", "runaspw") and not opt.get("negated"):
                findings.append(make_finding(
                    "SUDO-D014", evidence=name, location=loc))
            if name == "env_delete" and opt.get("op") == "remove":
                findings.append(make_finding(
                    "SUDO-D012",
                    evidence="env_delete -= " + str(opt.get("value")),
                    location=loc))

    if "env_reset" not in effective:
        findings.append(make_finding(
            "SUDO-D001",
            evidence="no 'Defaults env_reset' found (rely on compile-time default)",
            location=policy.get("main", ""),
            override_sev="low"))
    elif effective["env_reset"]["opt"].get("negated"):
        pass  # already flagged above

    if "secure_path" not in effective:
        findings.append(make_finding(
            "SUDO-D002",
            evidence="no Defaults secure_path",
            location=policy.get("main", "")))
    if "use_pty" not in effective or effective.get("use_pty", {}).get("opt", {}).get("negated"):
        if "use_pty" not in effective:
            findings.append(make_finding(
                "SUDO-D008",
                evidence="no Defaults use_pty",
                location=policy.get("main", "")))
    has_log = any(k in effective for k in ("logfile", "syslog", "log_output", "log_input"))
    if not has_log:
        findings.append(make_finding(
            "SUDO-D009",
            evidence="no logfile / syslog / log_output Defaults",
            location=policy.get("main", "")))

    for key, vals in seen_opts.items():
        if len(vals) < 2:
            continue
        uniq = {str(v[0]) for v in vals}
        if len(uniq) > 1:
            findings.append(make_finding(
                "SUDO-C004",
                evidence=key.split("|")[0] + " set to " + " vs ".join(sorted(uniq)),
                location=", ".join(v[1] for v in vals)))

def audit_aliases(policy: Dict[str, Any], findings: List[Dict[str, str]]) -> None:
    aliases = policy.get("aliases", {})
    used: Set[str] = set()

    for rule in policy.get("rules", []):
        for u in rule.get("users", []):
            if u.get("type") == "alias":
                used.add("User_Alias:" + (u.get("name") or ""))
        for h in rule.get("hosts", []):
            if h.get("type") == "alias":
                used.add("Host_Alias:" + (h.get("name") or ""))
        for u in (rule.get("runas") or {}).get("users", []):
            if u.get("type") == "alias":
                used.add("Runas_Alias:" + (u.get("name") or ""))
        for c in rule.get("commands", []):
            path0 = c.get("command") or ""
            if _ALIAS_NAME_RE.match(path0) and path0 != "ALL":
                used.add("Cmnd_Alias:" + path0)

    for kind, bucket in aliases.items():
        for name, ad in bucket.items():
            loc = (ad.get("source") or "?") + ":" + str(ad.get("line") or "?")
            if kind == "Cmnd_Alias":
                members = resolve_cmnd_alias(name, aliases)
                reasons = []
                for m in members:
                    if m.get("is_all"):
                        reasons.append("contains ALL")
                    basen = m.get("basename") or ""
                    if basen in _SHELL_NAMES:
                        reasons.append("contains shell '" + basen + "'")
                    if basen in GTFO and GTFO[basen][0] in _ESCAPE_CLASSES:
                        reasons.append("contains escape-prone '" + basen + "'")
                    if m.get("has_wildcard"):
                        reasons.append("contains wildcard")
                for mem in ad.get("members", []):
                    if (mem.get("command") or mem.get("raw") or "").upper() == "ALL":
                        reasons.append("member ALL")
                if reasons:
                    findings.append(make_finding(
                        "SUDO-A001",
                        evidence=kind + " " + name + ": " + "; ".join(sorted(set(reasons))),
                        location=loc))
                for mem in ad.get("members", []):
                    ref = mem.get("name") or ""
                    if not ref and mem.get("type") == "command":
                        tok = (mem.get("command") or "").split()[0] if mem.get("command") else ""
                        if _ALIAS_NAME_RE.match(tok):
                            ref = tok
                    if ref == name:
                        findings.append(make_finding(
                            "SUDO-A004",
                            evidence=kind + " " + name + " references itself",
                            location=loc))
            key = kind + ":" + name
            if key not in used:
                referred = False
                for k2, b2 in aliases.items():
                    for n2, ad2 in b2.items():
                        if n2 == name and k2 == kind:
                            continue
                        for mem in ad2.get("members", []):
                            if (mem.get("name") == name
                                    or (mem.get("command") or "").split()[:1] == [name]):
                                referred = True
                if not referred:
                    findings.append(make_finding(
                        "SUDO-A002",
                        evidence=kind + " " + name,
                        location=loc))

    for ref in used:
        kind, _, name = ref.partition(":")
        if name and name not in aliases.get(kind, {}):
            findings.append(make_finding(
                "SUDO-A003",
                evidence=ref,
                location=policy.get("main", "")))

def audit_includes_and_files(policy: Dict[str, Any], findings: List[Dict[str, str]]) -> None:
    root = policy.get("root") or None
    for fmeta in policy.get("files", []):
        path = fmeta.get("path") or ""
        if not fmeta.get("exists"):
            continue
        mode = fmeta.get("mode")
        uid = fmeta.get("uid")
        if mode is None:
            continue
        if root:
            if fmeta.get("writable_others") or fmeta.get("writable_group"):
                findings.append(make_finding(
                    "SUDO-I002",
                    evidence=path + " mode " + str(fmeta.get("mode_oct"))
                             + " (writable by group/other)",
                    location=path))
        else:
            bad = False
            reason = []
            if uid not in (0, None) and uid != 0:
                bad = True
                reason.append("uid=" + str(uid))
            if mode & (stat.S_IWOTH | stat.S_IWGRP):
                bad = True
                reason.append("mode=" + str(fmeta.get("mode_oct")))
            if mode & 0o177:  # any exec or other-write/other-read? allow 0440
                if mode not in (0o440, 0o400, 0o640, 0o600, 0o444, 0o400):
                    if mode & (stat.S_IWOTH | stat.S_IWGRP):
                        bad = True
            if bad:
                findings.append(make_finding(
                    "SUDO-I002",
                    evidence=", ".join(reason),
                    location=path))

def audit_rules(policy: Dict[str, Any], findings: List[Dict[str, str]]) -> None:
    aliases = policy.get("aliases", {})
    root = policy.get("root") or None
    seen: Dict[str, List[Tuple[Dict[str, Any], Dict[str, Any]]]] = {}

    if not policy.get("rules"):
        findings.append(make_finding(
            "SUDO-P002",
            evidence="0 user specifications",
            location=policy.get("main", "")))

    for rule in policy.get("rules", []):
        if all(u.get("name") in ("root", "0") and not u.get("negated") for u in rule.get("users", [])):
            continue                    # a rule for root grants nothing root does not have
        loc = rule_location(rule)
        users = rule.get("users") or []
        hosts = rule.get("hosts") or []
        runas = rule.get("runas") or {}
        ulabel = users_label(users)
        rlabel = runas_label(runas)

        if _users_include_all(users):
            findings.append(make_finding(
                "SUDO-R032",
                evidence=ulabel + " ...",
                location=loc))
        bg = _users_broad_group(users)
        if bg:
            findings.append(make_finding(
                "SUDO-R024",
                evidence="%" + bg + " in " + ulabel,
                location=loc))
        if any(not h.get("negated") and h.get("type") == "all" for h in hosts):
            findings.append(make_finding(
                "SUDO-R023",
                evidence=ulabel + " ALL = ...",
                location=loc))
        if _runas_is_any(runas):
            findings.append(make_finding(
                "SUDO-R012",
                evidence=ulabel + " ... = " + rlabel,
                location=loc))

        cmds = expand_rule_commands(rule, aliases)
        for c in cmds:
            if c.get("negated"):
                if any(x.get("is_all") and not x.get("negated") for x in cmds):
                    findings.append(make_finding(
                        "SUDO-R016",
                        evidence=cmd_label(c) + " (alongside ALL)",
                        location=loc))
                continue

            clabel = cmd_label(c)
            tags = c.get("tags") or []
            basen = (c.get("basename") or "").lower()
            is_all = c.get("is_all")
            nopass = _has_tag(c, "NOPASSWD")
            setenv = _has_tag(c, "SETENV")
            noexec = _has_tag(c, "NOEXEC")
            exec_tag = _has_tag(c, "EXEC")
            as_root = _runas_is_root(runas)

            fp = rule_fingerprint(rule, c)
            seen.setdefault(fp, []).append((rule, c))

            if is_all and as_root:
                if nopass:
                    findings.append(make_finding(
                        "SUDO-R001",
                        evidence=ulabel + " ALL = " + rlabel + " NOPASSWD: ALL",
                        location=loc))
                else:
                    findings.append(make_finding(
                        "SUDO-R002",
                        evidence=ulabel + " ALL = " + rlabel + " ALL",
                        location=loc))

            if setenv and is_all:
                findings.append(make_finding(
                    "SUDO-R003",
                    evidence=ulabel + " ... SETENV: ALL",
                    location=loc))
            elif setenv:
                findings.append(make_finding(
                    "SUDO-R004",
                    evidence=clabel,
                    location=loc))

            if basen in _SHELL_NAMES or basen in ("su", "sudo", "doas", "pkexec"):
                findings.append(make_finding(
                    "SUDO-R007",
                    evidence=clabel,
                    location=loc))

            if basen in GTFO and GTFO[basen][0] in _ESCAPE_CLASSES:
                klass, tech = GTFO[basen]
                if klass != "shell":  # shells already covered by R007
                    rid = "SUDO-R006" if nopass else "SUDO-R005"
                    findings.append(make_finding(
                        rid,
                        evidence=clabel + "  [" + klass + ": " + tech + "]",
                        location=loc))
                if klass in ("editor", "pager") and not noexec:
                    findings.append(make_finding(
                        "SUDO-R017",
                        evidence=clabel,
                        location=loc))

            if exec_tag:
                findings.append(make_finding(
                    "SUDO-R018",
                    evidence=clabel,
                    location=loc))

            if c.get("has_wildcard") and not is_all:
                findings.append(make_finding(
                    "SUDO-R008",
                    evidence=clabel,
                    location=loc))

            if not c.get("absolute") and not is_all and basen:
                if not _ALIAS_NAME_RE.match(c.get("command") or ""):
                    findings.append(make_finding(
                        "SUDO-R009",
                        evidence=clabel,
                        location=loc))

            cmdpath = c.get("command") or ""
            if _path_looks_user_writable(cmdpath):
                findings.append(make_finding(
                    "SUDO-R011",
                    evidence=clabel,
                    location=loc))
            reason = _check_file_writable(cmdpath, root)
            if reason:
                findings.append(make_finding(
                    "SUDO-R010",
                    evidence=clabel + " — " + reason,
                    location=loc))

            if c.get("sudoedit") or basen == "sudoedit":
                args = c.get("args") or ""
                if any(ch in args for ch in "*?[") or not args:
                    findings.append(make_finding(
                        "SUDO-R013",
                        evidence=clabel,
                        location=loc))
                for tok in tokenize_ws(args):
                    t = unquote(tok)
                    if _path_is_sensitive(t) or t.startswith("/etc/sudoers"):
                        findings.append(make_finding(
                            "SUDO-R015",
                            evidence=clabel,
                            location=loc))
                    if _path_looks_user_writable(t):
                        findings.append(make_finding(
                            "SUDO-R013",
                            evidence=clabel + " (user-writable target)",
                            location=loc))
            if basen == "visudo" or cmdpath.rstrip("/").endswith("/sudoers"):
                findings.append(make_finding(
                    "SUDO-R014",
                    evidence=clabel,
                    location=loc))
            if basen in _EDITORS:
                args = c.get("args") or ""
                for tok in tokenize_ws(args):
                    if _path_is_sensitive(unquote(tok)):
                        findings.append(make_finding(
                            "SUDO-R015",
                            evidence=clabel,
                            location=loc))
                        break
                if any(x in (c.get("args") or "") for x in
                       ("/etc/sudoers", "sudoers")):
                    findings.append(make_finding(
                        "SUDO-R014",
                        evidence=clabel,
                        location=loc))

            if basen in _CONTAINER:
                findings.append(make_finding(
                    "SUDO-R020",
                    evidence=clabel,
                    location=loc))
            if basen in _PKG_TOOLS:
                findings.append(make_finding(
                    "SUDO-R021",
                    evidence=clabel,
                    location=loc))
            if basen in _FILE_TOOLS and not (c.get("args") or "").strip():
                findings.append(make_finding(
                    "SUDO-R022",
                    evidence=clabel + " (no pinned arguments)",
                    location=loc))
            elif basen in _FILE_TOOLS:
                findings.append(make_finding(
                    "SUDO-R022",
                    evidence=clabel,
                    location=loc,
                    override_sev="low"))
            if basen in _NET_TOOLS:
                findings.append(make_finding(
                    "SUDO-R030",
                    evidence=clabel,
                    location=loc))

            if basen in _FREE_ARG_RISK and not (c.get("args") or "").strip() and not is_all:
                findings.append(make_finding(
                    "SUDO-R019",
                    evidence=clabel,
                    location=loc))

            tagset = {t.upper() for t in tags}
            if "NOPASSWD" in tagset and "PASSWD" in tagset:
                findings.append(make_finding(
                    "SUDO-R028",
                    evidence=clabel,
                    location=loc))

            if _has_tag(c, "LOG_INPUT") or _has_tag(c, "LOG_OUTPUT"):
                findings.append(make_finding(
                    "SUDO-R025",
                    evidence=clabel,
                    location=loc))

            opts = c.get("options") or {}
            if any(k in opts for k in ("CHROOT", "CWD")):
                findings.append(make_finding(
                    "SUDO-R031",
                    evidence=clabel + " " + str(opts),
                    location=loc))

            if basen in _INTERPRETERS and (c.get("args") or ""):
                args = c.get("args") or ""
                for tok in tokenize_ws(args):
                    t = unquote(tok)
                    if t.startswith("-"):
                        continue
                    if t.endswith(_SCRIPT_EXT) or "/" in t:
                        findings.append(make_finding(
                            "SUDO-R027",
                            evidence=clabel,
                            location=loc))
                        if not c.get("digest"):
                            findings.append(make_finding(
                                "SUDO-R026",
                                evidence=clabel,
                                location=loc))
                        break

            if as_root:
                for tok in tokenize_ws(c.get("args") or ""):
                    t = unquote(tok)
                    if _path_looks_user_writable(t):
                        findings.append(make_finding(
                            "SUDO-R029",
                            evidence=clabel,
                            location=loc))
                        break

    for fp, pairs in seen.items():
        if len(pairs) < 2:
            continue
        tag_sets = []
        for rule, c in pairs:
            tag_sets.append(tuple(sorted({t.upper() for t in (c.get("tags") or [])})))
        locs = [rule_location(r) for r, _ in pairs]
        if len(set(tag_sets)) == 1:
            findings.append(make_finding(
                "SUDO-C001",
                evidence=fp + "  ×" + str(len(pairs)),
                location=", ".join(locs)))
        else:
            findings.append(make_finding(
                "SUDO-C002",
                evidence=fp + " tags=" + " vs ".join("/".join(ts) or "(none)"
                                                      for ts in tag_sets),
                location=", ".join(locs)))

    rules = policy.get("rules") or []
    for i, rule in enumerate(rules):
        cmds = expand_rule_commands(rule, aliases)
        if not any(c.get("is_all") and not c.get("negated") for c in cmds):
            continue
        if not _runas_is_root(rule.get("runas") or {}):
            continue
        ul = users_label(rule.get("users") or [])
        for j in range(i):
            prev = rules[j]
            if users_label(prev.get("users") or []) == ul:
                prev_cmds = expand_rule_commands(prev, aliases)
                if prev_cmds and not any(c.get("is_all") for c in prev_cmds):
                    findings.append(make_finding(
                        "SUDO-C003",
                        evidence=ul + " narrow rule at " + rule_location(prev)
                                 + " shadowed by ALL at " + rule_location(rule),
                        location=rule_location(rule)))

def dedupe_findings(findings: List[Dict[str, str]]) -> List[Dict[str, str]]:
    seen: Set[Tuple[str, str, str]] = set()
    out: List[Dict[str, str]] = []
    for f in findings:
        key = (f.get("id", ""), f.get("evidence", ""), f.get("location", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out

def score_findings(findings: List[Dict[str, str]]) -> Tuple[Dict[str, int], int, str]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1

    score = 100
    for f in findings:
        if f.get("severity") == "pass":
            continue
        score -= _SEV_PENALTY.get(f.get("severity", "info"), 0)
    score = max(0, min(100, score))
    grade = _letter(score)
    if counts.get("critical", 0) > 0 and grade in ("A+", "A", "B", "C"):
        grade = "E"
    elif counts.get("high", 0) >= 4 and grade in ("A+", "A", "B"):
        grade = "D"
    return counts, score, grade

def audit_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    findings.extend(policy.get("parse_errors") or [])
    audit_includes_and_files(policy, findings)
    audit_defaults(policy, findings)
    audit_aliases(policy, findings)
    audit_rules(policy, findings)
    findings = dedupe_findings(findings)

    counts, score, grade = score_findings(findings)
    report = {
        "tool": "OSudoAudit",
        "version": __version__,
        "generated": stamp(),
        "main": policy.get("main", ""),
        "root": policy.get("root", ""),
        "files_scanned": len(policy.get("sources") or []),
        "sources": list(policy.get("sources") or []),
        "counts": {
            "defaults": len(policy.get("defaults") or []),
            "aliases": sum(len(v) for v in (policy.get("aliases") or {}).values()),
            "rules": len(policy.get("rules") or []),
            "includes": len(policy.get("includes") or []),
        },
        "severity_counts": counts,
        "score": score,
        "grade": grade,
        "findings": findings,
        "policy": policy,
    }
    return report

def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 85: return "A"
    if score >= 75: return "B"
    if score >= 65: return "C"
    if score >= 50: return "D"
    if score >= 35: return "E"
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))
