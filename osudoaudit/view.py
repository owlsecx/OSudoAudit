from __future__ import annotations

from typing import Any, Callable, Dict, List

from .parser import score_findings

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    where, _, line = str(f.get("location") or "").rpartition(":")
    if not line.isdigit():
        where, line = str(f.get("location") or ""), "0"
    return {"rule": f["id"], "severity": f["severity"], "title": f["title"], "file": where, "line": int(line),
            "target": "", "evidence": str(f.get("evidence") or ""), "detail": str(f.get("detail") or ""),
            "fix": str(f.get("fix") or ""), "refs": " / ".join(x for x in (f.get("cwe"), f.get("attack")) if x)}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    kept = [f for f in rep["findings"] if f["severity"] == "pass" or keep(_plain(f))]
    counts, score, grade = score_findings(kept)
    return dict(rep, findings=kept, severity_counts=counts, score=score, grade=grade)


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["generated"], "root": rep.get("root") or "", "score": rep["score"], "grade": rep["grade"],
            "targets": [["policy file", s, ""] for s in rep.get("sources") or []], "notes": []}
