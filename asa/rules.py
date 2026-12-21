"""Own rule engine: evaluates declarative surface rules over REA evidence + source text."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .rea_adapter import Surface
from .trifecta import analyze as analyze_trifecta

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 1}
DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules" / "surface_rules.json"

CREDENTIAL_TAGS = {"credential_access", "secret"}
NETWORK_TAGS = {"network"}


@dataclass
class Rule:
    id: str
    title: str
    category: str
    severity: str
    confidence: float
    target: str
    why: str
    fix: str
    tags: list[str] = field(default_factory=list)
    pattern: str | None = None
    endpoint_pattern: str | None = None
    endpoint_exclude_pattern: str | None = None
    redact_match: bool = False


def load_rules(path: Path | None = None) -> list[Rule]:
    p = path or DEFAULT_RULES
    raw = json.loads(p.read_text(encoding="utf-8"))
    rules = []
    for r in raw:
        rules.append(
            Rule(
                id=r["id"],
                title=r["title"],
                category=r["category"],
                severity=str(r["severity"]).upper(),
                confidence=float(r.get("confidence", 0.5)),
                target=r["target"],
                why=r.get("why", ""),
                fix=r.get("fix", ""),
                tags=list(r.get("tags") or []),
                pattern=r.get("pattern"),
                endpoint_pattern=r.get("endpoint_pattern"),
                endpoint_exclude_pattern=r.get("endpoint_exclude_pattern"),
                redact_match=bool(r.get("redact_match")),
            )
        )
    return rules


def _redact(value: str) -> str:
    if len(value) <= 10:
        return "…[redacted]"
    return f"{value[:4]}…[redacted:{len(value)} chars]"


def _finding(rule: Rule, *, file: str, line: int, snippet: str, match: str | None = None,
             endpoint: str | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    snippet_clean = snippet.strip()
    if rule.redact_match and match:
        snippet_clean = snippet_clean.replace(match, _redact(match))
    inherit = rule.id in {"ASA-006", "ASA-010"}
    out: dict[str, Any] = {
        "rule_id": rule.id,
        "title": rule.title,
        "category": rule.category,
        "severity": rule.severity,
        "confidence": rule.confidence,
        "file": file,
        "line": line,
        "snippet": snippet_clean,
        "why": rule.why,
        "fix": rule.fix,
        "tags": list(rule.tags),
        "inherited_evidence": inherit,
    }
    if endpoint:
        out["endpoint"] = endpoint
    if extra:
        out.update(extra)
    return out


def _line_rules(rules: list[Rule], surface: Surface) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    compiled = [
        (r, re.compile(r.pattern or ""))
        for r in rules
        if r.target == "line" and r.pattern
    ]
    for path, text in sorted(surface.source_files.items()):
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule, rx in compiled:
                m = rx.search(line)
                if not m:
                    continue
                findings.append(
                    _finding(rule, file=path, line=lineno, snippet=line, match=m.group(0))
                )
    return findings


def _request_rules(rules: list[Rule], surface: Surface) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rule in rules:
        if rule.target != "request" or not rule.endpoint_pattern:
            continue
        inc = re.compile(rule.endpoint_pattern)
        exc = re.compile(rule.endpoint_exclude_pattern) if rule.endpoint_exclude_pattern else None
        for req in surface.requests:
            endpoint = req.endpoint or ""
            if not inc.search(endpoint):
                continue
            if exc and exc.search(endpoint):
                continue
            findings.append(
                _finding(
                    rule,
                    file=req.file,
                    line=req.line,
                    snippet=req.snippet or f"{req.method.upper()} {endpoint}".strip(),
                    endpoint=endpoint,
                    extra={"method": req.method, "rea_node_id": req.node_id},
                )
            )
    return findings


def _dedupe(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, int, str]] = set()
    out: list[dict[str, Any]] = []
    for f in findings:
        key = (f["rule_id"], f["file"], int(f["line"]), f.get("endpoint", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _chain_rules(rules: list[Rule], surface: Surface, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Cross-finding chain rules. MVP: credential access + external request in one file."""
    chain_rule = next((r for r in rules if r.id == "ASA-006"), None)
    if chain_rule is None:
        return []
    cred_by_file: dict[str, list[dict[str, Any]]] = {}
    net_by_file: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        if f.get("inherited_evidence"):
            continue
        tags = set(f.get("tags") or [])
        if tags & CREDENTIAL_TAGS:
            cred_by_file.setdefault(f["file"], []).append(f)
        if tags & NETWORK_TAGS and f.get("endpoint"):
            net_by_file.setdefault(f["file"], []).append(f)
    chains: list[dict[str, Any]] = []
    for path, nets in sorted(net_by_file.items()):
        creds = cred_by_file.get(path)
        if not creds:
            continue
        creds_sorted = sorted(creds, key=lambda x: (x["line"], x["rule_id"]))
        nets_sorted = sorted(nets, key=lambda x: (x["line"], x["rule_id"]))
        anchor = nets_sorted[0]
        endpoints = sorted({n["endpoint"] for n in nets_sorted if n.get("endpoint")})
        chain = [
            {"file": c["file"], "line": c["line"], "rule_id": c["rule_id"], "snippet": c["snippet"]}
            for c in creds_sorted
        ] + [
            {"file": anchor["file"], "line": anchor["line"], "rule_id": anchor["rule_id"], "snippet": anchor["snippet"]}
        ]
        chains.append(
            _finding(
                chain_rule,
                file=anchor["file"],
                line=anchor["line"],
                snippet=anchor["snippet"],
                endpoint=", ".join(endpoints),
                extra={
                    "evidence_chain": chain,
                    "endpoints": endpoints,
                    "trigger_rules": [c["rule_id"] for c in creds_sorted] + [anchor["rule_id"]],
                },
            )
        )
    return chains


def _sort_key(f: dict[str, Any]) -> tuple[int, str, int, str]:
    return (SEVERITY_ORDER.get(f["severity"], 9), f["file"], int(f["line"]), f["rule_id"])


def evaluate(surface: Surface, rules_path: Path | None = None) -> dict[str, Any]:
    rules = load_rules(rules_path)
    findings = _dedupe(_line_rules(rules, surface) + _request_rules(rules, surface))
    chains = _chain_rules(rules, surface, findings)
    trifecta = analyze_trifecta(surface, chains + findings)

    trifecta_finding: list[dict[str, Any]] = []
    trifecta_rule = next((r for r in rules if r.id == "ASA-010"), None)
    if trifecta["all_present"] and trifecta_rule is not None:
        anchor = trifecta["anchor"]
        trifecta_finding.append(
            _finding(
                trifecta_rule,
                file=anchor.get("file", "unknown"),
                line=int(anchor.get("line") or 1),
                snippet=anchor.get("snippet", ""),
                extra={
                    "evidence_chain": trifecta["chain"],
                    "legs": {
                        leg: {
                            "label": data["label"],
                            "present": data["present"],
                            "confidence": data["confidence"],
                        }
                        for leg, data in trifecta["legs"].items()
                    },
                    "trifecta": True,
                },
            )
        )

    all_findings = sorted(chains + findings + trifecta_finding, key=_sort_key)

    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in all_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    raw_score = sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in all_findings)
    score = min(100, raw_score)
    if counts["CRITICAL"]:
        level, recommendation = "CRITICAL", "DO NOT SHIP"
    elif counts["HIGH"]:
        level, recommendation = "HIGH", "FIX BEFORE PRODUCTION"
    elif counts["MEDIUM"] or counts["LOW"]:
        level, recommendation = "MEDIUM", "REVIEW"
    else:
        level, recommendation = "NONE", "NO STATIC FINDINGS"

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scanner": {"name": "Agent Surface Audit", "version": "0.2.0", "rule_count": len(rules)},
        "surface": surface.summary(),
        "trifecta": trifecta,
        "score": score,
        "severity": level,
        "recommendation": recommendation,
        "counts": counts,
        "findings": all_findings,
    }
