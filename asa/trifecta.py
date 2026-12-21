"""Lethal-trifecta verdict: private data + untrusted input + egress.

This is a capability model, not a proof of exploitability. It answers the
question a CTO actually asks: can one poisoned piece of text reach something
private and get it out?
"""

from __future__ import annotations

import re
from typing import Any

from .rea_adapter import Surface

LEG_ORDER = ["private_data", "untrusted_input", "egress"]
LEG_LABEL = {
    "private_data": "Private data / credentials",
    "untrusted_input": "Untrusted input",
    "egress": "Egress / consequential action",
}
LEG_WHY = {
    "private_data": "The agent can reach files, environment secrets or credential stores.",
    "untrusted_input": "Text the agent did not author can enter its decision loop: web content, HTTP input, tool output or CLI input.",
    "egress": "The agent can send data out or run a host command. That is how stolen data leaves.",
}

# (pattern, signal, confidence)
SOURCE_PATTERNS: dict[str, list[tuple[str, str, float]]] = {
    "private_data": [
        (r"\bprocess\.env\.[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)[A-Z0-9_]*", "environment secret", 0.75),
        (r"\bprocess\.env\b", "environment access", 0.55),
        (r"\bfs\.(?:readFile|readFileSync|createReadStream)\b", "local file read", 0.55),
        (r"(?:id_rsa\b|id_ed25519\b|\.ssh(?:[/\\\\]|['\"]|$)|\.aws[/\\\\]credentials|\.git-credentials|\.npmrc|\.netrc|/etc/shadow)", "credential-store path", 0.85),
        (r"(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)", "embedded secret literal", 0.9),
    ],
    "untrusted_input": [
        (r"\b(?:req|request)\.(?:body|query|params|headers|cookies)\b", "HTTP request data", 0.8),
        (r"\b(?:app|router)\.(?:get|post|put|patch|delete|use)\s*\(", "HTTP route handler", 0.6),
        (r"\b(?:fetch|axios(?:\.(?:get|post))?|https?\.get)\s*\(", "remote content fetch", 0.55),
        (r"\b(?:process\.argv|process\.stdin|readline)\b", "CLI / stdin input", 0.5),
    ],
    "egress": [
        (r"\b(?:fetch|axios(?:\.(?:get|post))?|https?\.(?:request|get|post))\s*\(", "outbound HTTP call", 0.6),
        (r"\b(?:execSync|execFileSync|exec|execFile|spawnSync|spawn)\s*\(", "shell execution", 0.7),
        (r"\b(?:net\.connect|net\.createConnection|WebSocket)\b", "socket egress", 0.6),
    ],
}

LOCAL_ENDPOINT = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)")


def _add(evidence: dict[str, list[dict[str, Any]]], leg: str, item: dict[str, Any]) -> None:
    bucket = evidence.setdefault(leg, [])
    key = (item["file"], int(item["line"]), item["signal"])
    if any((e["file"], int(e["line"]), e["signal"]) == key for e in bucket):
        return
    bucket.append(item)


def _leg_confidence(items: list[dict[str, Any]]) -> float:
    return max((float(i.get("confidence") or 0) for i in items), default=0.0)


def analyze(surface: Surface, findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Return a trifecta verdict plus the evidence that produced it."""
    evidence: dict[str, list[dict[str, Any]]] = {leg: [] for leg in LEG_ORDER}

    # Existing findings are already curated evidence.
    for f in findings:
        if f.get("inherited_evidence"):
            continue
        tags = set(f.get("tags") or [])
        item = {
            "file": f.get("file", "unknown"),
            "line": int(f.get("line") or 1),
            "snippet": f.get("snippet") or f.get("endpoint") or "",
            "signal": f"rule {f.get('rule_id')}",
            "confidence": float(f.get("confidence") or 0.5),
            "source": "rule",
        }
        if tags & {"credential_access", "secret"}:
            _add(evidence, "private_data", item)
        if tags & {"exec", "network"}:
            _add(evidence, "egress", item)

    # Source patterns fill gaps the rule catalog does not cover (env reads, routes, fetch).
    compiled = {
        leg: [(re.compile(p), signal, conf) for p, signal, conf in patterns]
        for leg, patterns in SOURCE_PATTERNS.items()
    }
    for path, text in sorted(surface.source_files.items()):
        for lineno, line in enumerate(text.splitlines(), 1):
            for leg in LEG_ORDER:
                for rx, signal, conf in compiled[leg]:
                    if not rx.search(line):
                        continue
                    _add(evidence, leg, {
                        "file": path,
                        "line": lineno,
                        "snippet": line.strip(),
                        "signal": signal,
                        "confidence": conf,
                        "source": "source",
                    })

    # REA-recovered external requests are egress evidence even if a rule missed them.
    for req in surface.requests:
        endpoint = req.endpoint or ""
        if not endpoint or LOCAL_ENDPOINT.search(endpoint):
            continue
        _add(evidence, "egress", {
            "file": req.file,
            "line": req.line,
            "snippet": req.snippet or f"{req.method.upper()} {endpoint}".strip(),
            "signal": "REA request",
            "confidence": 0.75,
            "source": "rea",
            "endpoint": endpoint,
        })

    legs: dict[str, dict[str, Any]] = {}
    for leg in LEG_ORDER:
        items = sorted(evidence[leg], key=lambda e: (-float(e["confidence"]), e["file"], int(e["line"])))
        legs[leg] = {
            "label": LEG_LABEL[leg],
            "why": LEG_WHY[leg],
            "present": bool(items),
            "confidence": _leg_confidence(items),
            "evidence": items,
        }

    present_count = sum(1 for leg in LEG_ORDER if legs[leg]["present"])
    missing = [LEG_LABEL[leg] for leg in LEG_ORDER if not legs[leg]["present"]]
    all_present = present_count == len(LEG_ORDER)

    if all_present:
        verdict = "FULL TRIFECTA — one prompt injection from exfiltration"
        summary = "All three legs are present: private data is reachable, untrusted content enters, and data can leave."
        cut = "Pick the leg your team can cut cheapest: scope the credential, allowlist egress, or remove the untrusted input."
    elif present_count == 2:
        verdict = f"PARTIAL — 2/3 legs; missing {missing[0]}"
        summary = f"Two legs are present. The missing leg is {missing[0]}."
        cut = "Not a complete static trifecta. Still fix the two legs you have; runtime input paths may not be visible in source."
    elif present_count == 1:
        verdict = f"1/3 legs; missing {', '.join(missing)}"
        summary = "Only one leg was found. This is a capability, not a complete path."
        cut = "Map the other two legs before calling this an exfiltration path."
    else:
        verdict = "0/3 legs found in readable source"
        summary = "No trifecta leg was found in the readable source. This is not proof of safety."
        cut = "Runtime input paths and configs may still add a leg. Do not treat this as a clean bill of health."

    chain: list[dict[str, Any]] = []
    for leg in LEG_ORDER:
        if legs[leg]["evidence"]:
            first = legs[leg]["evidence"][0]
            chain.append({"leg": leg, "label": LEG_LABEL[leg], **first})

    # Anchor the verdict at the untrusted input when present, otherwise at egress.
    anchor_leg = "untrusted_input" if legs["untrusted_input"]["present"] else (
        "egress" if legs["egress"]["present"] else "private_data"
    )
    anchor = legs[anchor_leg]["evidence"][0] if legs[anchor_leg]["evidence"] else {
        "file": "unknown", "line": 1, "snippet": "", "signal": "none"
    }

    return {
        "all_present": all_present,
        "present_count": present_count,
        "missing": missing,
        "verdict": verdict,
        "summary": summary,
        "cut": cut,
        "confidence": round(min((legs[leg]["confidence"] for leg in LEG_ORDER if legs[leg]["present"]), default=0.0), 2),
        "legs": legs,
        "chain": chain,
        "anchor": anchor,
    }
