"""Markdown client report generator for Agent Surface Audit."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

SEVERITY_LABEL = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Info"}
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def one_line(value: object, limit: int = 200) -> str:
    s = " ".join(str(value or "").split())
    s = s.replace("|", "\\|")
    if len(s) <= limit:
        return s
    return s[: limit - 1] + "…"


def code_inline(value: object, limit: int = 180) -> str:
    s = one_line(value, limit).replace("`", "'")
    return f"`{s}`"


def build_markdown(result: dict[str, Any], client: str, assessor: str, target: str) -> str:
    surface = result.get("surface") or {}
    findings = result.get("findings") or []
    counts = result.get("counts") or {}
    trifecta = result.get("trifecta") or {}
    score = result.get("score", 0)
    severity = result.get("severity", "NONE")
    recommendation = result.get("recommendation", "NO STATIC FINDINGS")
    date = datetime.now(timezone.utc).strftime("%d %b %Y")
    provider = surface.get("provider") or {}
    provider_label = f"{provider.get('name', 'REA')} v{provider.get('version', '?')}"
    stats = surface.get("statistics") or {}
    reqs = surface.get("requests") or []
    mod_refs = surface.get("module_refs") or []
    source_files = surface.get("source_files") or []
    limitations = surface.get("limitations") or []

    if severity == "CRITICAL":
        bottom = "Do not ship this artifact or connect it to production credentials until the critical exfiltration chain is broken."
    elif severity == "HIGH":
        bottom = "Fix the high-severity findings before this artifact touches production, client data or a real user account."
    elif findings:
        bottom = "No critical or high findings in this static pass. Review the items and still run runtime tests."
    else:
        bottom = "No findings in this static pass. That is not proof of safety: runtime behaviour was not tested."

    if trifecta.get("all_present"):
        bottom = "All three lethal-trifecta legs are present: private data, untrusted input and egress. " + bottom

    L: list[str] = []
    L.append(f"# Agent Surface Audit — {client}")
    L.append("")
    L.append(f"**Target:** `{target}`  ")
    L.append(f"**Subject:** `{surface.get('subject_name', 'unknown')}` · digest `{(surface.get('digest') or 'unknown')[:16]}…`  ")
    L.append(f"**Assessment date:** {date}  ")
    L.append(f"**Assessor:** {assessor}  ")
    L.append(f"**Evidence provider:** {provider_label} · static graph  ")
    L.append(f"**Rule engine:** Agent Surface Audit v{result.get('scanner', {}).get('version', '?')} · {result.get('scanner', {}).get('rule_count', '?')} rules  ")
    L.append("")
    L.append("---")
    L.append("")
    L.append("## 1. Bottom line")
    L.append("")
    L.append(f"> **Risk score {score}/100 · {severity} · recommendation: {recommendation}.** {bottom}")
    L.append("")
    L.append("| Severity | Findings |")
    L.append("|---|---:|")
    for sev in SEV_ORDER:
        if counts.get(sev):
            L.append(f"| {SEVERITY_LABEL[sev]} | {counts[sev]} |")
    L.append(f"| **Total** | **{len(findings)}** |")
    L.append("")
    L.append("What this means in practice:")
    L.append("")
    L.append("- **Exfiltration path** is the worst case here: one artifact both reaches a credential store and can send data out.")
    L.append("- **Command execution / dynamic code** is an agency failure: prompt-controlled text can become host actions.")
    L.append("- **Electron isolation / TLS** findings are blast-radius failures: one bad page or on-path attacker becomes host compromise.")
    L.append("- **Lethal trifecta** is the capability question: private data + untrusted input + egress. Two legs is a warning; three is a direct path.")
    L.append("- Static graph findings are leads, not proof of exploitability. Runtime testing is a separate step.")
    L.append("")
    L.append("---")
    L.append("")
    L.append("## 2. What REA recovered")
    L.append("")
    L.append("| Surface fact | Value |")
    L.append("|---|---|")
    L.append(f"| Target format | `{surface.get('target_format', 'unknown')}` |")
    L.append(f"| REA-inventoried JS/TS modules with source text | {len(source_files)} |")
    L.append(f"| Imported module specifiers | {len(mod_refs)}: {one_line(', '.join(m.get('specifier', '?') for m in mod_refs) or 'none', 140)} |")
    L.append(f"| Call sites recovered | {stats.get('visited_ast_nodes', '?')} AST nodes · {surface.get('call_sites', 0)} call sites |")
    L.append(f"| Outbound requests recovered | {len(reqs)} |")
    for r in reqs[:6]:
        L.append(f"| ↳ request | `{one_line(r.get('file', '?'))}:{r.get('line', '?')}` `{r.get('method', '?')}` → {code_inline(r.get('endpoint') or '(dynamic)', 110)} |")
    pkg = surface.get("package") or {}
    if pkg:
        L.append(f"| Package | `{pkg.get('name', '?')}` v{pkg.get('version', '?')} · main `{pkg.get('main', '?')}` |")
    L.append(f"| REA Evidence ID | `{(surface.get('evidence_id') or 'unknown')[:24]}…` |")
    L.append("")
    L.append("---")
    L.append("")
    L.append("## 3. Lethal trifecta verdict")
    L.append("")
    L.append(f"> **{one_line(trifecta.get('verdict', 'Not evaluated'), 140)}** — {one_line(trifecta.get('summary'), 300)}")
    L.append("")
    L.append("| Leg | Status | Best evidence |")
    L.append("|---|---|---|")
    for leg in ("private_data", "untrusted_input", "egress"):
        data = (trifecta.get("legs") or {}).get(leg) or {}
        evidence = (data.get("evidence") or [])
        if evidence:
            e = evidence[0]
            where = f"`{one_line(e.get('file'), 60)}:{e.get('line')}` — {code_inline(e.get('snippet'), 100)}"
            status = f"**PRESENT** · {data.get('confidence', '?')}"
        else:
            where = "—"
            status = "NOT FOUND"
        L.append(f"| {data.get('label', leg)} | {status} | {where} |")
    L.append("")
    if trifecta.get("missing"):
        L.append(f"**Missing leg(s):** {', '.join(trifecta['missing'])}. A partial result is not proof of safety: static source can miss runtime input paths, tool output and config.")
    else:
        L.append("**All three legs present.** This is a capability path, not a live exploit. Confirm it in a sandbox before making an external claim.")
    L.append("")
    L.append(f"**Recommended cut:** {one_line(trifecta.get('cut'), 400)}")
    L.append("")
    L.append("---")
    L.append("")
    L.append("## 4. Fix these first")
    L.append("")
    # Chains first, then severity order; cap at 6.
    ordered = sorted(
        findings,
        key=lambda f: (
            0 if f.get("rule_id") == "ASA-010" else 1 if f.get("rule_id") == "ASA-006" else 2,
            SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else 9,
            -float(f.get("confidence") or 0),
        ),
    )
    tops = ordered[:6]
    if not tops:
        L.append("No findings to prioritise.")
        L.append("")
    for n, f in enumerate(tops, 1):
        L.append(f"### {n}. {one_line(f.get('title'), 90)} — {SEVERITY_LABEL.get(f['severity'], f['severity'])}")
        L.append("")
        L.append(f"**Rule:** `{f['rule_id']}` · **Where:** `{f['file']}:{f['line']}` · **Confidence:** {f.get('confidence', '?')}" + (f" · **Endpoint:** `{one_line(f.get('endpoint'), 120)}`" if f.get("endpoint") else ""))
        L.append("")
        if f.get("evidence_chain"):
            L.append("**Static chain across this artifact:**")
            L.append("")
            for step in f["evidence_chain"]:
                L.append(f"- `{step['file']}:{step['line']}` (`{step.get('rule_id') or step.get('label') or step.get('leg')}`) — {code_inline(step.get('snippet'), 160)}")
            L.append("")
        elif f.get("snippet"):
            L.append(f"**Evidence:** {code_inline(f.get('snippet'), 180)}")
            L.append("")
        L.append(f"**Why it matters:** {one_line(f.get('why'), 500)}")
        L.append("")
        L.append(f"**Fix:** {one_line(f.get('fix'), 500)}")
        L.append("")
    L.append("---")
    L.append("")
    L.append("## 5. Full finding register")
    L.append("")
    if findings:
        L.append("| # | Severity | Rule | Title | Location | Evidence |")
        L.append("|---:|---|---|---|---|---|")
        for n, f in enumerate(findings, 1):
            L.append(
                f"| {n} | {SEVERITY_LABEL.get(f['severity'], f['severity'])} | `{f['rule_id']}` | "
                f"{one_line(f.get('title'), 80)} | `{f['file']}:{f['line']}` | {one_line(f.get('snippet') or f.get('endpoint'), 110)} |"
            )
    else:
        L.append("No findings.")
    L.append("")
    L.append("---")
    L.append("")
    L.append("## 6. Scope, method and limits")
    L.append("")
    L.append("- **Method:** REA statically reconstructs the JavaScript/Electron application graph without executing it; this rule engine applies its own line, request, chain and trifecta rules to that Evidence plus source text.")
    L.append("- **Read from source:** literal credential paths, shell/dynamic-code calls, Electron/TLS flags, embedded secrets, encoded payloads.")
    L.append("- **Read from REA graph:** parsed modules, import specifiers, call-site locations and statically recovered outbound request endpoints.")
    L.append("- **Not tested:** runtime prompt injection, authentication, cloud/IAM configuration, network egress enforcement, backup restore, or live exploitability.")
    L.append("- **Source text caveat:** literal rules only run on JS/TS modules whose source REA inventoried and that were readable as text. Obfuscated, packed or dynamically constructed values can be missed.")
    L.append("- **No compliance claim:** this is a readiness input, not a CERT-In certification, legal opinion or guarantee of safety.")
    L.append("")
    if limitations:
        L.append("**Evidence provider stated limitations**")
        L.append("")
        for lim in limitations:
            L.append(f"- {lim}")
        L.append("")
    L.append("---")
    L.append("")
    L.append("## 7. Provenance")
    L.append("")
    L.append(f"- **Evidence provider:** {provider_label} (MIT). Static analysis provider only; this report is independent and not endorsed by the provider.")
    L.append("- **Rule engine / report:** Agent Surface Audit v0.2.0, original work. No findings or scores were supplied by the evidence provider.")
    L.append("- **Reproduce:** `python3 audit.py <extracted-app-dir> --client ... --assessor ... --out <dir>`")
    L.append("")
    return "\n".join(L)
