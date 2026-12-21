# Agent Surface Audit — Demo Startup

**Target:** `fixtures/safe-agent`  
**Subject:** `safe-agent` · digest `322d889ab30bab9f…`  
**Assessment date:** 21 Dec 2026  
**Assessor:** Your Name  
**Evidence provider:** REA JavaScript application analyzer v1 · static graph  
**Rule engine:** Agent Surface Audit v0.2.0 · 10 rules  

---

## 1. Bottom line

> **Risk score 0/100 · NONE · recommendation: NO STATIC FINDINGS.** No findings in this static pass. That is not proof of safety: runtime behaviour was not tested.

| Severity | Findings |
|---|---:|
| **Total** | **0** |

What this means in practice:

- **Exfiltration path** is the worst case here: one artifact both reaches a credential store and can send data out.
- **Command execution / dynamic code** is an agency failure: prompt-controlled text can become host actions.
- **Electron isolation / TLS** findings are blast-radius failures: one bad page or on-path attacker becomes host compromise.
- **Lethal trifecta** is the capability question: private data + untrusted input + egress. Two legs is a warning; three is a direct path.
- Static graph findings are leads, not proof of exploitability. Runtime testing is a separate step.

---

## 2. What REA recovered

| Surface fact | Value |
|---|---|
| Target format | `directory` |
| REA-inventoried JS/TS modules with source text | 1 |
| Imported module specifiers | 2: fs, path |
| Call sites recovered | 34 AST nodes · 5 call sites |
| Outbound requests recovered | 0 |
| Package | `safe-agent-fixture` v1.0.0 · main `index.js` |
| REA Evidence ID | `ev_f6b2b1bd358946ad9b5de…` |

---

## 3. Lethal trifecta verdict

> **0/3 legs found in readable source** — No trifecta leg was found in the readable source. This is not proof of safety.

| Leg | Status | Best evidence |
|---|---|---|
| Private data / credentials | NOT FOUND | — |
| Untrusted input | NOT FOUND | — |
| Egress / consequential action | NOT FOUND | — |

**Missing leg(s):** Private data / credentials, Untrusted input, Egress / consequential action. A partial result is not proof of safety: static source can miss runtime input paths, tool output and config.

**Recommended cut:** Runtime input paths and configs may still add a leg. Do not treat this as a clean bill of health.

---

## 4. Fix these first

No findings to prioritise.

---

## 5. Full finding register

No findings.

---

## 6. Scope, method and limits

- **Method:** REA statically reconstructs the JavaScript/Electron application graph without executing it; this rule engine applies its own line, request, chain and trifecta rules to that Evidence plus source text.
- **Read from source:** literal credential paths, shell/dynamic-code calls, Electron/TLS flags, embedded secrets, encoded payloads.
- **Read from REA graph:** parsed modules, import specifiers, call-site locations and statically recovered outbound request endpoints.
- **Not tested:** runtime prompt injection, authentication, cloud/IAM configuration, network egress enforcement, backup restore, or live exploitability.
- **Source text caveat:** literal rules only run on JS/TS modules whose source REA inventoried and that were readable as text. Obfuscated, packed or dynamically constructed values can be missed.
- **No compliance claim:** this is a readiness input, not a CERT-In certification, legal opinion or guarantee of safety.

**Evidence provider stated limitations**

- CommonJS and ESM binding relationships were recovered from inert syntax and resolved only within the inventoried artifact container.
- JavaScript and HTML were parsed as inert text; bundle bootstrap code was never executed.
- Static imports, entrypoints, workers, endpoints, and storage relationships do not prove runtime execution.
- Static paths and relationships may remain unresolved when expressions are dynamic or obfuscated.
- Webpack/Rspack factories were recovered from AST literals; REA did not invoke push handlers or bundle bootstrap code.

---

## 7. Provenance

- **Evidence provider:** REA JavaScript application analyzer v1 (MIT). Static analysis provider only; this report is independent and not endorsed by the provider.
- **Rule engine / report:** Agent Surface Audit v0.2.0, original work. No findings or scores were supplied by the evidence provider.
- **Reproduce:** `python3 audit.py <extracted-app-dir> --client ... --assessor ... --out <dir>`
