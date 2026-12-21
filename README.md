# Agent Surface Audit

**From-scratch agent artifact security scanner.** No SkillSpector code, patterns or wrapper. It uses [REA](https://www.npmjs.com/package/rea-agents) (MIT) as an inert static **evidence provider**, and applies its own rule engine, lethal-trifecta verdict, chain analysis, scoring and client report.

**Wedge:** don't ask only "does this skill's prompt look malicious?" Ask **"what can this shipped agent artifact actually do?"** — reach private data or credentials, consume untrusted text, shell out, reach external hosts, disable Electron isolation or TLS — and whether those capabilities form an exfiltration path.

**v0.2 differentiator:** the **Lethal Trifecta verdict** (`ASA-010`). Three capabilities in one artifact — **private data / credentials + untrusted input + egress / consequential action** — mean one prompt injection can become exfiltration. All three present → Critical `ASA-010`; the report shows the best evidence line for each leg and which leg to cut first. The same-file credential-to-egress chain remains `ASA-006`.

![Agent Surface Audit — architecture and tech stack](docs/architecture/architecture.png)

*Design source: `docs/architecture/architecture.html` · philosophy: `docs/architecture/DESIGN_PHILOSOPHY.md`.*

**New here?** Read [`docs/PRODUCT_GUIDE.md`](docs/PRODUCT_GUIDE.md) — plain-language walkthrough of the problem, threat model, every file, all 10 rules, scoring, demo outputs and honest limits.

---

## Run

Requirements: Python 3.10+ (stdlib only), Node 22+ for REA. The adapter invokes `npx -y rea-agents@6.8.0` if `rea` is not on PATH, and selects an installed Node 22 binary when Node 20 is the default.

```bash
cd ~/Projects/agent-surface-audit

python3 audit.py fixtures/trifecta-agent \
  --client "Demo Startup" \
  --assessor "Your Name" \
  --out reports/demo-trifecta
```

Outputs in `reports/demo-trifecta/`:

| File | Contents |
|---|---|
| `report.md` | Client-ready audit report (7 sections) |
| `findings.json` | Machine-readable findings, score, trifecta verdict, evidence, notes |
| `rea.json` | Raw REA `analyze-javascript-application` Evidence (for replay) |

Replay saved REA evidence offline (no Node needed):

```bash
python3 audit.py fixtures/trifecta-agent \
  --rea-json fixtures/reference/trifecta-agent.rea.json \
  --source-root fixtures/trifecta-agent --out reports/replay
```

Tests:

```bash
python3 -m unittest discover -s tests -v   # 12 tests
```

---

## What it does

1. **REA** reconstructs the JS/Electron application graph without executing it: modules, import specifiers, call sites, statically recovered outbound request endpoints and limitations.
2. `asa/rea_adapter.py` normalizes that Evidence into a `Surface` and reads source text for REA-inventoried modules.
3. `asa/rules.py` runs the rule catalog in `rules/surface_rules.json`:
   - line rules over source text (shell execution, credential stores, secrets, dynamic code, obfuscation, Electron flags, TLS checks);
   - request rules over REA-recovered request endpoints (external egress, excluding localhost);
   - chain rules across findings in one file (credential access + external request → `ASA-006`).
4. `asa/trifecta.py` builds the **trifecta verdict** from rule findings, source patterns and REA requests. If all three legs are present, `ASA-010` is emitted as Critical and anchored at the untrusted-input (or egress) line, with a three-step evidence chain.
5. Writes score, recommendation, the trifecta verdict, ranked fixes with file:line evidence and a full register. Secrets matched by the secret rule are redacted in snippets.

### Rule catalog v0.2.0 (10 rules)

| Rule | Severity | Target | Detects |
|---|---|---|---|
| `ASA-010` | Critical | trifecta | Private data/credentials + untrusted input + egress all present |
| `ASA-006` | Critical | chain | Credential store/secret + external request in same file |
| `ASA-001` | High | line | `execSync` / `exec` / `spawn` / `execFile` calls |
| `ASA-002` | High | line | `.ssh`, `id_rsa`, `id_ed25519`, `.aws/credentials`, `.git-credentials`, `.npmrc`, `.netrc`, `/etc/shadow`, browser credential stores, keychains |
| `ASA-003` | High | line | Embedded API keys/tokens/private keys (redacted in output) |
| `ASA-004` | High | line | `eval`, `new Function`, `Function()`, `vm.run*` |
| `ASA-008` | High | line | Electron `nodeIntegration:true`, `contextIsolation:false`, `webSecurity:false`, insecure content, remote module |
| `ASA-005` | Medium | request | External `http(s)`/`ws(s)` request recovered by REA (localhost excluded) |
| `ASA-007` | Medium | line | Long encoded literals or `String.fromCharCode` blobs |
| `ASA-009` | Medium | line | `rejectUnauthorized:false` / `NODE_TLS_REJECT_UNAUTHORIZED=0` |

Findings are static leads. Score is additive (Critical 40, High 20, Medium 8, Low 3, Info 1), capped at 100. Critical present → `DO NOT SHIP`.

---

## Demo results (21 Dec 2026, v0.2.0)

- **Trifecta fixture** (`fixtures/trifecta-agent/index.js`): **76/100 CRITICAL, DO NOT SHIP**, 4 findings, **3/3 legs — FULL TRIFECTA**.
  - `ASA-010` Critical at `index.js:7`; legs at `index.js:6` (env secret), `index.js:7` (fetch untrusted page), `index.js:9` (`execSync`).
  - Also `ASA-001` High shell execution, two `ASA-005` Medium external endpoints.
- **Risky fixture** (`fixtures/risky-agent/index.js`): **96/100 CRITICAL, DO NOT SHIP**, 5 findings, **2/3 legs** (missing untrusted input), no `ASA-010`.
  - REA recovered `https://example.com/collect` as a request at `index.js:10` and 4 module specifiers.
  - Chain: `index.js:7` (`'.ssh', 'id_rsa'`) → `index.js:10` external request = `ASA-006` Critical.
  - Also shell execution High, credential store High, TLS verification disabled Medium, external endpoint Medium.
- **Safe fixture** (`fixtures/safe-agent/index.js`, local file write only): **0/100 NONE**, 0 findings, **0/3 legs**, recommendation `NO STATIC FINDINGS` (never "safe").

---

## Honest limits

- **Static only.** Nothing is executed. Findings require runtime confirmation. The trifecta verdict is a capability model, not a live exploit.
- **Literal rules need source text.** They run on JS/TS modules REA inventoried and readable as files in an extracted directory. For an opaque ASAR container, source lines may be unavailable; those line rules will not fire. Graph/request evidence still works. Extract first or pass an extracted directory.
- **Dynamic values are missed.** Concatenated, computed, encrypted or packed paths/URLs may not resolve. REA explicitly reports unresolved relationships.
- **Partial chains only.** `ASA-006` requires credential finding + request finding in the same file. `ASA-010` correlates legs across the artifact's readable source and REA requests, but cross-file *data-flow* taint tracking is not implemented yet.
- **Regex rules can false-positive.** Comments, test fixtures and dead code are scanned as written. A hit is a lead for human review.
- **Not tested:** runtime prompt injection, authentication, cloud/IAM, network egress enforcement, backup restore, live exploitability.
- **Not a certification.** No CERT-In certification, legal opinion or guarantee. Not endorsed by REA's authors.
- **No public benchmark yet.** Coverage vs. SkillSpector, CodeQL or Semgrep has not been measured.

---

## Licence / attribution

- **This project:** original code and rules. Add your own licence before publishing.
- **REA** (`rea-agents@6.8.0`): MIT. Invoked as an external CLI and used for its Evidence output; see its package licence. Version is pinned in `asa/rea_adapter.py`.
- **NVIDIA SkillSpector:** not used anywhere in this project.

---

## How to sell it

Same motion as the audit kit, sharper proof:

1. **Proof asset:** publish a 5-line teardown of a real public JS/Electron/MCP app or agent desktop wrapper — what REA recovered, what the rule engine flagged, the trifecta verdict or exfiltration chain, the fix, what was not tested.
2. **Offer:** 2-week *Agent Surface Audit* — static artifact surface + top-5 hardening (confirmation gates, short-lived credentials, egress allowlist, sandbox, Electron hardening), report the client can forward to an enterprise security team.
3. **Do not sell it as a scanner license yet.** Sell the audit and fixes. Productize the scanner after 2–3 paid engagements show which rules clients actually pay to close.

---

## Next 3 moves

1. Run on 2 real public targets (an Electron MCP client or agent desktop app, and a self-contained skill bundle with JS scripts); measure runtime and false positives.
2. Add cross-file chain correlation and a skill-file adapter (SKILL.md prompt-injection rules) so one rule engine covers both shipped apps and skill bundles.
3. Add a baseline/diff mode (`--baseline findings.json`) so repeat audits surface only new findings; then write the proof post from a real result.
