#!/usr/bin/env python3
"""Agent Surface Audit — from-scratch agent artifact surface scanner using REA evidence.

Author: independent. Evidence provider: REA (MIT). Not endorsed by the provider.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from asa.rea_adapter import parse_rea, run_rea
from asa.report import build_markdown
from asa.rules import evaluate


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit an agent JS/Electron artifact's security surface.")
    ap.add_argument("target", help="Extracted JS/Electron application directory (or ASAR for live REA)")
    ap.add_argument("--client", default="Client")
    ap.add_argument("--assessor", default="Independent assessor")
    ap.add_argument("--out", default="reports/latest")
    ap.add_argument("--rea-json", help="Replay a saved REA analyze-javascript-application JSON payload")
    ap.add_argument("--source-root", help="Override the local source root when replaying REA JSON")
    ap.add_argument("--timeout", type=int, default=300, help="REA timeout in seconds")
    args = ap.parse_args()

    target = Path(args.target).expanduser()
    out = Path(args.out).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)

    if args.rea_json:
        payload = json.loads(Path(args.rea_json).expanduser().read_text(encoding="utf-8"))
        (out / "rea.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        if not target.exists():
            print(f"target does not exist: {target}", file=sys.stderr)
            return 2
        try:
            payload = run_rea(str(target.resolve()), timeout=args.timeout)
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        (out / "rea.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    source_root = Path(args.source_root).expanduser() if args.source_root else None
    try:
        surface = parse_rea(payload, root_override=source_root)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    result = evaluate(surface)
    (out / "findings.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out / "report.md").write_text(
        build_markdown(result, args.client, args.assessor, str(args.target)), encoding="utf-8"
    )

    print(f"report:   {out / 'report.md'}")
    print(f"findings: {out / 'findings.json'}")
    print(f"rea:      {out / 'rea.json'}")
    print(
        f"score:    {result['score']}/100 {result['severity']} ({result['recommendation']}) · "
        f"{len(result['findings'])} findings"
    )
    tri = result.get("trifecta") or {}
    print(f"trifecta: {tri.get('present_count', 0)}/3 legs · {tri.get('verdict', 'not evaluated')}")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['rule_id']} {f['title']} @ {f['file']}:{f['line']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
