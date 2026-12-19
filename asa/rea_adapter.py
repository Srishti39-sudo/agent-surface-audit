"""REA adapter: turn `rea analyze-javascript-application` JSON into a Surface."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REA_PACKAGE = "rea-agents@6.8.0"
REA_PACKAGE_VERSION = "6.8.0"
JS_SUFFIXES = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx"}
MAX_SOURCE_BYTES = 2_000_000


@dataclass
class CallSite:
    file: str
    line: int
    end_line: int | None
    node_id: str
    snippet: str = ""


@dataclass
class RequestEvidence:
    file: str
    line: int
    endpoint: str
    method: str
    operation_kind: str
    node_id: str
    snippet: str = ""


@dataclass
class ModuleRef:
    specifier: str
    resolution: str = "unknown"


@dataclass
class Surface:
    subject_name: str
    local_path: str | None
    target_format: str
    digest: str | None
    package: dict[str, Any] = field(default_factory=dict)
    source_files: dict[str, str] = field(default_factory=dict)
    module_refs: list[ModuleRef] = field(default_factory=list)
    call_sites: list[CallSite] = field(default_factory=list)
    requests: list[RequestEvidence] = field(default_factory=list)
    statistics: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    evidence_id: str | None = None
    provider: dict[str, Any] = field(default_factory=dict)
    operation: str | None = None
    source_text_available: bool = False

    def summary(self) -> dict[str, Any]:
        return {
            "subject_name": self.subject_name,
            "local_path": self.local_path,
            "target_format": self.target_format,
            "digest": self.digest,
            "package": self.package,
            "source_files": sorted(self.source_files),
            "source_text_available": self.source_text_available,
            "module_refs": [asdict(m) for m in self.module_refs],
            "call_sites": len(self.call_sites),
            "requests": [asdict(r) for r in self.requests],
            "statistics": self.statistics,
            "limitations": self.limitations,
            "evidence_id": self.evidence_id,
            "provider": self.provider,
            "operation": self.operation,
        }


def _major(node: str) -> int | None:
    try:
        out = subprocess.run([node, "-v"], capture_output=True, text=True, timeout=10).stdout.strip()
        if out.startswith("v"):
            return int(out[1:].split(".")[0])
    except Exception:
        return None
    return None


def _node_env() -> dict[str, str]:
    """REA needs Node 22+ (zstd in node:zlib). Prefer an existing Node 22+ install."""
    env = os.environ.copy()
    node = shutil.which("node", path=env.get("PATH"))
    if node and (_major(node) or 0) >= 22:
        return env
    nvm = Path.home() / ".nvm" / "versions" / "node"
    if nvm.is_dir():
        for cand in sorted(nvm.iterdir(), reverse=True):
            nbin = cand / "bin" / "node"
            if nbin.exists() and (_major(str(nbin)) or 0) >= 22:
                env["PATH"] = str(cand / "bin") + os.pathsep + env.get("PATH", "")
                break
    return env


def run_rea(target: str, timeout: int = 300) -> dict[str, Any]:
    """Run REA live against a local ASAR or extracted JS/Electron application."""
    env = _node_env()
    rea = shutil.which("rea", path=env.get("PATH"))
    if rea:
        cmd = [rea, "analyze-javascript-application", target, "--format", "json"]
    else:
        npx = shutil.which("npx", path=env.get("PATH"))
        if not npx:
            raise RuntimeError("Neither `rea` nor `npx` is on PATH. Install Node 22+.")
        cmd = [npx, "-y", REA_PACKAGE, "analyze-javascript-application", target, "--format", "json"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"REA timed out after {timeout}s") from exc
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip()[-1500:]
        raise RuntimeError(f"REA failed (exit {proc.returncode}):\n{tail}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"REA did not return JSON: {exc}\nstdout head: {proc.stdout[:500]}") from exc


def _line_snippet(text: str, line: int) -> str:
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _read_source(root: Path | None, relpath: str) -> str | None:
    if root is None or not relpath:
        return None
    try:
        root_r = root.resolve()
        candidate = (root_r / relpath).resolve()
        if root_r != candidate and root_r not in candidate.parents:
            return None
        if candidate.suffix.lower() not in JS_SUFFIXES or not candidate.is_file():
            return None
        if candidate.stat().st_size > MAX_SOURCE_BYTES:
            return None
        return candidate.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def parse_rea(payload: dict[str, Any], root_override: Path | None = None) -> Surface:
    """Normalize REA's Evidence payload. Never executes the target."""
    if not isinstance(payload, dict) or payload.get("operation") != "analyze_javascript_application":
        raise ValueError("Not a REA analyze_javascript_application Evidence payload")

    nr = payload.get("normalized_result") or {}
    subject = payload.get("subject") or {}
    graph = nr.get("graph") or {}
    sg = nr.get("semantic_graph") or {}

    local_path = subject.get("local_path")
    if root_override is not None:
        root: Path | None = Path(root_override).expanduser().resolve()
    elif local_path:
        root = Path(local_path)
    else:
        root = None
    if root is not None and not root.is_dir():
        root = None

    # Source module paths come from REA's semantic graph, not a blind filesystem walk.
    module_paths: set[str] = set()
    for node in sg.get("nodes") or []:
        ident = node.get("identity") or {}
        mp = ident.get("module_path")
        if mp:
            module_paths.add(mp)
    for node in graph.get("nodes") or []:
        if node.get("kind") != "artifact":
            continue
        for obs in node.get("observations") or []:
            props = obs.get("properties") or {}
            fo = props.get("file_occurrence") or {}
            if isinstance(fo, dict) and fo.get("path") and str(fo["path"]).lower().endswith(tuple(JS_SUFFIXES)):
                module_paths.add(fo["path"])

    source_files: dict[str, str] = {}
    for rel in sorted(module_paths):
        text = _read_source(root, rel)
        if text is not None:
            source_files[rel] = text

    call_sites: list[CallSite] = []
    requests: list[RequestEvidence] = []
    for node in sg.get("nodes") or []:
        kind = node.get("kind")
        ident = node.get("identity") or {}
        rel = ident.get("module_path") or "unknown"
        sr = ident.get("source_range") or {}
        start = (sr.get("start") or {}) if isinstance(sr, dict) else {}
        end = (sr.get("end") or {}) if isinstance(sr, dict) else {}
        line = start.get("line")
        if not isinstance(line, int):
            continue
        if kind == "call-site":
            call_sites.append(
                CallSite(
                    file=rel,
                    line=line,
                    end_line=end.get("line") if isinstance(end.get("line"), int) else None,
                    node_id=str(node.get("node_id") or ""),
                    snippet=_line_snippet(source_files.get(rel, ""), line),
                )
            )
        elif kind == "request":
            props = node.get("properties") or {}
            requests.append(
                RequestEvidence(
                    file=rel,
                    line=line,
                    endpoint=str(props.get("endpoint") or ""),
                    method=str(props.get("method") or ""),
                    operation_kind=str(props.get("operation_kind") or ""),
                    node_id=str(node.get("node_id") or ""),
                    snippet=_line_snippet(source_files.get(rel, ""), line),
                )
            )
    call_sites.sort(key=lambda c: (c.file, c.line, c.node_id))
    requests.sort(key=lambda r: (r.file, r.line, r.endpoint))

    module_refs: list[ModuleRef] = []
    seen_refs: set[tuple[str, str]] = set()
    for node in graph.get("nodes") or []:
        for obs in node.get("observations") or []:
            props = obs.get("properties") or {}
            if props.get("semantic_role") == "module-reference":
                spec = props.get("declared_specifier")
                if spec:
                    key = (str(spec), str(props.get("resolution_status") or "unknown"))
                    if key not in seen_refs:
                        seen_refs.add(key)
                        module_refs.append(ModuleRef(specifier=key[0], resolution=key[1]))
    module_refs.sort(key=lambda m: m.specifier)

    package: dict[str, Any] = {}
    for node in graph.get("nodes") or []:
        if node.get("kind") != "package":
            continue
        for obs in node.get("observations") or []:
            props = obs.get("properties") or {}
            if props.get("path") == "package.json" or props.get("name"):
                package = {
                    k: props.get(k)
                    for k in ("name", "version", "main", "renderer", "path")
                    if props.get(k) is not None
                }
                break
        if package:
            break

    stats = nr.get("statistics") or {}
    keep_stats = (
        "relevant_files",
        "text_bytes_read",
        "parsed_javascript_files",
        "skipped_javascript_files",
        "visited_ast_nodes",
        "modules",
        "parse_failures",
    )
    statistics = {k: stats.get(k) for k in keep_stats if k in stats}

    limitations = _dedupe(list(payload.get("limitations") or []) + list(nr.get("limitations") or []))
    if not source_files:
        limitations.append(
            "No source text was read from this target (for example an ASAR container or missing local path); "
            "literal/path line rules had no source lines to inspect."
        )

    digest = None
    if isinstance(subject.get("digest"), dict):
        digest = subject["digest"].get("sha256")

    return Surface(
        subject_name=str(subject.get("name") or package.get("name") or "unknown"),
        local_path=local_path,
        target_format=str(subject.get("format") or "unknown"),
        digest=digest,
        package=package,
        source_files=source_files,
        module_refs=module_refs,
        call_sites=call_sites,
        requests=requests,
        statistics=statistics,
        limitations=limitations,
        evidence_id=payload.get("evidence_id"),
        provider=payload.get("provider") or {},
        operation=payload.get("operation"),
        source_text_available=bool(source_files),
    )
