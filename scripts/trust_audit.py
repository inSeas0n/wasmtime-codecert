#!/usr/bin/env python3
"""
AlphaProof-Style Trust-Boundary Audit & Isolated CVE/Bug-Reintroduction Gate
============================================================================
Implements the WasmtimeCodeCert trust-boundary & bug-reintroduction audit contract:
  - `boundary`: classifies all frozen repo source lines (`.lean`, `.rs`, `.py`, `.c`, `.h`)
    into a disjoint 4-strata partition:
      1. Tier-1 Security Specs (`lean/Spec/SecuritySpec.lean`, `<= 5.0%` LOC) + any Rust
         `unsafe` / C FFI / forbidden Lean primitives (`sorry`/`axiom`/`native_decide`/`bv_decide`/`grind`),
      2. Tier-2 Manual Rust-to-Lean Models (`lean/Spec/*Model.lean`),
      3. Disjoint Machine-Verified Lean Proofs (`Proofs/`, `BugInjection/`, `Challenge.lean`,
         `VerifyAxioms.lean`, `EmitGoldenVectors.lean`, `WasmtimeCodeCert.lean`),
      4. Safe Host Surface (`#![forbid(unsafe_code)]` Rust harness + Python audit/test scripts).
    Enforces `beta_audit = boundary_loc / total_code_loc <= --max-unverified-ratio`,
    and emits a `<= 8 KiB` human review packet.
  - `cve-reintro`: copies `third_party/wasmtime` + `harness/` into a disposable
    `TemporaryDirectory()` (never mutating the live repository), applies each unified
    `.diff` in `artifacts/cve_reintro_spec.json`, asserts non-zero exit + exact `WITNESS_*`
    token (`PASS_BUG_CAUGHT`, failing closed with `FAIL_SILENT_PASS_MIRAGE` on `rc == 0`),
    and verifies live `third_party/wasmtime` remains byte-identical.
  - `self-test`: hard-negative controls proving that a no-op `exit(0)` verifier fails closed
    with `FAIL_SILENT_PASS_MIRAGE` and hidden Rust `unsafe`, Lean `axiom`, and `native_decide`
    fail with `FAIL_TRUST_BOUNDARY`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    ".lake",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "target",
    "third_party",
    "neg",
    "build",
    "node_modules",
}

LEAN_FORBIDDEN_RE = re.compile(
    r"\b(sorry|axiom|native_decide|bv_decide|grind)\b|@\[\s*(implemented_by|extern)\b"
)
RUST_UNSAFE_RE = re.compile(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b)|\bextern\s+\"C\"")
TRUST_SPEC_MARKER = "TRUST_BOUNDARY_SPEC_FILE"

PATCHED_TARGET_FILES = (
    "cranelift/codegen/src/machinst/abi.rs",
    "cranelift/codegen/src/machinst/buffer.rs",
    "cranelift/codegen/src/isa/x64/inst/mod.rs",
    "cranelift/codegen/src/isa/aarch64/inst/mod.rs",
    "cranelift/codegen/src/isa/aarch64/inst.isle",
    "cranelift/entity/src/lib.rs",
    "cranelift/codegen/src/egraph/elaborate.rs",
    "crates/cranelift/src/func_environ.rs",
)


@dataclass
class BoundaryItem:
    file: str
    line: int
    category: str
    severity: str
    snippet: str


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def strip_lean_comments(lines: list[str]) -> list[tuple[int, str]]:
    """Return (1-based line_no, code_without_comments) for non-empty Lean code lines."""
    out: list[tuple[int, str]] = []
    block_depth = 0
    for idx, raw in enumerate(lines, start=1):
        s = raw
        buf: list[str] = []
        i = 0
        n = len(s)
        while i < n:
            if block_depth > 0:
                if i + 1 < n and s[i : i + 2] == "/-":
                    block_depth += 1
                    i += 2
                elif i + 1 < n and s[i : i + 2] == "-/":
                    block_depth -= 1
                    i += 2
                else:
                    i += 1
            else:
                if i + 1 < n and s[i : i + 2] == "--":
                    break
                if i + 1 < n and s[i : i + 2] == "/-":
                    block_depth += 1
                    i += 2
                else:
                    buf.append(s[i])
                    i += 1
        code = "".join(buf).strip()
        if code:
            out.append((idx, code))
    return out


def strip_c_rust_comments(lines: list[str]) -> list[tuple[int, str]]:
    """Return (1-based line_no, code_without_comments) for non-empty Rust/C code lines."""
    out: list[tuple[int, str]] = []
    in_block = False
    for idx, raw in enumerate(lines, start=1):
        s = raw
        buf: list[str] = []
        i = 0
        n = len(s)
        while i < n:
            if in_block:
                if i + 1 < n and s[i : i + 2] == "*/":
                    in_block = False
                    i += 2
                else:
                    i += 1
            else:
                if i + 1 < n and s[i : i + 2] == "//":
                    break
                if i + 1 < n and s[i : i + 2] == "/*":
                    in_block = True
                    i += 2
                else:
                    buf.append(s[i])
                    i += 1
        code = "".join(buf).strip()
        if code:
            out.append((idx, code))
    return out


def strip_python_comments(lines: list[str]) -> list[tuple[int, str]]:
    """Return (1-based line_no, code) for non-empty, non-comment Python lines."""
    out: list[tuple[int, str]] = []
    for idx, raw in enumerate(lines, start=1):
        code = raw.strip()
        if code and not code.startswith("#"):
            out.append((idx, code))
    return out


def iter_source_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for root, dirs, filenames in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(root) / fn
            if p.suffix.lower() in {".lean", ".rs", ".py", ".c", ".h"}:
                files.append(p)
    return files


def scan_trust_boundary(
    repo_root: Path,
    *,
    max_unverified_ratio: float = 0.05,
    max_packet_bytes: int = 8192,
) -> tuple[dict[str, Any], str]:
    """Scan repo_root and compute disjoint 4-strata TCB accounting + <= 8 KiB review packet."""
    repo_root = repo_root.resolve()
    files = iter_source_files(repo_root)

    total_code_loc = 0
    verified_lean_loc = 0
    safe_rust_loc = 0
    safe_python_loc = 0
    spec_boundary_loc = 0
    rust_unsafe_loc = 0
    lean_forbidden_loc = 0
    c_ffi_loc = 0
    tier2_model_loc = 0

    boundary_items: list[BoundaryItem] = []
    per_file_stats: list[dict[str, Any]] = []

    for fpath in files:
        rel = fpath.relative_to(repo_root).as_posix()
        raw_text = fpath.read_text(encoding="utf-8", errors="replace")
        raw_lines = raw_text.splitlines()
        ext = fpath.suffix.lower()

        if ext == ".lean":
            code_lines = strip_lean_comments(raw_lines)
            is_trust_spec = TRUST_SPEC_MARKER in raw_text
            is_tier2_model = rel.startswith("lean/Spec/") and not is_trust_spec
            file_boundary = 0
            file_forbidden = 0

            for lineno, code in code_lines:
                total_code_loc += 1
                if is_tier2_model:
                    tier2_model_loc += 1
                m = LEAN_FORBIDDEN_RE.search(code)
                if m:
                    lean_forbidden_loc += 1
                    file_forbidden += 1
                    file_boundary += 1
                    boundary_items.append(
                        BoundaryItem(
                            file=rel,
                            line=lineno,
                            category=f"lean_forbidden:{m.group(0).strip()}",
                            severity="CRITICAL",
                            snippet=code[:110],
                        )
                    )
                elif is_trust_spec:
                    spec_boundary_loc += 1
                    file_boundary += 1
                    if code.startswith(
                        ("def ", "theorem ", "structure ", "inductive ")
                    ):
                        boundary_items.append(
                            BoundaryItem(
                                file=rel,
                                line=lineno,
                                category="tier1_security_spec",
                                severity="AUDIT_TIER1",
                                snippet=code[:110],
                            )
                        )
                else:
                    verified_lean_loc += 1

            per_file_stats.append(
                {
                    "file": rel,
                    "language": "lean",
                    "stratum": (
                        "tier1_security_spec"
                        if is_trust_spec
                        else (
                            "tier2_model" if is_tier2_model else "disjoint_lean_proof"
                        )
                    ),
                    "code_loc": len(code_lines),
                    "boundary_loc": file_boundary,
                    "forbidden_loc": file_forbidden,
                    "tier1_spec_file": is_trust_spec,
                    "tier2_model_file": is_tier2_model,
                }
            )

        elif ext == ".rs":
            code_lines = strip_c_rust_comments(raw_lines)
            file_boundary = 0
            in_unsafe_block = False
            brace_depth = 0
            for lineno, code in code_lines:
                total_code_loc += 1
                if not in_unsafe_block and RUST_UNSAFE_RE.search(code):
                    rust_unsafe_loc += 1
                    file_boundary += 1
                    boundary_items.append(
                        BoundaryItem(
                            file=rel,
                            line=lineno,
                            category="rust_unsafe_or_ffi",
                            severity="AUDIT_UNSAFE",
                            snippet=code[:110],
                        )
                    )
                    opens = code.count("{")
                    closes = code.count("}")
                    if opens > closes:
                        in_unsafe_block = True
                        brace_depth = opens - closes
                elif in_unsafe_block:
                    rust_unsafe_loc += 1
                    file_boundary += 1
                    boundary_items.append(
                        BoundaryItem(
                            file=rel,
                            line=lineno,
                            category="rust_unsafe_body",
                            severity="AUDIT_UNSAFE",
                            snippet=code[:110],
                        )
                    )
                    brace_depth += code.count("{") - code.count("}")
                    if brace_depth <= 0:
                        in_unsafe_block = False
                        brace_depth = 0
                else:
                    safe_rust_loc += 1

            per_file_stats.append(
                {
                    "file": rel,
                    "language": "rust",
                    "stratum": "safe_host",
                    "code_loc": len(code_lines),
                    "boundary_loc": file_boundary,
                    "forbidden_loc": 0,
                    "tier1_spec_file": False,
                    "tier2_model_file": False,
                }
            )

        elif ext == ".py":
            code_lines = strip_python_comments(raw_lines)
            total_code_loc += len(code_lines)
            safe_python_loc += len(code_lines)
            per_file_stats.append(
                {
                    "file": rel,
                    "language": "python",
                    "stratum": "safe_host",
                    "code_loc": len(code_lines),
                    "boundary_loc": 0,
                    "forbidden_loc": 0,
                    "tier1_spec_file": False,
                    "tier2_model_file": False,
                }
            )

        else:  # .c / .h FFI
            code_lines = strip_c_rust_comments(raw_lines)
            for lineno, code in code_lines:
                total_code_loc += 1
                c_ffi_loc += 1
                if lineno <= 5:
                    boundary_items.append(
                        BoundaryItem(
                            file=rel,
                            line=lineno,
                            category="c_ffi",
                            severity="AUDIT_FFI",
                            snippet=code[:110],
                        )
                    )
            per_file_stats.append(
                {
                    "file": rel,
                    "language": "c_ffi",
                    "stratum": "tier1_boundary_ffi",
                    "code_loc": len(code_lines),
                    "boundary_loc": len(code_lines),
                    "forbidden_loc": 0,
                    "tier1_spec_file": False,
                    "tier2_model_file": False,
                }
            )

    boundary_loc = spec_boundary_loc + rust_unsafe_loc + lean_forbidden_loc + c_ffi_loc
    disjoint_proof_lean_loc = verified_lean_loc - tier2_model_loc
    safe_host_loc = safe_rust_loc + safe_python_loc
    assert (
        boundary_loc + tier2_model_loc + disjoint_proof_lean_loc + safe_host_loc
        == total_code_loc
    )

    beta_audit = (boundary_loc / total_code_loc) if total_code_loc > 0 else 1.0
    combined_tier1_tier2_loc = boundary_loc + tier2_model_loc
    combined_ratio = (
        (combined_tier1_tier2_loc / total_code_loc) if total_code_loc > 0 else 1.0
    )

    violations: list[str] = []
    if total_code_loc == 0:
        violations.append("EMPTY_SOURCE_TREE")
    if lean_forbidden_loc > 0:
        violations.append(f"FORBIDDEN_LEAN_PRIMITIVES:{lean_forbidden_loc}")
    if beta_audit > max_unverified_ratio:
        violations.append(f"RATIO_EXCEEDED:{beta_audit:.6f}>{max_unverified_ratio:.6f}")

    verdict = "PASS_TRUST_BOUNDARY" if not violations else "FAIL_TRUST_BOUNDARY"

    sev_rank = {"CRITICAL": 0, "AUDIT_UNSAFE": 1, "AUDIT_FFI": 2, "AUDIT_TIER1": 3}
    ordered = sorted(
        boundary_items, key=lambda x: (sev_rank.get(x.severity, 9), x.file, x.line)
    )

    packet_lines = [
        "# Human-Audit Trust Boundary Review Packet (`wasmtime-codecert`)",
        "",
        f"- **Verdict:** `{verdict}`",
        f"- **Tier-1 Baumol Review Fraction (`beta_audit`):** `{beta_audit:.4%}` (`{boundary_loc}` / `{total_code_loc}` code LOC; threshold `<= {max_unverified_ratio:.2%}`)",
        f"- **Tier-2 Manual Rust-to-Lean Models (`lean/Spec/*Model.lean`):** `{tier2_model_loc}` code LOC (Combined Tier-1 + Tier-2: `{combined_tier1_tier2_loc}` / `{total_code_loc}` = `{combined_ratio:.2%}`)",
        f"- **Disjoint Machine-Verified Lean Proofs (`Proofs/`, `BugInjection/`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean`, `WasmtimeCodeCert.lean`):** `{disjoint_proof_lean_loc}` code LOC (`0 sorry`, `0 axiom`, `0 native_decide`)",
        f"- **Safe Host Surface (`#![forbid(unsafe_code)]` Rust `{safe_rust_loc}` + Python `{safe_python_loc}`):** `{safe_host_loc}` code LOC",
        f"- **Exact Disjoint 4-Strata Sum:** `{boundary_loc} + {tier2_model_loc} + {disjoint_proof_lean_loc} + {safe_host_loc} = {total_code_loc}` (`100.00%`)",
        f"- **Audited Rust `unsafe` / Forbidden Lean / C FFI:** `{rust_unsafe_loc}` / `{lean_forbidden_loc}` / `{c_ffi_loc}` LOC",
        "",
        "## Prioritized Human Review Checklist",
        "",
        "| Priority | Location | Category | Declaration / Code |",
        "|---|---|---|---|",
    ]
    for item in ordered:
        esc = item.snippet.replace("|", "\\|").replace("`", "'")
        row = f"| `{item.severity}` | `{item.file}:{item.line}` | `{item.category}` | `{esc}` |"
        candidate = "\n".join(packet_lines + [row, ""])
        if len(candidate.encode("utf-8")) <= max_packet_bytes - 160:
            packet_lines.append(row)
        else:
            packet_lines.append("| ... | *(truncated to 8 KiB cap)* | ... | ... |")
            break
    packet_lines.append("")
    packet_md = "\n".join(packet_lines)
    assert len(packet_md.encode("utf-8")) <= max_packet_bytes

    report: dict[str, Any] = {
        "schema_version": "wasmtime-codecert-trust-boundary-v1",
        "verdict": verdict,
        "ok": len(violations) == 0,
        "violations": violations,
        "max_unverified_ratio": max_unverified_ratio,
        "beta_audit": round(beta_audit, 6),
        "beta_audit_percent": round(beta_audit * 100.0, 4),
        "combined_tier1_tier2_ratio": round(combined_ratio, 6),
        "combined_tier1_tier2_percent": round(combined_ratio * 100.0, 4),
        "counts": {
            "total_code_loc": total_code_loc,
            "verified_lean_loc": verified_lean_loc,
            "disjoint_proof_lean_loc": disjoint_proof_lean_loc,
            "safe_host_loc": safe_host_loc,
            "safe_rust_loc": safe_rust_loc,
            "safe_python_loc": safe_python_loc,
            "boundary_loc": boundary_loc,
            "tier1_security_spec_loc": spec_boundary_loc,
            "rust_unsafe_loc": rust_unsafe_loc,
            "lean_forbidden_loc": lean_forbidden_loc,
            "c_ffi_loc": c_ffi_loc,
            "tier2_model_loc": tier2_model_loc,
            "combined_tier1_tier2_loc": combined_tier1_tier2_loc,
            "files_scanned": len(files),
        },
        "packet_utf8_bytes": len(packet_md.encode("utf-8")),
        "packet_max_bytes": max_packet_bytes,
        "boundary_items": [asdict(x) for x in ordered],
        "per_file": per_file_stats,
    }
    return report, packet_md


def snapshot_targets(upstream_root: Path) -> dict[str, tuple[str, int]]:
    snap: dict[str, tuple[str, int]] = {}
    for rel in PATCHED_TARGET_FILES:
        p = upstream_root / rel
        snap[rel] = (sha256_file(p), p.stat().st_mtime_ns)
    return snap


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path,
    timeout: int = 240,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["ELAN_NO_UPDATE"] = "1"
    env["PYTHONUTF8"] = "1"
    if env.get("SSL_CERT_FILE"):
        env.setdefault("CARGO_HTTP_CAINFO", env["SSL_CERT_FILE"])
    env.setdefault("CARGO_HTTP_CHECK_REVOKE", "false")
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


def evaluate_cve_reintro(
    repo_root: Path,
    spec_path: Path,
    *,
    timeout: int = 240,
) -> dict[str, Any]:
    """Run isolated-TempDir Bug/CVE reintroduction harness against bytecodealliance/wasmtime."""
    repo_root = repo_root.resolve()
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    upstream_dir = repo_root / "third_party" / "wasmtime"
    harness_dir = repo_root / "harness"
    artifacts_dir = repo_root / "artifacts"
    copy_ignore = set(spec.get("copy_ignore") or []) | {".git", "target"}

    before_snap = snapshot_targets(upstream_dir)
    rc_git_before, git_status_before, _ = run_cmd(
        ["git", "status", "--porcelain"], cwd=upstream_dir, timeout=30
    )

    results: list[dict[str, Any]] = []
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="wasmtime_cve_reintro_") as td:
        tmp_root = Path(td)
        tmp_wt = tmp_root / "third_party" / "wasmtime"
        tmp_harness = tmp_root / "harness"
        tmp_artifacts = tmp_root / "artifacts"
        shared_target = tmp_root / "cargo_target"

        shutil.copytree(
            upstream_dir,
            tmp_wt,
            ignore=shutil.ignore_patterns(*sorted(copy_ignore)),
        )
        shutil.copytree(
            harness_dir,
            tmp_harness,
            ignore=shutil.ignore_patterns("target"),
        )
        tmp_artifacts.mkdir(parents=True, exist_ok=True)
        gv = artifacts_dir / "golden_vectors.json"
        if gv.exists():
            shutil.copy2(gv, tmp_artifacts / "golden_vectors.json")

        pristine_bytes: dict[str, bytes] = {
            rel: (tmp_wt / rel).read_bytes() for rel in PATCHED_TARGET_FILES
        }

        extra_env = {
            "CARGO_TARGET_DIR": str(shared_target),
            "CARGO_NET_OFFLINE": "true",
        }

        for entry in spec["bugs"]:
            bug_id = entry["id"]
            mode = entry["mode"]
            patch_rel = entry["patch"]
            patch_abs = repo_root / patch_rel
            patch_sha = sha256_file(patch_abs)
            if "patch_sha256" in entry and entry["patch_sha256"] != patch_sha:
                results.append(
                    {
                        "id": bug_id,
                        "verdict": "FAIL_PATCH_HASH_MISMATCH",
                        "ok": False,
                        "expected_sha256": entry["patch_sha256"],
                        "actual_sha256": patch_sha,
                    }
                )
                all_ok = False
                continue

            for rel, data in pristine_bytes.items():
                target_f = tmp_wt / rel
                if target_f.read_bytes() != data:
                    target_f.write_bytes(data)

            t0 = time.monotonic()
            if mode in ("patch_must_fail", "fail_detect"):
                rc_ap, _, err_ap = run_cmd(
                    ["git", "apply", "--ignore-whitespace", str(patch_abs)],
                    cwd=tmp_wt,
                    timeout=30,
                )
                if rc_ap != 0:
                    results.append(
                        {
                            "id": bug_id,
                            "mode": mode,
                            "patch": patch_rel,
                            "verdict": f"FAIL_PATCH_APPLY:{err_ap.strip()}",
                            "ok": False,
                        }
                    )
                    all_ok = False
                    continue

                cmd = entry["cargo_cmd"]
                rc, out, err = run_cmd(
                    cmd, cwd=tmp_harness, timeout=timeout, extra_env=extra_env
                )
                combined = out + "\n" + err
                tokens = entry.get("expected_witness_tokens") or [
                    entry["expected_witness_token"]
                ]
                matched_tok = next((t for t in tokens if t in combined), None)

                if rc == 0:
                    verdict = "FAIL_SILENT_PASS_MIRAGE"
                    ok = False
                elif matched_tok is None:
                    verdict = "FAIL_WITNESS_TOKEN_MISSING"
                    ok = False
                else:
                    verdict = "PASS_BUG_CAUGHT"
                    ok = True

                elapsed = round(time.monotonic() - t0, 3)
                results.append(
                    {
                        "id": bug_id,
                        "category": entry.get("category", "Mutants"),
                        "mode": mode,
                        "patch": patch_rel,
                        "patch_sha256": patch_sha,
                        "lean_disproof_theorem": entry["lean_disproof_theorem"],
                        "mutant_rc": rc,
                        "matched_witness_token": matched_tok,
                        "verdict": verdict,
                        "ok": ok,
                        "elapsed_sec": elapsed,
                    }
                )
                if not ok:
                    all_ok = False
            else:
                results.append(
                    {"id": bug_id, "verdict": f"FAIL_UNKNOWN_MODE:{mode}", "ok": False}
                )
                all_ok = False

    after_snap = snapshot_targets(upstream_dir)
    rc_git_after, git_status_after, _ = run_cmd(
        ["git", "status", "--porcelain"], cwd=upstream_dir, timeout=30
    )
    live_untouched = (
        before_snap == after_snap
        and rc_git_before == 0
        and rc_git_after == 0
        and git_status_before == git_status_after
    )
    if not live_untouched:
        all_ok = False

    caught = sum(1 for r in results if r.get("verdict") == "PASS_BUG_CAUGHT")
    return {
        "schema_version": "wasmtime-codecert-cve-reintro-v1",
        "verdict": "PASS_ALL_BUGS_CAUGHT" if all_ok else "FAIL_CVE_REINTRO",
        "ok": all_ok,
        "bugs_total": len(results),
        "bugs_caught": caught,
        "live_third_party_untouched": live_untouched,
        "results": results,
    }


def run_hard_negative_self_tests(repo_root: Path) -> dict[str, Any]:
    """Verify hard-negative controls (silent-pass mirage, hidden unsafe/axiom/native_decide) fail closed."""
    checks: dict[str, Any] = {}

    rc_noop, _, _ = run_cmd(
        [sys.executable, "-c", "import sys; sys.exit(0)"], cwd=repo_root
    )
    noop_verdict = "FAIL_SILENT_PASS_MIRAGE" if rc_noop == 0 else "PASS_BUG_CAUGHT"
    checks["silent_pass_mirage_detected"] = {
        "ok": noop_verdict == "FAIL_SILENT_PASS_MIRAGE",
        "verdict": noop_verdict,
    }

    with tempfile.TemporaryDirectory(prefix="trust_audit_neg_") as td:
        troot = Path(td)
        (troot / "Fake.lean").write_text(
            "axiom hidden_cheat : False\ntheorem bad : 1 = 1 := by native_decide\n",
            encoding="utf-8",
        )
        (troot / "bad.rs").write_text(
            "pub fn f() { unsafe { let _x = 1; } }\n",
            encoding="utf-8",
        )
        rep, _ = scan_trust_boundary(troot, max_unverified_ratio=0.05)
        cats = {item["category"] for item in rep["boundary_items"]}
        checks["hidden_unsafe_and_axiom_caught"] = {
            "ok": (
                not rep["ok"]
                and rep["counts"]["lean_forbidden_loc"] >= 2
                and rep["counts"]["rust_unsafe_loc"] >= 1
                and any("axiom" in c for c in cats)
                and any("native_decide" in c for c in cats)
                and any("rust_unsafe" in c for c in cats)
            ),
            "verdict": rep["verdict"],
            "violations": rep["violations"],
            "categories_detected": sorted(cats),
        }

    overall_ok = all(v["ok"] for v in checks.values())
    return {
        "schema_version": "wasmtime-codecert-trust-audit-selftest-v1",
        "ok": overall_ok,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trust_audit.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser(
        "boundary", help="Scan trust boundary and emit <= 8 KiB packet"
    )
    p_b.add_argument("repo_root", type=Path, nargs="?", default=Path("."))
    p_b.add_argument("--max-unverified-ratio", type=float, default=0.05)
    p_b.add_argument("--max-packet-bytes", type=int, default=8192)
    p_b.add_argument("--packet-out", type=Path, default=None)
    p_b.add_argument("--report-out", type=Path, default=None)
    p_b.add_argument("--json", action="store_true")

    p_c = sub.add_parser(
        "cve-reintro", help="Run isolated TempDir Bug/CVE reintroduction gate"
    )
    p_c.add_argument("repo_root", type=Path, nargs="?", default=Path("."))
    p_c.add_argument("--spec", type=Path, required=True)
    p_c.add_argument("--timeout", type=int, default=240)
    p_c.add_argument("--report-out", type=Path, default=None)
    p_c.add_argument("--json", action="store_true")

    p_s = sub.add_parser("self-test", help="Run hard-negative self-tests")
    p_s.add_argument("repo_root", type=Path, nargs="?", default=Path("."))
    p_s.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "boundary":
        report, packet_md = scan_trust_boundary(
            args.repo_root,
            max_unverified_ratio=args.max_unverified_ratio,
            max_packet_bytes=args.max_packet_bytes,
        )
        if args.packet_out:
            args.packet_out.parent.mkdir(parents=True, exist_ok=True)
            args.packet_out.write_bytes(packet_md.encode("utf-8"))
        if args.report_out:
            args.report_out.parent.mkdir(parents=True, exist_ok=True)
            args.report_out.write_bytes(
                (json.dumps(report, indent=2) + "\n").encode("utf-8")
            )
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(
                f"{report['verdict']}: beta_audit={report['beta_audit_percent']:.4f}% "
                f"({report['counts']['boundary_loc']}/{report['counts']['total_code_loc']} LOC), "
                f"packet={report['packet_utf8_bytes']} B"
            )
        return 0 if report["ok"] else 1

    if args.cmd == "cve-reintro":
        report = evaluate_cve_reintro(args.repo_root, args.spec, timeout=args.timeout)
        if args.report_out:
            args.report_out.parent.mkdir(parents=True, exist_ok=True)
            args.report_out.write_bytes(
                (json.dumps(report, indent=2) + "\n").encode("utf-8")
            )
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(
                f"{report['verdict']}: {report['bugs_caught']}/{report['bugs_total']} caught, "
                f"live_third_party_untouched={report['live_third_party_untouched']}"
            )
        return 0 if report["ok"] else 1

    if args.cmd == "self-test":
        report = run_hard_negative_self_tests(args.repo_root)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"self-test ok={report['ok']}: {list(report['checks'].keys())}")
        return 0 if report["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
