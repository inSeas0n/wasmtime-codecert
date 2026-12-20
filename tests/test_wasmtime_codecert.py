"""End-to-end verification suite for WasmtimeCodeCert (`tests/test_wasmtime_codecert.py`)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LEAN_DIR = REPO_ROOT / "lean"
HARNESS_DIR = REPO_ROOT / "harness"
UPSTREAM_DIR = REPO_ROOT / "third_party" / "wasmtime"


def _base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["ELAN_NO_UPDATE"] = "1"
    env["PYTHONUTF8"] = "1"
    return env


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_lean_build_challenge_and_axioms() -> None:
    env = _base_env()
    for cmd in (
        ["lake", "build"],
        [
            "lake",
            "env",
            "lean",
            "-D",
            "warningAsError=true",
            "-D",
            "warn.sorry=true",
            "Challenge.lean",
        ],
        [
            "lake",
            "env",
            "lean",
            "-D",
            "warningAsError=true",
            "-D",
            "warn.sorry=true",
            "VerifyAxioms.lean",
        ],
    ):
        proc = subprocess.run(
            cmd,
            cwd=str(LEAN_DIR),
            env=env,
            check=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert proc.returncode == 0, f"{cmd} failed:\n{proc.stdout}\n{proc.stderr}"


def test_negative_controls_all_fail_genuinely() -> None:
    env = _base_env()
    neg_files = sorted((LEAN_DIR / "neg").glob("*.lean"))
    assert len(neg_files) >= 10
    for nf in neg_files:
        proc = subprocess.run(
            [
                "lake",
                "env",
                "lean",
                "-D",
                "warningAsError=true",
                "-D",
                "warn.sorry=true",
                str(nf),
            ],
            cwd=str(LEAN_DIR),
            env=env,
            check=False,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert proc.returncode == 1, f"{nf.name} unexpectedly exited {proc.returncode}"
        combined = proc.stdout + "\n" + proc.stderr
        assert not re.search(
            r"unknown module|unknown identifier|expected token|unexpected token",
            combined,
        ), (
            f"{nf.name} failed due to syntax/import error instead of kernel refutation:\n{combined}"
        )


def test_golden_vectors_idempotent_with_lean() -> None:
    gv = REPO_ROOT / "artifacts" / "golden_vectors.json"
    before = gv.read_bytes()
    proc = subprocess.run(
        [
            "lake",
            "env",
            "lean",
            "-D",
            "warningAsError=true",
            "-D",
            "warn.sorry=true",
            "--run",
            "EmitGoldenVectors.lean",
        ],
        cwd=str(LEAN_DIR),
        env=_base_env(),
        check=False,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert proc.returncode == 0, proc.stderr
    assert gv.read_bytes() == before, (
        "EmitGoldenVectors.lean drifted from tracked artifacts/golden_vectors.json"
    )


def test_rust_harness_offline_forbid_unsafe() -> None:
    for rs in sorted(HARNESS_DIR.rglob("*.rs")):
        if "target" in rs.parts:
            continue
        text = rs.read_text(encoding="utf-8")
        assert "#![forbid(unsafe_code)]" in text, (
            f"{rs} missing #![forbid(unsafe_code)]"
        )
    assert (HARNESS_DIR / "Cargo.lock").exists(), "harness/Cargo.lock must be committed"
    proc = subprocess.run(
        ["cargo", "test", "--offline"],
        cwd=str(HARNESS_DIR),
        env=_base_env(),
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, (
        f"cargo test --offline failed:\n{proc.stdout}\n{proc.stderr}"
    )


def test_trust_boundary_and_self_test() -> None:
    script = REPO_ROOT / "scripts" / "trust_audit.py"
    p_b = subprocess.run(
        [sys.executable, str(script), "boundary", str(REPO_ROOT), "--json"],
        cwd=str(REPO_ROOT),
        env=_base_env(),
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert p_b.returncode == 0, p_b.stdout + p_b.stderr
    rep = json.loads(p_b.stdout)
    assert rep["ok"] is True
    assert rep["verdict"] == "PASS_TRUST_BOUNDARY"
    assert rep["beta_audit"] <= 0.05
    c = rep["counts"]
    assert c["rust_unsafe_loc"] == 0
    assert c["lean_forbidden_loc"] == 0
    assert (
        c["boundary_loc"]
        + c["tier2_model_loc"]
        + c["disjoint_proof_lean_loc"]
        + c["safe_host_loc"]
        == c["total_code_loc"]
    )

    p_s = subprocess.run(
        [sys.executable, str(script), "self-test", str(REPO_ROOT), "--json"],
        cwd=str(REPO_ROOT),
        env=_base_env(),
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert p_s.returncode == 0, p_s.stdout + p_s.stderr
    st = json.loads(p_s.stdout)
    assert st["ok"] is True
    assert (
        st["checks"]["silent_pass_mirage_detected"]["verdict"]
        == "FAIL_SILENT_PASS_MIRAGE"
    )


def test_bug_injection_registry_and_patches_consistency() -> None:
    spec = json.loads(
        (REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8")
    )
    assert len(spec["bugs"]) == 9
    for b in spec["bugs"]:
        patch_path = REPO_ROOT / b["patch"]
        assert patch_path.exists(), f"missing patch {b['patch']}"
        assert _sha256(patch_path) == b["patch_sha256"], (
            f"patch SHA mismatch for {b['id']}"
        )
        wj = LEAN_DIR / "BugInjection" / b["category"] / b["id"] / "witness.json"
        wdata = json.loads(wj.read_text(encoding="utf-8"))
        assert wdata["bug_id"] == b["id"]
        assert wdata["witness_token"] == b["expected_witness_token"]
        assert wdata["patch_sha256"] == b["patch_sha256"]
        assert wdata["disproof_theorem"] == b["lean_disproof_theorem"]
        if UPSTREAM_DIR.exists():
            chk = subprocess.run(
                ["git", "-C", str(UPSTREAM_DIR), "apply", "--check", str(patch_path)],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert chk.returncode == 0, (
                f"git apply --check failed for {b['id']}: {chk.stderr}"
            )


def test_seeds_and_sanitization_hygiene() -> None:
    seeds = json.loads(
        (REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(
            encoding="utf-8"
        )
    )
    assert seeds["schema_version"] == "1.3"
    assert seeds["network_mode"] == "no-network"
    assert len(seeds["seeds"]) == 4

    pin = json.loads(
        (REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8")
    )
    assert len(pin["pinned_files"]) >= 20
    if UPSTREAM_DIR.exists():
        for rel, meta in pin["pinned_files"].items():
            p = UPSTREAM_DIR / rel
            assert p.exists(), f"missing pinned upstream file {rel}"
            assert len(meta["sha256"]) == 64, f"non-64-char sha256 for {rel}"
            assert _sha256(p) == meta["sha256"], (
                f"upstream_pin sha256 mismatch for {rel}"
            )

    leak_re = re.compile(
        r"C:\\Users\\|AppData\\Local\\Temp|C:\\Antigravity", re.IGNORECASE
    )
    for art in sorted((REPO_ROOT / "artifacts").glob("*.json")):
        txt = art.read_text(encoding="utf-8")
        assert not leak_re.search(txt), f"workstation path leak in {art.name}"
    llms = REPO_ROOT / "llms.txt"
    if llms.exists():
        assert len(llms.read_bytes()) <= 2560, "llms.txt exceeds 2,560 B cap"
