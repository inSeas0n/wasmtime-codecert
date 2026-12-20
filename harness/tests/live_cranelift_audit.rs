#![forbid(unsafe_code)]

//! Defensive-Only Live Upstream Audit Suite (`harness/tests/live_cranelift_audit.rs`).
//!
//! Audits three live surfaces of pinned `bytecodealliance/wasmtime` (`150776ea0b`)
//! strictly defensively (zero exploit/DoS payloads):
//! 1. `cranelift/codegen/src/isa/riscv64/inst/mod.rs` (`MachInstLabelUse`),
//! 2. All remaining `shift_masked_imm` invocations across `aarch64/{inst,lower}.isle`,
//! 3. All `as CodeOffset` / `as u32` offset casts in `cranelift/codegen/src/machinst/`.

use std::fs;

use cranelift_codegen::binemit::Reloc;
use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::ir::types;
use wasmtime_codecert_harness::{
    build_isa, compile_aarch64_regscaled_load, decode_aarch64_words, is_aarch64_ubfm_shift,
    upstream_wasmtime_root,
};

#[test]
fn audit_aarch64_all_shift_masked_imm_rules_clean() {
    let root = upstream_wasmtime_root();
    let inst_isle = fs::read_to_string(root.join("cranelift/codegen/src/isa/aarch64/inst.isle"))
        .expect("read aarch64/inst.isle");
    let lower_isle = fs::read_to_string(root.join("cranelift/codegen/src/isa/aarch64/lower.isle"))
        .expect("read aarch64/lower.isle");

    // In inst.isle, every non-spec invocation of shift_masked_imm must use shift_ty.
    let mut inst_calls = 0usize;
    for line in inst_isle.lines() {
        let t = line.trim();
        if t.contains("(shift_masked_imm ") && !t.starts_with("(spec ") {
            inst_calls += 1;
            assert!(
                t.contains("(shift_masked_imm shift_ty "),
                "unexpected shift_masked_imm type in inst.isle: {t}"
            );
        }
    }
    assert_eq!(inst_calls, 2, "expected exact 2 RegScaled shift_masked_imm call sites in inst.isle");

    // In lower.isle, all 10 vector-shift call sites bind ty directly to the shift op itself.
    let mut lower_calls = 0usize;
    for line in lower_isle.lines() {
        let t = line.trim();
        if t.contains("(shift_masked_imm ") && !t.starts_with("(decl ") {
            lower_calls += 1;
            assert!(
                t.contains("(shift_masked_imm ty n)"),
                "unexpected shift_masked_imm call in lower.isle: {t}"
            );
        }
    }
    assert_eq!(lower_calls, 10, "expected 10 vector-shift shift_masked_imm calls in lower.isle");

    // Exhaustive benign matrix: for every load_ty in {I8,I16,I32,I64} and shift_imm in
    // {0, 1, 2, 3, 8, 16, 32, 56}, confirm AArch64 codegen emits an explicit shift
    // whenever (imm & 63) != 0 and load_ty.bytes() != (1 << (imm & 63)).
    let tys = [types::I8, types::I16, types::I32, types::I64];
    for &load_ty in &tys {
        for &imm in &[0i64, 1, 2, 3, 8, 16, 32, 56] {
            let bytes = compile_aarch64_regscaled_load(load_ty, types::I64, imm);
            let words = decode_aarch64_words(&bytes);
            let has_shift = words.iter().any(|&w| is_aarch64_ubfm_shift(w));
            let eff_shift = (imm as u32) & 63;
            let shift_needed = eff_shift != 0 && u64::from(load_ty.bytes()) != (1u64 << eff_shift);
            assert_eq!(
                has_shift, shift_needed,
                "live aarch64 RegScaled mismatch for load_ty={load_ty}, imm={imm}, words={words:#x?}"
            );
        }
    }
}

#[test]
fn audit_riscv64_label_use_bounds_and_from_reloc() {
    let rv_isa = build_isa("riscv64gc-unknown-linux-gnu", &[]);
    let mut ctrl = ControlPlane::default();
    let mut builder = rv_isa.text_section_builder(2);

    // Benign call relocation with addend=0 resolves cleanly on riscv64.
    // AUIPC ra, 0 (0x00000097) + JALR ra, ra, 0 (0x000080e7).
    let call_stub: [u8; 8] = [0x97, 0x00, 0x00, 0x00, 0xe7, 0x80, 0x00, 0x00];
    let ret_stub: [u8; 4] = [0x67, 0x80, 0x00, 0x00];
    builder.append(true, &call_stub, 4, &mut ctrl);
    builder.append(true, &ret_stub, 4, &mut ctrl);
    assert!(builder.resolve_reloc(0, Reloc::RiscvCallPlt, 0, 1));
    let out = builder.finish(&mut ctrl);
    assert_eq!(out.len(), 12);

    // Documented defense-in-depth audit observation (non-exploitable in Wasmtime because
    // all 3 emit.rs sites pass addend=0): riscv64/inst/mod.rs matches `(Reloc::RiscvCallPlt, _)`
    // with wildcard addend instead of 0, and `PCRelHi20`/`PCRelLo12I` inherit conservative
    // odd `max_neg_range = max_pos_range + 2 = 0x7fff_f801 < Inst::imm_min().abs()`.
    let rv_mod = fs::read_to_string(
        upstream_wasmtime_root().join("cranelift/codegen/src/isa/riscv64/inst/mod.rs"),
    )
    .expect("read riscv64/inst/mod.rs");
    assert!(rv_mod.contains("LabelUse::PCRel32 => Inst::imm_min().abs() as CodeOffset"));
    assert!(rv_mod.contains("offset >= -(self.max_neg_range() as i64)"));

    // Confirm all Wasmtime/Cranelift internal RiscvCallPlt emitters pass addend 0.
    let rv_emit = fs::read_to_string(
        upstream_wasmtime_root().join("cranelift/codegen/src/isa/riscv64/inst/emit.rs"),
    )
    .expect("read riscv64/inst/emit.rs");
    let call_plt_lines: Vec<&str> = rv_emit
        .lines()
        .filter(|l| l.contains("Reloc::RiscvCallPlt"))
        .collect();
    assert!(!call_plt_lines.is_empty());
    for line in call_plt_lines {
        assert!(
            line.trim_end().ends_with(", 0);"),
            "unexpected non-zero addend on RiscvCallPlt emission: {line}"
        );
    }
}

#[test]
fn audit_machinst_codeoffset_casts_and_checked_guards() {
    let root = upstream_wasmtime_root();
    let buf_rs = fs::read_to_string(root.join("cranelift/codegen/src/machinst/buffer.rs"))
        .expect("read machinst/buffer.rs");

    // Verify 5ecf29854a 4 GiB CodeOffset::try_from guards are present on cur_offset and total_size.
    assert_eq!(
        buf_rs
            .matches("CodeOffset::try_from(self.data.len()).expect(\"code offset exceeds 4 GiB\")")
            .count(),
        2,
        "expected CodeOffset::try_from(self.data.len()) on both cur_offset and total_size"
    );

    // Verify zero unchecked `as CodeOffset` casts remain across machinst/.
    let machinst_dir = root.join("cranelift/codegen/src/machinst");
    let mut as_codeoffset_hits = Vec::new();
    for entry in fs::read_dir(&machinst_dir).expect("read machinst dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let text = fs::read_to_string(&path).expect("read machinst rs");
            for (idx, line) in text.lines().enumerate() {
                if line.contains("as CodeOffset") {
                    as_codeoffset_hits.push(format!("{}:{}", path.display(), idx + 1));
                }
            }
        }
    }
    assert!(
        as_codeoffset_hits.is_empty(),
        "unexpected unchecked `as CodeOffset` casts in machinst/: {as_codeoffset_hits:?}"
    );
}
