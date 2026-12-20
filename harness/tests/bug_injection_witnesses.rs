#![forbid(unsafe_code)]

//! Deterministic `9/9` Bug-Injection & CVE-Reintroduction Witness Suite
//! (`harness/tests/bug_injection_witnesses.rs`).
//!
//! Every test passes on clean pinned `bytecodealliance/wasmtime` (`150776ea0b`)
//! and fails with its exact canonical `WITNESS_*` token when the corresponding
//! unified `.diff` patch under `patches/{historical,mutants}/` is applied inside
//! a disposable `TemporaryDirectory()`.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};

use cranelift_codegen::binemit::Reloc;
use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::ir::{Value, types};
use cranelift_entity::EntityRef;
use regalloc2::SpillSlot;
use wasmtime_codecert_harness::{
    build_isa, compile_aarch64_regscaled_load, compile_select_spectre_guard, decode_aarch64_words,
    is_aarch64_ubfm_shift, optimize_licm_loop, upstream_wasmtime_root,
};

fn assert_witness<F: FnOnce()>(token: &str, f: F) {
    if let Err(payload) = catch_unwind(AssertUnwindSafe(f)) {
        let msg = if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_owned()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic>".to_owned()
        };
        panic!("{token}: {msg}");
    }
}

fn extract_fn_body<'a>(src: &'a str, fn_sig: &str) -> &'a str {
    let start = src
        .find(fn_sig)
        .unwrap_or_else(|| panic!("missing function signature {fn_sig}"));
    let tail = &src[start..];
    let mut depth = 0usize;
    let mut seen_open = false;
    for (i, ch) in tail.char_indices() {
        if ch == '{' {
            depth += 1;
            seen_open = true;
        } else if ch == '}' {
            depth = depth.saturating_sub(1);
            if seen_open && depth == 0 {
                return &tail[..=i];
            }
        }
    }
    tail
}

#[test]
fn test_witness_h1_spillslot_24bit_alias() {
    assert_witness("WITNESS_H1_SPILLSLOT_24BIT_ALIAS", || {
        assert_eq!(SpillSlot::MAX, 16_777_215);
        let abi_path = upstream_wasmtime_root()
            .join("cranelift/codegen/src/machinst/abi.rs");
        let src = fs::read_to_string(&abi_path).expect("read abi.rs");
        let body = extract_fn_body(&src, "pub fn compute_frame_layout(");
        assert!(
            body.contains("if spillslots > SpillSlot::MAX"),
            "missing SpillSlot::MAX overflow guard in Callee::compute_frame_layout (GHSA-grwg-pjfq-cww7)"
        );
        assert!(
            body.contains("return Err(CodegenError::ImplLimitExceeded);"),
            "missing ImplLimitExceeded error return for spillslot overflow"
        );
    });
}

#[test]
fn test_witness_h2_x64_jmprel32_neg_wrap() {
    assert_witness("WITNESS_H2_X64_JMPREL32_NEG_WRAP", || {
        let x64_isa = build_isa("x86_64-unknown-linux-gnu", &[]);
        let mut ctrl = ControlPlane::default();
        let mut builder = x64_isa.text_section_builder(2);
        // Func 0 at offset 0 (1 byte); Func 1 at offset 1 (5-byte call, disp at offset 2).
        // pc_rel = 0 - 2 = -2. With addend = i32::MIN + 5 = -2_147_483_643:
        //   pc_rel + addend     = -2_147_483_645 (fits in i32)
        //   pc_rel + addend - 4 = -2_147_483_649 < i32::MIN (must panic, NOT wrap to i32::MAX!).
        builder.append(true, &[0xc3], 1, &mut ctrl);
        let mut call = [0xe8u8, 0, 0, 0, 0];
        call[1..5].copy_from_slice(&(i32::MIN + 5).to_le_bytes());
        let f1 = builder.append(true, &call, 1, &mut ctrl);
        assert_eq!(f1, 1);
        assert!(builder.resolve_reloc(2, Reloc::X86CallPCRel4, -4, 0));

        let res = catch_unwind(AssertUnwindSafe(|| builder.finish(&mut ctrl)));
        assert!(
            res.is_err(),
            "x64 JmpRel32 silently wrapped i32 displacement below i32::MIN (GHSA-wpp4-fx5c-2pjv)"
        );

        let x64_mod = upstream_wasmtime_root()
            .join("cranelift/codegen/src/isa/x64/inst/mod.rs");
        let src = fs::read_to_string(&x64_mod).expect("read x64/inst/mod.rs");
        assert!(
            src.contains("LabelUse::JmpRel32 => 0x8000_0000 - 4,"),
            "x64 LabelUse::JmpRel32::max_neg_range missing -4 PC-end adjustment"
        );
    });
}

#[test]
fn test_witness_h3_aarch64_regscaled_shift_ty() {
    assert_witness("WITNESS_H3_AARCH64_REGSCALED_SHIFT_TY", || {
        // Exact GHSA-jhxm-h53p-jm7w / CVE-2026-34971 trigger:
        // load.i8(base + ishl.i64(idx, 56)) MUST NOT fold into unshifted ldrb [base, idx].
        let bytes = compile_aarch64_regscaled_load(types::I8, types::I64, 56);
        let words = decode_aarch64_words(&bytes);
        let has_shift = words.iter().any(|&w| is_aarch64_ubfm_shift(w));
        assert!(
            has_shift,
            "AArch64 folded ishl.i64(_, 56) into unshifted load.i8 RegScaled (CVE-2026-34971); words={words:#x?}"
        );
    });
}

#[test]
fn test_witness_h4_ssa_value_bitpack_overflow() {
    assert_witness("WITNESS_H4_SSA_VALUE_BITPACK_OVERFLOW", || {
        // Exact GHSA-897f-g5gm-fmxm / CVE-2026-115889 trigger:
        // Value(0) and Value(2^28) must remain distinct with exact 32-bit indices.
        let v0 = Value::new(0);
        let v_hi = Value::new(1usize << 28);
        assert_ne!(
            v0, v_hi,
            "SSA Value bit-packing aliased Value(2^28) onto Value(0) (CVE-2026-115889)"
        );
        assert_eq!(
            v_hi.index(),
            1usize << 28,
            "SSA Value truncated high bits of index 2^28"
        );
    });
}

#[test]
fn test_witness_h5_licm_fuel_amplification() {
    assert_witness("WITNESS_H5_LICM_FUEL_AMPLIFICATION", || {
        // Exact GHSA-pv4f-cfmc-gph7 trigger:
        // With enable_licm=false, loop-invariant pure op inside conditional block MUST NOT hoist.
        let (entry, cond_blk, imul_blk) = optimize_licm_loop(false);
        assert_eq!(
            imul_blk,
            Some(cond_blk),
            "LICM hoisted conditional pure op into preheader entry={entry:?} despite enable_licm=false (GHSA-pv4f-cfmc-gph7)"
        );
    });
}

#[test]
fn test_witness_h6_bulkmem_spectre_bypass() {
    assert_witness("WITNESS_H6_BULKMEM_SPECTRE_BYPASS", || {
        // (a) Verify Cranelift compiles select_spectre_guard to branchless CSEL on AArch64.
        let arm_bytes = compile_select_spectre_guard("aarch64-unknown-linux-gnu");
        let arm_words = decode_aarch64_words(&arm_bytes);
        let csel_count = arm_words
            .iter()
            .filter(|&&w| (w & 0xFFE0_0C00) == 0x9A80_0000)
            .count();
        assert!(csel_count >= 2, "missing AArch64 CSEL Spectre guard instructions");

        // (b) Verify pinned func_environ.rs bulk-memory bounds checks emit select_spectre_guard
        // on both len (`spectre_guard_len`) and addr (`translate_entity_bounds_check`).
        let env_path = upstream_wasmtime_root().join("crates/cranelift/src/func_environ.rs");
        let src = fs::read_to_string(&env_path).expect("read func_environ.rs");
        let guard_len_body = extract_fn_body(&src, "fn spectre_guard_len(");
        assert!(
            guard_len_body.contains("select_spectre_guard("),
            "spectre_guard_len omits select_spectre_guard on bulk-memory length (GHSA-2w65-gj86-pqc2)"
        );
        let bounds_body = extract_fn_body(&src, "fn translate_entity_bounds_check(");
        assert!(
            bounds_body.contains("select_spectre_guard("),
            "translate_entity_bounds_check omits select_spectre_guard on bulk-memory address (GHSA-2w65-gj86-pqc2)"
        );
    });
}

#[test]
fn test_witness_m1_machbuf_curoff_veneer_order() {
    assert_witness("WITNESS_M1_MACHBUF_CUROFF_VENEER_ORDER", || {
        let arm_isa = build_isa("aarch64-unknown-linux-gnu", &[]);
        let mut ctrl = ControlPlane::default();
        let mut builder = arm_isa.text_section_builder(2);
        builder.force_veneers();
        builder.append(true, &[0x00, 0x00, 0x00, 0x94], 4, &mut ctrl);
        builder.append(true, &[0xc0, 0x03, 0x5f, 0xd6], 4, &mut ctrl);
        assert!(builder.resolve_reloc(0, Reloc::Arm64Call, 0, 1));
        // Flush pending veneers BEFORE appending constants pool (issue #15614).
        builder.emit_pending_veneers(&mut ctrl);
        // Live runtime probe BEFORE append() can mask a stubbed emit_pending_veneers():
        // if emit_pending_veneers() actually emitted the 20-byte veneer at [8..28),
        // the buffer length is already 28 so writing 0 to the veneer's PCRel32 slot [24..28)
        // succeeds; if emit_pending_veneers() is a no-op, buffer length is still 8 and this
        // panics immediately at runtime.
        builder.write(24, &0i32.to_le_bytes());
        let const_start = builder.append(false, &[0xDE, 0xAD, 0xBE, 0xEF], 4, &mut ctrl);
        assert_eq!(
            const_start, 28,
            "pending 20-byte veneer was not emitted before constants pool (const_start={const_start})"
        );
        let out = builder.finish(&mut ctrl);
        assert_eq!(
            out.len(),
            32,
            "finish() emitted deferred veneer AFTER constants pool (out.len()={})",
            out.len()
        );
        assert_eq!(&out[28..32], &[0xDE, 0xAD, 0xBE, 0xEF]);

        let buf_path = upstream_wasmtime_root()
            .join("cranelift/codegen/src/machinst/buffer.rs");
        let src = fs::read_to_string(&buf_path).expect("read buffer.rs");
        let cur_body = extract_fn_body(&src, "pub fn cur_offset(&self) -> CodeOffset");
        assert!(
            cur_body.contains("CodeOffset::try_from(self.data.len())"),
            "MachBuffer::cur_offset missing checked 4 GiB CodeOffset::try_from"
        );
    });
}

#[test]
fn test_witness_m2_addend_wrapping_overflow() {
    assert_witness("WITNESS_M2_ADDEND_WRAPPING_OVERFLOW", || {
        let arm_isa = build_isa("aarch64-unknown-linux-gnu", &[]);
        let mut ctrl = ControlPlane::default();
        let mut builder = arm_isa.text_section_builder(2);
        builder.force_veneers();
        // Func 0 at offset 0 (4 bytes); Func 1 at offset 4 (4 bytes).
        builder.append(true, &[0x00, 0x00, 0x00, 0x94], 4, &mut ctrl);
        builder.append(true, &[0xc0, 0x03, 0x5f, 0xd6], 4, &mut ctrl);
        assert!(builder.resolve_reloc(0, Reloc::Arm64Call, 0, 1));
        // Emits 20-byte Branch26 veneer at offset 8..28, queueing PCRel32 at offset 24
        // targeting func 1 (offset 4), so pc_rel = 4 - 24 = -20.
        builder.emit_pending_veneers(&mut ctrl);
        // Write addend = i32::MIN + 10 = -2_147_483_638 into PCRel32 slot at offset 24.
        // Total = -20 + (-2_147_483_638) = -2_147_483_658 < i32::MIN: must panic, NOT wrap!
        builder.write(24, &(i32::MIN + 10).to_le_bytes());
        let res = catch_unwind(AssertUnwindSafe(|| builder.finish(&mut ctrl)));
        assert!(
            res.is_err(),
            "AArch64 LabelUse::PCRel32 silently wrapped pc_rel + addend below i32::MIN"
        );
    });
}

#[test]
fn test_witness_m3_spillslot_halfspace_collision() {
    assert_witness("WITNESS_M3_SPILLSLOT_HALFSPACE_COLLISION", || {
        let abi_path = upstream_wasmtime_root()
            .join("cranelift/codegen/src/machinst/abi.rs");
        let src = fs::read_to_string(&abi_path).expect("read abi.rs");
        let body = extract_fn_body(&src, "pub fn compute_frame_layout(");
        assert!(
            body.contains("if spillslots > SpillSlot::MAX / 2"),
            "Callee::compute_frame_layout weakened SpillSlot::MAX / 2 cap, allowing RA2 cyclic-move temp collision"
        );
    });
}
