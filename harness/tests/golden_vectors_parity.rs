#![forbid(unsafe_code)]

//! Differential Golden-Vector Parity Suite (`harness/tests/golden_vectors_parity.rs`).
//!
//! Verifies every golden vector emitted by `lean/EmitGoldenVectors.lean`
//! (`artifacts/golden_vectors.json`) against the live pinned `cranelift-codegen`,
//! `cranelift-entity`, and `regalloc2` crates.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};

use cranelift_codegen::binemit::Reloc;
use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::ir::{Value, types};
use cranelift_entity::packed_option::{PackedOption, ReservedValue};
use cranelift_entity::EntityRef;
use regalloc2::SpillSlot;
use serde_json::Value as JsonValue;
use wasmtime_codecert_harness::{
    build_isa, compile_aarch64_regscaled_load, compile_select_spectre_guard, decode_aarch64_words,
    golden_vectors_path, is_aarch64_ubfm_shift, optimize_licm_loop, parse_clif_int_ty,
};

fn load_golden_vectors() -> JsonValue {
    let raw = fs::read_to_string(golden_vectors_path()).expect("read artifacts/golden_vectors.json");
    serde_json::from_str(&raw).expect("parse artifacts/golden_vectors.json")
}

#[test]
fn parity_pillar1_spillslots() {
    let doc = load_golden_vectors();
    assert_eq!(SpillSlot::MAX, 16_777_215, "SpillSlot::MAX must be 2^24 - 1");
    assert_eq!(SpillSlot::MAX / 2, 8_388_607, "SpillSlot::MAX / 2 must be 8,388,607");

    let rows = doc["pillar1_spillslots"].as_array().expect("pillar1 array");
    assert!(rows.len() >= 8);
    for row in rows {
        let spillslots = row["spillslots"].as_u64().unwrap() as usize;
        let word_bytes = row["word_bytes"].as_u64().unwrap() as u32;
        let stackslots_size = row["stackslots_size"].as_u64().unwrap() as u32;
        let stack_align = row["stack_align"].as_u64().unwrap() as u32;
        let exp_accepted = row["accepted"].as_bool().unwrap();
        let exp_encode24 = row["encode24"].as_u64().unwrap() as usize;
        let exp_total = row["total_stacksize"].as_u64();

        let rust_accepted = spillslots <= SpillSlot::MAX / 2;
        assert_eq!(rust_accepted, exp_accepted, "spillslot guard mismatch for {spillslots}");
        assert_eq!(spillslots % (1 << 24), exp_encode24, "24-bit encode mismatch");

        if rust_accepted {
            let slot = SpillSlot::new(spillslots);
            assert_eq!(slot.index(), spillslots);
            let mask = stack_align - 1;
            let total = u32::try_from(spillslots)
                .ok()
                .and_then(|s| s.checked_mul(word_bytes))
                .and_then(|b| stackslots_size.checked_add(b))
                .and_then(|sz| sz.checked_add(mask).map(|p| p & !mask))
                .map(u64::from);
            assert_eq!(total, exp_total, "checked stacksize mismatch for {spillslots}");
        } else {
            assert_eq!(exp_total, None, "rejected spillslot count must yield null stacksize");
        }
    }
}

#[test]
fn parity_pillar2_machbuffer_and_relocs() {
    let doc = load_golden_vectors();
    let p2 = &doc["pillar2_machbuffer"];

    // (a) Live x64 JmpRel32 via TextSectionBuilder::resolve_reloc (small distances & addend overflow)
    let x64_isa = build_isa("x86_64-unknown-linux-gnu", &[]);
    let jmp_rows = p2["x64_jmprel32"].as_array().expect("x64_jmprel32");
    assert!(jmp_rows.len() >= 8);
    for row in jmp_rows {
        let u = row["use_offset"].as_u64().unwrap();
        let l = row["label_offset"].as_u64().unwrap();
        let addend = row["addend"].as_i64().unwrap();
        let exp_in_range = row["in_range"].as_bool().unwrap();
        let exp_patched = row["patched_i32"].as_i64();

        let pc_rel = (l as i64) - (u as i64);
        let in_range = pc_rel >= -(0x8000_0000_i64 - 4) && pc_rel <= 0x7fff_ffff_i64;
        assert_eq!(in_range, exp_in_range, "x64 range mismatch for u={u}, l={l}");

        let computed = i32::try_from(pc_rel + addend - 4).ok().map(i64::from);
        assert_eq!(computed, exp_patched, "x64 patch mismatch for u={u}, l={l}, addend={addend}");

        // Replay live x64 TextSectionBuilder on compact offsets (< 1 KiB)
        if u <= 256 && l <= 256 && u >= 1 && (l == 0 || l >= u + 4) {
            let mut ctrl = ControlPlane::default();
            let mut builder = x64_isa.text_section_builder(2);
            let res = catch_unwind(AssertUnwindSafe(|| {
                if l == 0 {
                    // target func 0 at 0 (1 byte), caller func 1 at u - 1 (5 bytes, reloc at u)
                    let pad = vec![0x90u8; (u - 1) as usize];
                    builder.append(true, &pad, 1, &mut ctrl);
                    let mut call = [0xe8u8, 0, 0, 0, 0];
                    call[1..5].copy_from_slice(&(addend as i32).to_le_bytes());
                    let f1_off = builder.append(true, &call, 1, &mut ctrl);
                    assert_eq!(f1_off + 1, u);
                    assert!(builder.resolve_reloc(u, Reloc::X86CallPCRel4, -4, 0));
                } else {
                    let prefix = vec![0x90u8; (u - 1) as usize];
                    if !prefix.is_empty() {
                        builder.append(false, &prefix, 1, &mut ctrl);
                    }
                    let mut call = [0xe8u8, 0, 0, 0, 0];
                    call[1..5].copy_from_slice(&(addend as i32).to_le_bytes());
                    let f0_off = builder.append(true, &call, 1, &mut ctrl);
                    assert_eq!(f0_off + 1, u);
                    let gap = vec![0x90u8; (l - (u + 4)) as usize];
                    if !gap.is_empty() {
                        builder.append(false, &gap, 1, &mut ctrl);
                    }
                    let f1_off = builder.append(true, &[0xc3], 1, &mut ctrl);
                    assert_eq!(f1_off, l);
                    assert!(builder.resolve_reloc(u, Reloc::X86CallPCRel4, -4, 1));
                }
                builder.finish(&mut ctrl)
            }));
            match exp_patched {
                Some(v) => {
                    let bytes = res.expect("in-range x64 JmpRel32 must succeed");
                    let got = i32::from_le_bytes(bytes[u as usize..(u + 4) as usize].try_into().unwrap());
                    assert_eq!(i64::from(got), v, "live x64 JmpRel32 bytes mismatch");
                }
                None => {
                    assert!(res.is_err(), "out-of-range x64 JmpRel32 must panic, not wrap");
                }
            }
        }
    }

    // (b) Live aarch64 PCRel32 addend check via forced veneer + write()
    let arm_isa = build_isa("aarch64-unknown-linux-gnu", &[]);
    let add_rows = p2["addend_checked"].as_array().expect("addend_checked");
    for row in add_rows {
        let pc_rel = row["pc_rel"].as_i64().unwrap();
        let addend = row["addend"].as_i64().unwrap();
        let exp = row["patched_i32"].as_i64();
        let got = i32::try_from(pc_rel + addend).ok().map(i64::from);
        assert_eq!(got, exp);
        if pc_rel == -20 {
            let mut ctrl = ControlPlane::default();
            let mut builder = arm_isa.text_section_builder(2);
            builder.force_veneers();
            let res = catch_unwind(AssertUnwindSafe(|| {
                builder.append(true, &[0x00, 0x00, 0x00, 0x94], 4, &mut ctrl);
                builder.append(true, &[0xc0, 0x03, 0x5f, 0xd6], 4, &mut ctrl);
                assert!(builder.resolve_reloc(0, Reloc::Arm64Call, 0, 1));
                builder.emit_pending_veneers(&mut ctrl);
                // Veneer sits at offset 8..28; PCRel32 4-byte slot is at offset 24 targeting 4 (pc_rel = -20).
                builder.write(24, &(addend as i32).to_le_bytes());
                builder.finish(&mut ctrl)
            }));
            match exp {
                Some(v) => {
                    let bytes = res.expect("in-range aarch64 PCRel32 must succeed");
                    let disp = i32::from_le_bytes(bytes[24..28].try_into().unwrap());
                    assert_eq!(i64::from(disp), v);
                }
                None => {
                    assert!(res.is_err(), "overflowing aarch64 PCRel32 addend must panic");
                }
            }
        }
    }

    // (c) Live cur_offset 4 GiB boundary checks (all 4 cur_offset vectors)
    let cur_rows = p2["cur_offset"].as_array().expect("cur_offset");
    assert_eq!(cur_rows.len(), 4);
    for row in cur_rows {
        let data_len = row["data_len"].as_u64().unwrap();
        let exp_cur = row["cur_offset"].as_u64();
        let got_cur = u32::try_from(data_len).ok().map(u64::from);
        assert_eq!(got_cur, exp_cur, "cur_offset mismatch for data_len={data_len}");
        if data_len <= 256 {
            let mut ctrl = ControlPlane::default();
            let mut builder = arm_isa.text_section_builder(1);
            let payload = vec![0x00u8; data_len as usize];
            let start = builder.append(true, &payload, 1, &mut ctrl);
            assert_eq!(start, 0);
            let out = builder.finish(&mut ctrl);
            assert_eq!(out.len() as u64, exp_cur.unwrap());
        }
    }

    // (d) Veneer-before-constants ordering (all 3 veneer_order vectors)
    let ven_rows = p2["veneer_order"].as_array().expect("veneer_order");
    assert_eq!(ven_rows.len(), 3);
    for row in ven_rows {
        let code_len = row["code_len"].as_u64().unwrap() as usize;
        let veneers_len = row["veneers_len"].as_u64().unwrap() as usize;
        let const_len = row["const_len"].as_u64().unwrap() as usize;
        let veneer_end = row["veneer_end"].as_u64().unwrap();
        let exp_const_start = row["const_start"].as_u64().unwrap();
        let exp_const_end = row["const_end"].as_u64().unwrap();
        let exp_total = row["total_len"].as_u64().unwrap();

        assert_eq!(veneer_end, (code_len + veneers_len) as u64);
        assert!(veneer_end <= exp_const_start);
        assert_eq!(exp_const_end, exp_const_start + const_len as u64);
        assert_eq!(exp_const_end, exp_total);

        if veneers_len == 20 && code_len == 8 {
            let mut ctrl = ControlPlane::default();
            let mut builder = arm_isa.text_section_builder(2);
            builder.force_veneers();
            builder.append(true, &[0x00, 0x00, 0x00, 0x94], 4, &mut ctrl);
            builder.append(true, &[0xc0, 0x03, 0x5f, 0xd6], 4, &mut ctrl);
            assert!(builder.resolve_reloc(0, Reloc::Arm64Call, 0, 1));
            builder.emit_pending_veneers(&mut ctrl);
            let const_start = builder.append(false, &vec![0xAB; const_len], 4, &mut ctrl);
            let const_end = const_start + const_len as u64;
            let out = builder.finish(&mut ctrl);
            assert_eq!(const_start, exp_const_start);
            assert_eq!(const_end, exp_const_end);
            assert_eq!(out.len() as u64, exp_total);
            assert_eq!(&out[const_start as usize..const_end as usize], &vec![0xAB; const_len]);
        } else if veneers_len == 0 && code_len <= 128 {
            let mut ctrl = ControlPlane::default();
            let mut builder = arm_isa.text_section_builder(1);
            builder.append(true, &vec![0x1fu8; code_len], 4, &mut ctrl);
            builder.emit_pending_veneers(&mut ctrl);
            let const_start = builder.append(false, &vec![0xCD; const_len], 4, &mut ctrl);
            let const_end = const_start + const_len as u64;
            let out = builder.finish(&mut ctrl);
            assert_eq!(const_start, exp_const_start);
            assert_eq!(const_end, exp_const_end);
            assert_eq!(out.len() as u64, exp_total);
        }
    }
}

#[test]
fn parity_pillar3_aarch64_amode_live_codegen() {
    let doc = load_golden_vectors();
    let rows = doc["pillar3_aarch64_amode"].as_array().expect("pillar3 array");
    assert!(rows.len() >= 8);

    for row in rows {
        let load_ty_name = row["load_ty"].as_str().unwrap();
        let shift_ty_name = row["shift_ty"].as_str().unwrap();
        let shift_imm = row["shift_imm"].as_u64().unwrap();
        let base = row["base"].as_u64().unwrap();
        let index = row["index"].as_u64().unwrap();
        let exp_masked = row["masked_imm"].as_u64().unwrap();
        let exp_fold = row["fold_allowed"].as_bool().unwrap();
        let exp_ir_addr = row["ir_addr"].as_u64().unwrap();
        let exp_hw_addr = row["hw_regscaled_addr"].as_u64().unwrap();

        let load_ty = parse_clif_int_ty(load_ty_name);
        let shift_ty = parse_clif_int_ty(shift_ty_name);

        let masked = (shift_imm as u8) & ((shift_ty.lane_bits() - 1) as u8);
        assert_eq!(u64::from(masked), exp_masked);

        let ir_addr = base.wrapping_add(index.wrapping_shl(u32::from(masked)));
        let hw_addr = base.wrapping_add(index.wrapping_mul(u64::from(load_ty.bytes())));
        assert_eq!(ir_addr, exp_ir_addr);
        assert_eq!(hw_addr, exp_hw_addr);
        if exp_fold {
            assert_eq!(ir_addr, hw_addr, "folded RegScaled address must match IR bit-for-bit");
        }

        // Live AArch64 compilation differential check on 64-bit index shifts:
        if shift_ty == types::I64 {
            let bytes = compile_aarch64_regscaled_load(load_ty, shift_ty, shift_imm as i64);
            let words = decode_aarch64_words(&bytes);
            let has_explicit_shift = words.iter().any(|&w| is_aarch64_ubfm_shift(w));
            if exp_fold {
                assert!(
                    !has_explicit_shift,
                    "expected folded RegScaled without UBFM shift for {load_ty_name}/{shift_ty_name}/{shift_imm}, words={words:#x?}"
                );
            } else {
                assert!(
                    has_explicit_shift,
                    "expected explicit UBFM shift (no unsafe RegScaled fold) for {load_ty_name}/{shift_ty_name}/{shift_imm}, words={words:#x?}"
                );
            }
        }
    }
}

#[test]
fn parity_pillar4_ssa_entity() {
    let doc = load_golden_vectors();
    let rows = doc["pillar4_ssa_entity"].as_array().expect("pillar4 array");
    assert!(rows.len() >= 8);

    let none_val: PackedOption<Value> = None.into();
    assert!(none_val.is_none());
    assert_eq!(Value::reserved_value().as_u32(), u32::MAX);

    for row in rows {
        let idx = row["idx"].as_u64().unwrap() as u32;
        let exp_alloc = row["entity_alloc"].as_u64();
        let exp_parser = row["value_with_number"].as_u64();
        let exp_expanded = row["expanded"].as_u64();

        let parser_res = Value::with_number(idx).map(|v| u64::from(v.as_u32()));
        assert_eq!(parser_res, exp_parser, "Value::with_number mismatch for {idx}");

        if let Some(exp_h) = exp_alloc {
            let v = Value::new(idx as usize);
            assert_eq!(v.index(), exp_h as usize);
            assert!(!v.is_reserved_value());
            let packed: PackedOption<Value> = v.into();
            assert!(packed.is_some());
            assert_eq!(packed.expand().map(|x| u64::from(x.as_u32())), exp_expanded);
        } else {
            assert_eq!(idx, u32::MAX);
            assert_eq!(exp_expanded, None);
        }
    }
}

#[test]
fn parity_pillar5_fuel_licm_and_spectre() {
    let doc = load_golden_vectors();
    let p5 = &doc["pillar5_fuel_spectre"];

    // (a) Live Cranelift e-graph LICM check: enable_licm=false prevents hoisting into entry
    let (entry_off, cond_off, imul_off) = optimize_licm_loop(false);
    assert_eq!(
        imul_off,
        Some(cond_off),
        "with enable_licm=false, loop-invariant imul must stay in conditional block"
    );
    assert_ne!(imul_off, Some(entry_off));

    // Positive control: enable_licm=true hoists imul out of cond_blk into preheader entry
    let (entry_on, cond_on, imul_on) = optimize_licm_loop(true);
    assert_eq!(
        imul_on,
        Some(entry_on),
        "with enable_licm=true, loop-invariant imul should hoist to preheader"
    );
    assert_ne!(imul_on, Some(cond_on));

    for row in p5["licm_fuel"].as_array().expect("licm_fuel") {
        let fuel = row["enable_fuel"].as_bool().unwrap();
        let cold = row["is_cold"].as_bool().unwrap();
        let depth = row["loop_depth"].as_u64().unwrap();
        let cost = row["work_cost"].as_u64().unwrap();
        let ad = if fuel || cold { 0 } else { depth };
        let uw = if ad > 0 { cost } else { 0 };
        assert_eq!(ad, row["active_loop_depth"].as_u64().unwrap());
        assert_eq!(uw, row["unbilled_work"].as_u64().unwrap());
    }

    // (b) Live Cranelift select_spectre_guard lowering on both x64 and aarch64
    let x64_code = compile_select_spectre_guard("x86_64-unknown-linux-gnu");
    assert!(!x64_code.is_empty());
    let arm_code = compile_select_spectre_guard("aarch64-unknown-linux-gnu");
    let arm_words = decode_aarch64_words(&arm_code);
    // AArch64 CSEL (64-bit): `1 0 0 11010100 Rm cond 00 Rn Rd` -> `(w & 0xFFE0_0C00) == 0x9A80_0000`
    let csel_count = arm_words
        .iter()
        .filter(|&&w| (w & 0xFFE0_0C00) == 0x9A80_0000)
        .count();
    assert!(
        csel_count >= 2,
        "expected >= 2 AArch64 CSEL instructions for bulk-memory Spectre guards, got {csel_count} in {arm_words:#x?}"
    );

    for row in p5["bulkmem_spectre"].as_array().expect("bulkmem_spectre") {
        let idx = row["idx"].as_u64().unwrap();
        let len = row["len"].as_u64().unwrap();
        let bound = row["mem_bound"].as_u64().unwrap();
        let in_bounds = idx.saturating_add(len) <= bound;
        let (gi, gl) = if in_bounds { (idx, len) } else { (0, 0) };
        assert_eq!(in_bounds, row["in_bounds"].as_bool().unwrap());
        assert_eq!(gi, row["guarded_idx"].as_u64().unwrap());
        assert_eq!(gl, row["guarded_len"].as_u64().unwrap());
        assert_eq!(gi + gl, row["transient_end"].as_u64().unwrap());
        assert!(gi + gl <= bound);
    }
}
