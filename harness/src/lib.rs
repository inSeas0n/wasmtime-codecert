#![forbid(unsafe_code)]

//! Focused `#![forbid(unsafe_code)]` differential verification and bug-injection
//! harness for `WasmtimeCodeCert` targeting pinned `cranelift-codegen` +
//! `cranelift-entity` from `bytecodealliance/wasmtime` (`150776ea0b`).

use std::path::{Path, PathBuf};
use std::str::FromStr;

use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::cursor::{Cursor, FuncCursor};
use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    AbiParam, Block, Function, InstBuilder, MemFlagsData, Opcode, Signature, Type, UserFuncName,
    types,
};
use cranelift_codegen::isa::{self, CallConv, OwnedTargetIsa};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::{Context, CompiledCode};
use target_lexicon::Triple;

/// Resolve the pinned upstream `third_party/wasmtime` directory relative to `CARGO_MANIFEST_DIR`
/// (which resolves inside the disposable TempDir during isolated CVE-reintroduction runs).
pub fn upstream_wasmtime_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("third_party")
        .join("wasmtime")
}

/// Resolve `artifacts/golden_vectors.json` relative to `CARGO_MANIFEST_DIR`.
pub fn golden_vectors_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("artifacts")
        .join("golden_vectors.json")
}

/// Construct a deterministic Cranelift `OwnedTargetIsa` for `triple_str` with optional flags.
pub fn build_isa(triple_str: &str, flag_overrides: &[(&str, &str)]) -> OwnedTargetIsa {
    let mut flag_builder = settings::builder();
    flag_builder
        .set("opt_level", "speed")
        .expect("opt_level=speed");
    for &(k, v) in flag_overrides {
        flag_builder
            .set(k, v)
            .unwrap_or_else(|e| panic!("failed to set flag {k}={v}: {e}"));
    }
    let flags = settings::Flags::new(flag_builder);
    let triple = Triple::from_str(triple_str).expect("valid target triple");
    isa::lookup(triple)
        .unwrap_or_else(|e| panic!("failed to lookup ISA {triple_str}: {e}"))
        .finish(flags)
        .expect("finish TargetIsa")
}

/// Parse scalar CLIF integer type name emitted by `EmitGoldenVectors.lean`.
pub fn parse_clif_int_ty(name: &str) -> Type {
    match name {
        "I8" => types::I8,
        "I16" => types::I16,
        "I32" => types::I32,
        "I64" => types::I64,
        other => panic!("unexpected CLIF int type: {other}"),
    }
}

/// Build and compile `fn(base: i64, idx: i64) -> load_ty` evaluating
/// `load.<load_ty>(iadd(base, ishl.<shift_ty>(idx, shift_imm)))` on AArch64.
pub fn compile_aarch64_regscaled_load(
    load_ty: Type,
    shift_ty: Type,
    shift_imm: i64,
) -> Vec<u8> {
    let isa = build_isa("aarch64-unknown-linux-gnu", &[]);
    let mut sig = Signature::new(CallConv::SystemV);
    sig.params.push(AbiParam::new(types::I64));
    sig.params.push(AbiParam::new(types::I64));
    sig.returns.push(AbiParam::new(load_ty));

    let mut func = Function::with_name_signature(UserFuncName::user(0, 0), sig);
    let entry = func.dfg.make_block();
    func.layout.append_block(entry);
    let base = func.dfg.append_block_param(entry, types::I64);
    let raw_idx = func.dfg.append_block_param(entry, types::I64);

    {
        let mut pos = FuncCursor::new(&mut func);
        pos.goto_bottom(entry);
        let idx_typed = if shift_ty == types::I64 {
            raw_idx
        } else {
            pos.ins().ireduce(shift_ty, raw_idx)
        };
        let k = pos.ins().iconst(types::I64, shift_imm);
        let shifted = pos.ins().ishl(idx_typed, k);
        let shifted64 = if shift_ty == types::I64 {
            shifted
        } else {
            pos.ins().uextend(types::I64, shifted)
        };
        let addr = pos.ins().iadd(base, shifted64);
        let val = pos.ins().load(load_ty, MemFlagsData::trusted(), addr, 0);
        pos.ins().return_(&[val]);
    }

    let mut ctx = Context::for_function(func);
    let mut ctrl = ControlPlane::default();
    let code: &CompiledCode = ctx.compile(&*isa, &mut ctrl).expect("aarch64 compile");
    code.code_buffer().to_vec()
}

/// Decode little-endian 32-bit AArch64 instruction words from a compiled code buffer.
pub fn decode_aarch64_words(bytes: &[u8]) -> Vec<u32> {
    assert_eq!(bytes.len() % 4, 0, "AArch64 code must be 4-byte aligned");
    bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// Check whether an AArch64 32-bit instruction word is a `UBFM` (`lsl #imm`, 32-bit or 64-bit).
/// Encoding: `sf 10 100110 N immr imms Rn Rd` -> bits `[30:23] == 0b10_100110 == 0xA6`.
pub fn is_aarch64_ubfm_shift(word: u32) -> bool {
    ((word >> 23) & 0xFF) == 0b1010_0110
}

/// Build a loop with a conditionally executed block containing a loop-invariant `imul`
/// (`a * b`), optimize with `enable_licm = enable_licm`, and return the block where `imul`
/// resides after `Context::optimize`, alongside `(entry, cond_block)`.
pub fn optimize_licm_loop(enable_licm: bool) -> (Block, Block, Option<Block>) {
    let flag_val = if enable_licm { "true" } else { "false" };
    let isa = build_isa("x86_64-unknown-linux-gnu", &[("enable_licm", flag_val)]);

    let mut sig = Signature::new(CallConv::SystemV);
    sig.params.push(AbiParam::new(types::I64)); // a (loop-invariant)
    sig.params.push(AbiParam::new(types::I64)); // b (loop-invariant)
    sig.params.push(AbiParam::new(types::I64)); // cond (loop-variant / flag)
    sig.params.push(AbiParam::new(types::I64)); // trips
    sig.returns.push(AbiParam::new(types::I64));

    let mut func = Function::with_name_signature(UserFuncName::user(0, 1), sig);
    let entry = func.dfg.make_block();
    let header = func.dfg.make_block();
    let cond_blk = func.dfg.make_block();
    let latch = func.dfg.make_block();
    let exit_blk = func.dfg.make_block();

    for b in [entry, header, cond_blk, latch, exit_blk] {
        func.layout.append_block(b);
    }
    let a = func.dfg.append_block_param(entry, types::I64);
    let b = func.dfg.append_block_param(entry, types::I64);
    let cond = func.dfg.append_block_param(entry, types::I64);
    let trips = func.dfg.append_block_param(entry, types::I64);
    let h_acc = func.dfg.append_block_param(header, types::I64);
    let h_i = func.dfg.append_block_param(header, types::I64);
    let l_acc = func.dfg.append_block_param(latch, types::I64);

    {
        let mut pos = FuncCursor::new(&mut func);

        // entry (preheader): jump header(0, 0)
        pos.goto_bottom(entry);
        let zero = pos.ins().iconst(types::I64, 0);
        pos.ins().jump(header, &[zero.into(), zero.into()]);

        // header: if cond != 0 -> cond_blk else latch(h_acc)
        pos.goto_bottom(header);
        pos.ins()
            .brif(cond, cond_blk, &[], latch, &[h_acc.into()]);

        // cond_blk: loop-invariant pure op (a * b) used only when cond != 0
        pos.goto_bottom(cond_blk);
        let prod = pos.ins().imul(a, b);
        let acc2 = pos.ins().iadd(h_acc, prod);
        pos.ins().jump(latch, &[acc2.into()]);

        // latch: i' = h_i + 1; if i' < trips -> header(l_acc, i') else exit_blk
        pos.goto_bottom(latch);
        let one = pos.ins().iconst(types::I64, 1);
        let next_i = pos.ins().iadd(h_i, one);
        let more = pos.ins().icmp(IntCC::UnsignedLessThan, next_i, trips);
        pos.ins().brif(
            more,
            header,
            &[l_acc.into(), next_i.into()],
            exit_blk,
            &[],
        );

        // exit_blk: return l_acc
        pos.goto_bottom(exit_blk);
        pos.ins().return_(&[l_acc]);
    }

    let mut ctx = Context::for_function(func);
    let mut ctrl = ControlPlane::default();
    ctx.optimize(&*isa, &mut ctrl).expect("egraph optimize");

    let mut imul_block = None;
    for blk in ctx.func.layout.blocks() {
        for inst in ctx.func.layout.block_insts(blk) {
            if ctx.func.dfg.insts[inst].opcode() == Opcode::Imul {
                imul_block = Some(blk);
            }
        }
    }
    (entry, cond_blk, imul_block)
}

/// Compile a `select_spectre_guard` function `fn(idx: i64, len: i64, bound: i64) -> i64`
/// for the requested target triple (`x86_64` or `aarch64`), returning emitted machine bytes.
pub fn compile_select_spectre_guard(triple_str: &str) -> Vec<u8> {
    let isa = build_isa(triple_str, &[]);
    let mut sig = Signature::new(CallConv::SystemV);
    sig.params.push(AbiParam::new(types::I64)); // idx
    sig.params.push(AbiParam::new(types::I64)); // len
    sig.params.push(AbiParam::new(types::I64)); // bound
    sig.returns.push(AbiParam::new(types::I64));

    let mut func = Function::with_name_signature(UserFuncName::user(0, 2), sig);
    let entry = func.dfg.make_block();
    func.layout.append_block(entry);
    let idx = func.dfg.append_block_param(entry, types::I64);
    let len = func.dfg.append_block_param(entry, types::I64);
    let bound = func.dfg.append_block_param(entry, types::I64);

    {
        let mut pos = FuncCursor::new(&mut func);
        pos.goto_bottom(entry);
        let end = pos.ins().iadd(idx, len);
        let oob = pos.ins().icmp(IntCC::UnsignedGreaterThan, end, bound);
        let zero = pos.ins().iconst(types::I64, 0);
        let guarded_len = pos.ins().select_spectre_guard(oob, zero, len);
        let guarded_idx = pos.ins().select_spectre_guard(oob, zero, idx);
        let guarded_end = pos.ins().iadd(guarded_idx, guarded_len);
        pos.ins().return_(&[guarded_end]);
    }

    let mut ctx = Context::for_function(func);
    let mut ctrl = ControlPlane::default();
    let code = ctx
        .compile(&*isa, &mut ctrl)
        .expect("select_spectre_guard compile");
    code.code_buffer().to_vec()
}
