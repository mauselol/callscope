//! Parallel per-function feature extraction, `.xdata` unwind signatures,
//! compact sorted-slice mnemonic histograms, and IDF-weighted constant fingerprinting.

use std::cmp::Ordering;
use std::collections::hash_map::RandomState;

use graph::{mask_chunk_rip_bytes, CallGraph, CallKind, GraphFunction, IndirectKind};
use hashbrown::HashMap as FastMap;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use pe64::{MemoryGuard, MemoryLimitExceeded, Pe64};
use rayon::prelude::*;

/// Fast `hashbrown::HashMap` with explicit `RandomState` hasher (required when
/// `hashbrown` is built with `default-features = false`).
pub(crate) type FastU32Map<V> = FastMap<u32, V, RandomState>;

#[inline]
pub(crate) fn new_u32_map<V>(cap: usize) -> FastU32Map<V> {
    FastMap::with_capacity_and_hasher(cap, RandomState::new())
}

/// Lookup a key in a sorted `[(K, u32)]` compact map slice.
#[inline]
pub(crate) fn slice_map_get<K: Ord>(slice: &[(K, u32)], key: &K) -> Option<u32> {
    slice
        .binary_search_by(|(k, _)| k.cmp(key))
        .ok()
        .map(|i| slice[i].1)
}

/// True if `key` exists in a sorted `[(K, u32)]` compact map slice.
#[inline]
pub(crate) fn slice_map_contains_key<K: Ord>(slice: &[(K, u32)], key: &K) -> bool {
    slice.binary_search_by(|(k, _)| k.cmp(key)).is_ok()
}

/// True if `key` exists in a sorted `[T]` compact set slice.
#[inline]
pub(crate) fn slice_set_contains<T: Ord>(slice: &[T], key: &T) -> bool {
    slice.binary_search(key).is_ok()
}

/// Fold a raw unsorted list of keys into a compact, exact-sized sorted `Box<[(K, u32)]>` histogram.
fn fold_counts<K: Ord>(mut raw: Vec<K>) -> Box<[(K, u32)]> {
    if raw.is_empty() {
        return Box::new([]);
    }
    raw.sort_unstable();
    let mut out: Vec<(K, u32)> = Vec::new();
    for item in raw {
        if let Some(last) = out.last_mut() {
            if last.0 == item {
                last.1 = last.1.saturating_add(1);
                continue;
            }
        }
        out.push((item, 1));
    }
    out.into_boxed_slice()
}

/// Sort and deduplicate a list into a compact exact-sized `Box<[T]>`.
fn fold_set<T: Ord>(mut raw: Vec<T>) -> Box<[T]> {
    if raw.is_empty() {
        return Box::new([]);
    }
    raw.sort_unstable();
    raw.dedup();
    raw.into_boxed_slice()
}

/// Compact `.xdata` unwind profile for structural matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct UnwindSignature {
    pub has_unwind: bool,
    pub prolog_size: u8,
    pub stack_alloc_bytes: u64,
    pub pushed_nonvol_count: u8,
    pub has_frame_reg: bool,
    pub has_ehandler: bool,
    pub has_uhandler: bool,
    pub has_cold_chunks: bool,
}

/// Precomputed structural, byte-signature, CFG, unwind, and semantic features for one function.
///
/// Histograms and sets are stored as sorted compact boxed slices (`Box<[(K, u32)]>` / `Box<[T]>`)
/// so empty fields allocate zero heap memory and non-empty fields avoid `BTreeMap` node slack.
#[derive(Debug, Clone)]
pub(crate) struct FunctionFeatures {
    pub primary_rva: u32,
    pub size_bytes: u32,
    pub insn_count: u32,
    pub is_leaf_inferred: bool,
    pub is_thunk: bool,
    /// Number of executable chunks hashed into `masked_digest`.
    pub masked_chunk_count: u32,
    /// Total byte length across all RIP-masked chunks.
    pub masked_len: usize,
    /// Primary 64-bit FNV-1a hash of chunk-segmented RIP-masked bytes (equal to `masked_digest[0]`).
    pub masked_hash: u64,
    /// Compact 256-bit four-lane digest over chunk-segmented RIP-masked bytes (zero heap retention
    /// of duplicated `.text` machine code).
    pub masked_digest: [u64; 4],
    /// Compact 256-bit four-lane digest over unmasked raw chunk bytes (detects identical code
    /// even when PE headers such as `TimeDateStamp` change).
    pub exact_digest: [u64; 4],
    /// Hash of opcodes, registers and large constants. Unlike `masked_digest` it ignores field
    /// offsets, vtable slots and other small numbers, which shift when a class grows.
    pub shape_hash: u64,
    pub mnemonic_hist: Box<[(u16, u32)]>,
    pub mnemonic_bigrams: Box<[(u32, u32)]>,
    pub intra_branch_count: u32,
    pub cond_branch_count: u32,
    pub basic_block_count: u32,
    pub direct_call_count: u32,
    pub tail_call_count: u32,
    pub import_call_count: u32,
    pub vtable_call_count: u32,
    pub other_indirect_call_count: u32,
    pub unwind: UnwindSignature,
    pub imports: Box<[(String, u32)]>,
    pub strings: Box<[(bool, String)]>,
    pub constants: Box<[(u64, u32)]>,
}

/// True when two functions have identical non-empty chunk-segmented RIP-masked machine code.
#[inline]
pub(crate) fn exact_masked_equal(a: &FunctionFeatures, b: &FunctionFeatures) -> bool {
    a.masked_len > 0
        && a.masked_len == b.masked_len
        && a.masked_chunk_count == b.masked_chunk_count
        && a.masked_digest == b.masked_digest
}

/// True when two functions have identical non-empty chunk-segmented raw (unmasked) machine code.
#[inline]
pub(crate) fn exact_unmasked_equal(a: &FunctionFeatures, b: &FunctionFeatures) -> bool {
    a.masked_len > 0
        && a.masked_len == b.masked_len
        && a.masked_chunk_count == b.masked_chunk_count
        && a.exact_digest == b.exact_digest
}

/// Binary-wide feature index for all functions in one PE image.
pub(crate) struct BinaryFeatures {
    pub by_rva: FastU32Map<FunctionFeatures>,
    pub ordered_rvas: Vec<u32>,
}

impl BinaryFeatures {
    /// Extract features in bounded parallel batches (avoiding a full-corpus temporary `Vec`),
    /// cooperatively checking `guard` after each batch when provided.
    pub(crate) fn extract_checked(
        pe: &Pe64,
        graph: &CallGraph,
        batch_size: usize,
        guard: Option<&MemoryGuard>,
    ) -> Result<Self, MemoryLimitExceeded> {
        let count = graph.functions.len();
        let mut by_rva = new_u32_map(count);
        let mut ordered_rvas = Vec::with_capacity(count);
        let chunk_len = batch_size.max(1);

        for (batch_idx, batch) in graph.functions.chunks(chunk_len).enumerate() {
            let extracted: Vec<FunctionFeatures> = batch
                .par_iter()
                .map(|func| extract_function_features(pe, graph, func))
                .collect();
            for feat in extracted {
                ordered_rvas.push(feat.primary_rva);
                by_rva.insert(feat.primary_rva, feat);
            }
            if let Some(g) = guard {
                g.check(&format!(
                    "while extracting relocation features (batch {})",
                    batch_idx + 1
                ))?;
            }
        }
        ordered_rvas.sort_unstable();
        Ok(Self {
            by_rva,
            ordered_rvas,
        })
    }

    #[inline]
    pub(crate) fn get(&self, rva: u32) -> Option<&FunctionFeatures> {
        self.by_rva.get(&rva)
    }
}

/// Inverse-document-frequency (IDF) weights for non-trivial immediate constants
/// computed across the combined old + new function corpus.
pub(crate) struct IdfTable {
    weights: FastMap<u64, f64, RandomState>,
    default_weight: f64,
}

impl IdfTable {
    pub(crate) fn build(old: &BinaryFeatures, new: &BinaryFeatures) -> Self {
        let total_docs = (old.ordered_rvas.len() + new.ordered_rvas.len()).max(1) as f64;
        let mut doc_freq: FastMap<u64, u32, RandomState> =
            FastMap::with_capacity_and_hasher(256, RandomState::new());

        for feat in old.by_rva.values().chain(new.by_rva.values()) {
            for &(c, _) in &feat.constants {
                *doc_freq.entry(c).or_insert(0) += 1;
            }
        }

        let mut weights: FastMap<u64, f64, RandomState> =
            FastMap::with_capacity_and_hasher(doc_freq.len(), RandomState::new());
        for (c, df) in doc_freq {
            let idf = ((total_docs + 1.0) / (df as f64 + 1.0)).ln() + 1.0;
            let width_scale = constant_width_bonus(c);
            weights.insert(c, idf * width_scale);
        }

        let default_weight = ((total_docs + 1.0) / 2.0).ln() + 1.0;
        Self {
            weights,
            default_weight,
        }
    }

    #[inline]
    pub(crate) fn weight(&self, constant: u64) -> f64 {
        self.weights
            .get(&constant)
            .copied()
            .unwrap_or_else(|| self.default_weight * constant_width_bonus(constant))
    }
}

#[inline]
fn constant_width_bonus(c: u64) -> f64 {
    let abs_val = (c as i64).unsigned_abs().min(c);
    if abs_val >= 0x1_0000 {
        1.5
    } else if abs_val >= 0x100 {
        1.2
    } else {
        0.8
    }
}

/// True if `raw_u64` is a trivial small constant (`-7..=7` in 32-bit or 64-bit signed form).
#[inline]
fn is_trivial_constant(raw_u64: u64) -> bool {
    if raw_u64 < 8 {
        return true;
    }
    let s64 = raw_u64 as i64;
    if (-7..=7).contains(&s64) {
        return true;
    }
    if raw_u64 <= u32::MAX as u64 {
        let s32 = (raw_u64 as u32) as i32;
        if (-7..=7).contains(&s32) {
            return true;
        }
    }
    false
}

/// Canonical import display key (`dll!name` or `dll!#ord`, lowercase DLL name).
pub(crate) fn canonical_import_key(imp: &graph::ResolvedImport) -> String {
    let dll = imp.dll.to_ascii_lowercase();
    match (&imp.name, imp.ordinal) {
        (Some(name), _) => format!("{dll}!{name}"),
        (None, Some(ord)) => format!("{dll}!#{ord}"),
        (None, None) => format!("{dll}!iat_0x{:x}", imp.iat_rva),
    }
}

/// Deterministic four-lane 256-bit streaming digest over chunk-segmented RIP-masked bytes.
///
/// Lane 0 matches the historical 64-bit FNV-1a `masked_hash`; lanes 1..3 use independent
/// seeds, multipliers, and bit rotations so exact masked equality checks need zero retained
/// `.text` buffers.
struct MaskedDigest256 {
    h0: u64,
    h1: u64,
    h2: u64,
    h3: u64,
}

impl MaskedDigest256 {
    #[inline]
    fn new() -> Self {
        Self {
            h0: 0xcbf2_9ce4_8422_2325,
            h1: 0x9e37_79b9_7f4a_7c15,
            h2: 0x243f_6a88_85a3_08d3,
            h3: 0xb7e1_5162_8aed_2a6a,
        }
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            let v = u64::from(b);
            self.h0 ^= v;
            self.h0 = self.h0.wrapping_mul(0x0100_0000_01b3);
            self.h1 = (self.h1 ^ v).wrapping_mul(0x94d0_49bb_1331_11eb).rotate_left(13);
            self.h2 = (self.h2 ^ v).wrapping_mul(0xbf58_476d_1ce4_e5b9).rotate_left(27);
            self.h3 = (self.h3 ^ v).wrapping_mul(0x2545_f491_4f6c_dd1d).rotate_left(31);
        }
    }

    #[inline]
    fn write_chunk(&mut self, chunk: &[u8]) {
        self.write_bytes(&(chunk.len() as u32).to_le_bytes());
        self.write_bytes(chunk);
    }

    #[inline]
    fn finish(self) -> [u64; 4] {
        [self.h0, self.h1, self.h2, self.h3]
    }
}

/// Extract all structural, mnemonic, CFG, unwind, import, string, and constant features
/// for a single [`GraphFunction`].
fn extract_function_features(
    pe: &Pe64,
    graph: &CallGraph,
    func: &GraphFunction,
) -> FunctionFeatures {
    let mut digest = MaskedDigest256::new();
    let mut exact_digest = MaskedDigest256::new();
    let mut masked_chunk_count = 0u32;
    let mut masked_len = 0usize;
    let mut raw_mnems: Vec<u16> = Vec::new();
    let mut raw_bigrams: Vec<u32> = Vec::new();
    let mut raw_constants: Vec<u64> = Vec::new();
    let mut shape_hash = 0xcbf2_9ce4_8422_2325u64;

    for &chunk in &func.chunks {
        let Some(bytes) = pe.slice_rva(chunk.start, chunk.len() as usize) else {
            continue;
        };
        exact_digest.write_chunk(bytes);
        let chunk_va = pe.rva_to_va(chunk.start);
        let masked = mask_chunk_rip_bytes(bytes, chunk_va, pe.image_base, &func.chunks);
        masked_len += masked.len();
        masked_chunk_count = masked_chunk_count.saturating_add(1);
        digest.write_chunk(&masked);
        drop(masked);

        let mut decoder = Decoder::with_ip(64, bytes, chunk_va, DecoderOptions::NONE);
        let mut prev_mnem: Option<u16> = None;
        while decoder.can_decode() {
            let insn = decoder.decode();
            if insn.is_invalid() {
                break;
            }
            let mnem = insn.mnemonic();
            // Skip pure alignment padding at tail if present.
            if matches!(mnem, Mnemonic::Nop | Mnemonic::Int3) {
                continue;
            }
            let m_id = mnem as u16;
            raw_mnems.push(m_id);
            if let Some(pm) = prev_mnem {
                raw_bigrams.push((u32::from(pm) << 16) | u32::from(m_id));
            }
            prev_mnem = Some(m_id);

            let mut mix = |v: u64| {
                shape_hash = (shape_hash ^ v).wrapping_mul(0x94d0_49bb_1331_11eb).rotate_left(29);
            };
            mix(m_id.into());
            for op in 0..insn.op_count() {
                mix(insn.op_kind(op) as u64);
                mix(insn.op_register(op) as u64);
            }
            mix(((insn.memory_base() as u64) << 32) | insn.memory_index() as u64);

            // Extract non-trivial immediate constants (excluding stack-frame rsp adjustments & ret imm).
            let is_stack_frame_arith = matches!(mnem, Mnemonic::Add | Mnemonic::Sub)
                && insn.op_count() >= 1
                && insn.op0_register() == Register::RSP;

            if !is_stack_frame_arith && mnem != Mnemonic::Ret {
                for op_idx in 0..insn.op_count() {
                    let raw = match insn.op_kind(op_idx) {
                        OpKind::Immediate8 => Some(u64::from(insn.immediate8())),
                        OpKind::Immediate8_2nd => Some(u64::from(insn.immediate8_2nd())),
                        OpKind::Immediate16 => Some(u64::from(insn.immediate16())),
                        OpKind::Immediate32 => Some(u64::from(insn.immediate32())),
                        OpKind::Immediate64 => Some(insn.immediate64()),
                        OpKind::Immediate8to16 => Some(i64::from(insn.immediate8to16()) as u64),
                        OpKind::Immediate8to32 => Some(i64::from(insn.immediate8to32()) as u64),
                        OpKind::Immediate8to64 => Some(insn.immediate8to64() as u64),
                        OpKind::Immediate32to64 => Some(insn.immediate32to64() as u64),
                        _ => None,
                    };
                    if let Some(val) = raw {
                        if !is_trivial_constant(val) {
                            raw_constants.push(val);
                        }
                        if val > 0xFFFF {
                            shape_hash = (shape_hash ^ val).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                        }
                    }
                }
            }

            // Capture arithmetic constants folded into non-RIP, non-stack `lea` displacements
            // (e.g., `lea eax, [rdx + 0x202]`).
            if mnem == Mnemonic::Lea
                && !insn.is_ip_rel_memory_operand()
                && !matches!(insn.memory_base(), Register::RSP | Register::RBP)
            {
                let disp = insn.memory_displacement64();
                if !is_trivial_constant(disp) {
                    raw_constants.push(disp);
                }
            }
        }
    }

    let masked_digest = digest.finish();
    let exact_digest = exact_digest.finish();
    let masked_hash = masked_digest[0];
    let mnemonic_hist = fold_counts(raw_mnems);
    let mnemonic_bigrams = fold_counts(raw_bigrams);
    let constants = fold_counts(raw_constants);

    // Intra-function branches & approximate basic block count.
    let branches = graph.intra_branches_in(func.primary_rva);
    let intra_branch_count = branches.len() as u32;
    let cond_branch_count = branches.iter().filter(|b| b.is_conditional).count() as u32;
    let mut bb_starts: Vec<u32> = Vec::with_capacity(func.chunks.len() + branches.len() * 2);
    for c in &func.chunks {
        bb_starts.push(c.start);
    }
    for b in &branches {
        bb_starts.push(b.target_rva);
        bb_starts.push(b.site_rva.saturating_add(1));
    }
    bb_starts.sort_unstable();
    bb_starts.dedup();
    let basic_block_count = bb_starts.len().max(1) as u32;

    // Outgoing direct / tail / import calls.
    let mut direct_call_count = 0u32;
    let mut tail_call_count = 0u32;
    let mut import_call_count = 0u32;
    let mut raw_imports: Vec<String> = Vec::new();
    for edge in graph.calls_from(func.primary_rva) {
        match edge.kind {
            CallKind::DirectCall => direct_call_count += 1,
            CallKind::TailCall => tail_call_count += 1,
            CallKind::ImportCall | CallKind::ImportTail => {
                import_call_count += 1;
                if let Some(ref imp) = edge.import {
                    raw_imports.push(canonical_import_key(imp));
                }
            }
        }
    }
    let imports = fold_counts(raw_imports);

    // Indirect / virtual call counts.
    let mut vtable_call_count = 0u32;
    let mut other_indirect_call_count = 0u32;
    for ic in graph.indirect_calls_in(func.primary_rva) {
        match ic.kind {
            IndirectKind::VtableSlot => vtable_call_count += 1,
            IndirectKind::RipMem | IndirectKind::RegDirect | IndirectKind::OtherMem => {
                other_indirect_call_count += 1;
            }
        }
    }

    // `.xdata` unwind signature.
    let unwind = if let Some(rec) = pe.func_by_primary(func.primary_rva) {
        if let Some(ref u) = rec.unwind {
            UnwindSignature {
                has_unwind: true,
                prolog_size: u.prolog_size,
                stack_alloc_bytes: u.stack_alloc_bytes(),
                pushed_nonvol_count: u.pushed_nonvol_regs().len().min(u8::MAX as usize) as u8,
                has_frame_reg: u.frame_reg != 0,
                has_ehandler: u.has_ehandler(),
                has_uhandler: u.has_uhandler(),
                has_cold_chunks: func.has_cold_chunks,
            }
        } else {
            UnwindSignature {
                has_cold_chunks: func.has_cold_chunks,
                ..UnwindSignature::default()
            }
        }
    } else {
        UnwindSignature {
            has_cold_chunks: func.has_cold_chunks,
            ..UnwindSignature::default()
        }
    };

    // Referenced string literals.
    let raw_strings: Vec<(bool, String)> = graph
        .strings_referenced_by(pe, func.primary_rva)
        .into_iter()
        .map(|s| (s.wide, s.value.clone()))
        .collect();
    let strings = fold_set(raw_strings);

    FunctionFeatures {
        primary_rva: func.primary_rva,
        size_bytes: func.size_bytes,
        insn_count: func.insn_count,
        is_leaf_inferred: func.is_leaf_inferred,
        is_thunk: func.is_thunk,
        masked_chunk_count,
        masked_len,
        masked_hash,
        masked_digest,
        exact_digest,
        shape_hash,
        mnemonic_hist,
        mnemonic_bigrams,
        intra_branch_count,
        cond_branch_count,
        basic_block_count,
        direct_call_count,
        tail_call_count,
        import_call_count,
        vtable_call_count,
        other_indirect_call_count,
        unwind,
        imports,
        strings,
        constants,
    }
}

/// True if two sorted slices share at least one equal key (`O(n + m)` merge).
fn sorted_slices_overlap<T: Ord>(a: &[T], b: &[T]) -> bool {
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => return true,
        }
    }
    false
}

/// True if two sorted `[(K, u32)]` slices share at least one equal key (`O(n + m)` merge).
fn sorted_maps_overlap<K: Ord>(a: &[(K, u32)], b: &[(K, u32)]) -> bool {
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => return true,
        }
    }
    false
}

/// True if two functions both reference strings or imports yet have zero overlap in them
/// (prevents false masked-byte matches between tiny wrappers targeting different strings/imports).
pub(crate) fn has_hard_semantic_conflict(a: &FunctionFeatures, b: &FunctionFeatures) -> bool {
    if !a.strings.is_empty() && !b.strings.is_empty() && !sorted_slices_overlap(&a.strings, &b.strings) {
        return true;
    }
    if !a.imports.is_empty() && !b.imports.is_empty() && !sorted_maps_overlap(&a.imports, &b.imports) {
        return true;
    }
    false
}

/// O(n + m) cosine similarity between two sorted `[(K, u32)]` histograms.
fn cosine_u32<K: Ord>(a: &[(K, u32)], b: &[(K, u32)]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            Ordering::Less => {
                let fa = f64::from(a[i].1);
                norm_a += fa * fa;
                i += 1;
            }
            Ordering::Greater => {
                let fb = f64::from(b[j].1);
                norm_b += fb * fb;
                j += 1;
            }
            Ordering::Equal => {
                let fa = f64::from(a[i].1);
                let fb = f64::from(b[j].1);
                norm_a += fa * fa;
                norm_b += fb * fb;
                dot += fa * fb;
                i += 1;
                j += 1;
            }
        }
    }
    while i < a.len() {
        let fa = f64::from(a[i].1);
        norm_a += fa * fa;
        i += 1;
    }
    while j < b.len() {
        let fb = f64::from(b[j].1);
        norm_b += fb * fb;
        j += 1;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (dot / denom).clamp(0.0, 1.0)
    }
}

/// O(n + m) IDF-weighted cosine similarity between two sorted constant histograms.
pub(crate) fn constant_idf_similarity(
    a: &[(u64, u32)],
    b: &[(u64, u32)],
    idf: &IdfTable,
) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            Ordering::Less => {
                let fa = idf.weight(a[i].0) * f64::from(a[i].1);
                norm_a += fa * fa;
                i += 1;
            }
            Ordering::Greater => {
                let fb = idf.weight(b[j].0) * f64::from(b[j].1);
                norm_b += fb * fb;
                j += 1;
            }
            Ordering::Equal => {
                let w = idf.weight(a[i].0);
                let fa = w * f64::from(a[i].1);
                let fb = w * f64::from(b[j].1);
                norm_a += fa * fa;
                norm_b += fb * fb;
                dot += fa * fb;
                i += 1;
                j += 1;
            }
        }
    }
    while i < a.len() {
        let fa = idf.weight(a[i].0) * f64::from(a[i].1);
        norm_a += fa * fa;
        i += 1;
    }
    while j < b.len() {
        let fb = idf.weight(b[j].0) * f64::from(b[j].1);
        norm_b += fb * fb;
        j += 1;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (dot / denom).clamp(0.0, 1.0)
    }
}

/// Ratio similarity `min(a, b) / max(a, b)` with `(0, 0) -> 1.0`.
#[inline]
fn ratio_sim(a: u64, b: u64) -> f64 {
    if a == b {
        1.0
    } else {
        let mx = a.max(b) as f64;
        if mx == 0.0 {
            1.0
        } else {
            (a.min(b) as f64) / mx
        }
    }
}

/// `.xdata` unwind profile similarity in `[0.0, 1.0]`.
fn unwind_similarity(a: &UnwindSignature, b: &UnwindSignature) -> f64 {
    let mut score = 0.0f64;
    let mut weight = 0.0f64;

    weight += 0.15;
    if a.has_unwind == b.has_unwind {
        score += 0.15;
    }

    weight += 0.25;
    score += 0.25 * ratio_sim(a.stack_alloc_bytes, b.stack_alloc_bytes);

    weight += 0.20;
    score += 0.20
        * ratio_sim(
            u64::from(a.pushed_nonvol_count),
            u64::from(b.pushed_nonvol_count),
        );

    weight += 0.10;
    score += 0.10 * ratio_sim(u64::from(a.prolog_size), u64::from(b.prolog_size));

    weight += 0.30;
    let mut flags_match = 0.0;
    if a.has_frame_reg == b.has_frame_reg {
        flags_match += 0.25;
    }
    if a.has_ehandler == b.has_ehandler {
        flags_match += 0.25;
    }
    if a.has_uhandler == b.has_uhandler {
        flags_match += 0.25;
    }
    if a.has_cold_chunks == b.has_cold_chunks {
        flags_match += 0.25;
    }
    score += 0.30 * flags_match;

    (score / weight).clamp(0.0, 1.0)
}

/// CFG branch & call-profile similarity in `[0.0, 1.0]`.
fn cfg_profile_similarity(a: &FunctionFeatures, b: &FunctionFeatures) -> f64 {
    let dims = [
        ratio_sim(u64::from(a.basic_block_count), u64::from(b.basic_block_count)),
        ratio_sim(u64::from(a.intra_branch_count), u64::from(b.intra_branch_count)),
        ratio_sim(u64::from(a.cond_branch_count), u64::from(b.cond_branch_count)),
        ratio_sim(u64::from(a.direct_call_count), u64::from(b.direct_call_count)),
        ratio_sim(u64::from(a.tail_call_count), u64::from(b.tail_call_count)),
        ratio_sim(u64::from(a.import_call_count), u64::from(b.import_call_count)),
        ratio_sim(u64::from(a.vtable_call_count), u64::from(b.vtable_call_count)),
        ratio_sim(
            u64::from(a.other_indirect_call_count),
            u64::from(b.other_indirect_call_count),
        ),
    ];
    let sum: f64 = dims.iter().sum();
    (sum / dims.len() as f64).clamp(0.0, 1.0)
}

/// O(n + m) Jaccard similarity between two sorted string literal sets.
fn string_set_similarity(a: &[(bool, String)], b: &[(bool, String)]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut inter = 0usize;
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        (inter as f64 / union as f64).clamp(0.0, 1.0)
    }
}

/// Compute composite Wave 2 structural + `.xdata` unwind + IDF-weighted constant similarity
/// between two functions in `[0.0, 1.0]`.
pub(crate) fn structural_similarity(
    a: &FunctionFeatures,
    b: &FunctionFeatures,
    idf: &IdfTable,
) -> f64 {
    if exact_masked_equal(a, b) && !has_hard_semantic_conflict(a, b) {
        return 0.99;
    }

    let mut total_score = 0.0f64;
    let mut total_weight = 0.0f64;

    let mnem_sim = cosine_u32(&a.mnemonic_hist, &b.mnemonic_hist);
    total_score += 0.26 * mnem_sim;
    total_weight += 0.26;

    if !a.mnemonic_bigrams.is_empty() || !b.mnemonic_bigrams.is_empty() {
        let bi_sim = cosine_u32(&a.mnemonic_bigrams, &b.mnemonic_bigrams);
        total_score += 0.18 * bi_sim;
        total_weight += 0.18;
    }

    let size_sim = 0.5 * ratio_sim(u64::from(a.size_bytes), u64::from(b.size_bytes))
        + 0.5 * ratio_sim(u64::from(a.insn_count), u64::from(b.insn_count));
    total_score += 0.14 * size_sim;
    total_weight += 0.14;

    let cfg_sim = cfg_profile_similarity(a, b);
    total_score += 0.14 * cfg_sim;
    total_weight += 0.14;

    let unw_sim = unwind_similarity(&a.unwind, &b.unwind);
    total_score += 0.12 * unw_sim;
    total_weight += 0.12;

    if !a.constants.is_empty() || !b.constants.is_empty() {
        let c_sim = constant_idf_similarity(&a.constants, &b.constants, idf);
        total_score += 0.30 * c_sim;
        total_weight += 0.30;
    }

    if !a.imports.is_empty() || !b.imports.is_empty() {
        let imp_sim = cosine_u32(&a.imports, &b.imports);
        total_score += 0.25 * imp_sim;
        total_weight += 0.25;
    }

    if !a.strings.is_empty() || !b.strings.is_empty() {
        let str_sim = string_set_similarity(&a.strings, &b.strings);
        total_score += 0.30 * str_sim;
        total_weight += 0.30;
    }

    let mut final_score = if total_weight > 0.0 {
        total_score / total_weight
    } else {
        0.0
    };
    if a.is_thunk != b.is_thunk {
        final_score *= 0.65;
    }
    if a.is_leaf_inferred != b.is_leaf_inferred {
        final_score *= 0.92;
    }
    // Keep non-exact structural scores strictly below exact masked-code matches (0.99).
    final_score *= 0.92;

    final_score.clamp(0.0, 1.0)
}
