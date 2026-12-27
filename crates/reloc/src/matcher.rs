//! 3-Wave structural cross-build Win64 function matcher and `InlinedIntoCallers` detector.
//!
//! - **Wave 1 (`ExactAnchor`):** optional symbol hints / export names, PE entry point,
//!   unique string-xref anchors (with caller-dominance inlining conflict resolution),
//!   RTTI vtable slot alignment & unique ctor/dtor anchors, and unique RIP-masked byte signatures.
//! - **Wave 2 (`StructuralFingerprint`):** parallel structural, `.xdata` unwind, import,
//!   string, and IDF-weighted constant fingerprint matching with greedy mutual-best selection.
//! - **Wave 3 (`CallgraphPropagation`):** iterative fixed-point propagation across matched
//!   callers, direct/tail callees, `addr_taken_by`, aligned `data_ptr_xref` tables, thunks,
//!   and RTTI class context.
//! - **Position:** lookalikes, such as wrappers that differ only in a vtable slot, are matched by
//!   their place in the call sequences of matched callers and between matched neighbours.
//! - **Post-Pass:** `InlinedIntoCallers` detection + `Ambiguous` near-tie classification.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use graph::{CallGraph, CallKind, ThunkTarget};
use indexmap::IndexMap;
use pe64::{MemoryGuard, MemoryLimitExceeded, Pe64};
use rayon::prelude::*;
use rtti::RttiIndex;
use serde::{Deserialize, Serialize};

use crate::features::{
    exact_masked_equal, exact_unmasked_equal, has_hard_semantic_conflict, new_u32_map,
    slice_map_contains_key, slice_map_get, slice_set_contains, structural_similarity,
    BinaryFeatures, FastU32Map, FunctionFeatures, IdfTable,
};
use crate::vtable::{align_all_vtables, match_rtti_classes, VtableDiff, VtableSlotStatus};

/// Threshold below which Wave 2 uses exact all-pairs parallel scoring rather than
/// inverted-index candidate generation.
const ALL_PAIRS_THRESHOLD: usize = 200_000;

/// Maximum candidate pool per old function in large-binary Wave 2 mode.
const LARGE_BINARY_MAX_CANDIDATES: usize = 128;

/// Maximum fanout of a single matched neighbor when expanding Wave 3 candidate pools.
/// Mega-hub utilities (e.g. `__security_check_cookie`, allocators) with thousands of callers
/// provide little discriminative signal for candidate generation and would otherwise cause
/// quadratic blowup; they are still counted during overlap scoring.
const MAX_WAVE3_HUB_DEGREE: usize = 128;

/// Maximum ranked candidates scored per unmatched old function in a Wave 3 iteration.
const MAX_WAVE3_CANDIDATES: usize = 128;

/// Configurable options for [`relocate_binaries`] and [`relocate_prepared`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelocOptions {
    /// If `true`, allow PE export names to act as Wave 1 exact anchors.
    ///
    /// Defaults to `false` so stripped-binary structural relocation is exercised by default.
    pub use_export_names: bool,
    /// Optional symbol hints for the old binary (`rva -> name`), used when non-empty.
    pub old_symbol_hints: BTreeMap<u32, String>,
    /// Optional symbol hints for the new binary (`rva -> name`), used when non-empty.
    pub new_symbol_hints: BTreeMap<u32, String>,
    /// Minimum Wave 2 structural fingerprint similarity in `[0.0, 1.0]`.
    pub min_structural_score: f64,
    /// Minimum score lead over runner-up candidate to commit a match instead of marking `Ambiguous`.
    pub ambiguity_margin: f64,
    /// Minimum Wave 3 call-graph propagation confidence in `[0.0, 1.0]`.
    pub min_propagation_score: f64,
    /// Maximum fixed-point iterations for Wave 3 call-graph propagation.
    pub max_propagation_iters: usize,
    /// Minimum RIP-masked byte length eligible for Wave 1 unique masked-signature matching.
    pub min_exact_sig_bytes: usize,
    /// If `true`, emit concise wave-level progress lines to `stderr` (never `stdout`).
    #[serde(default)]
    pub progress: bool,
    /// If `true`, use smaller extraction batch sizes to minimize transient memory spikes
    /// while preserving parallel matching on the configured thread pool.
    #[serde(default)]
    pub low_ram: bool,
}

impl Default for RelocOptions {
    fn default() -> Self {
        Self {
            use_export_names: false,
            old_symbol_hints: BTreeMap::new(),
            new_symbol_hints: BTreeMap::new(),
            min_structural_score: 0.62,
            ambiguity_margin: 0.05,
            min_propagation_score: 0.55,
            max_propagation_iters: 16,
            min_exact_sig_bytes: 6,
            progress: false,
            low_ram: false,
        }
    }
}

/// Which matching wave established a function relocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MatchWave {
    /// Wave 1: exact high-confidence anchors (identical binary, RTTI vtable/ctor, unique string,
    /// unique masked sig, PE entry point, or optional symbol/export hints).
    ExactAnchor,
    /// Wave 2: structural mnemonic/CFG, `.xdata` unwind, import, and IDF-constant fingerprint.
    StructuralFingerprint,
    /// Wave 3: iterative call-graph, `addr_taken_by`, and `data_ptr_xref` neighborhood propagation.
    CallgraphPropagation,
}

/// Specific Wave 1 anchor source when `wave == MatchWave::ExactAnchor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AnchorKind {
    /// Matched 1:1 because both PE images are byte-identical.
    IdenticalBinary,
    /// Matched via caller-supplied symbol hint map.
    SymbolHint,
    /// Matched via unique PE export name (`use_export_names == true`).
    ExportName,
    /// Matched via PE `AddressOfEntryPoint`.
    EntryPoint,
    /// Matched via RTTI class & LCS-aligned vtable slot.
    RttiVtableSlot,
    /// Matched via RTTI class unique constructor / destructor.
    RttiCtorDtor,
    /// Matched via unique ASCII / UTF-16LE string literal cross-reference.
    UniqueStringXref,
    /// Matched via binary-wide unique RIP-masked byte signature.
    UniqueMaskedSignature,
}

/// Candidate match reported under [`RelocStatus::Ambiguous`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AmbiguousCandidate {
    /// Candidate function RVA in the new binary.
    pub new_rva: u32,
    /// Similarity score in `[0.0, 1.0]`.
    pub score: f64,
}

/// Cross-build relocation classification for a single old function.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RelocStatus {
    /// Function cleanly relocated to `new_rva` in `wave`.
    Matched {
        new_rva: u32,
        wave: MatchWave,
        anchor: Option<AnchorKind>,
    },
    /// Function no longer exists standalone because it was absorbed/inlined into matched caller(s).
    InlinedIntoCallers { callers_in_new: Vec<u32> },
    /// Multiple indistinguishable candidates (e.g. callerless ICF twins) fell within `ambiguity_margin`.
    Ambiguous { candidates: Vec<AmbiguousCandidate> },
    /// Function had no confident match or inlining caller in the new build (e.g. removed or rewritten).
    Unmatched,
}

/// Per-function relocation result entry in [`RelocReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionMatch {
    /// Primary RVA of the function in the old binary.
    pub old_rva: u32,
    /// Relocated primary RVA in the new binary if [`RelocStatus::Matched`].
    pub new_rva: Option<u32>,
    /// Detailed relocation status.
    pub status: RelocStatus,
    /// Matching wave if matched.
    pub wave: Option<MatchWave>,
    /// Match or inlining-evidence confidence in `[0.0, 1.0]`.
    pub confidence: f64,
    /// Function byte size in the old binary.
    pub old_size_bytes: u32,
    /// Function byte size in the new binary (if matched).
    pub new_size_bytes: Option<u32>,
    /// True if matched old and new functions differ in code bytes, size, instruction count,
    /// imports, strings, constants, or (under identical function layout at the same RVA)
    /// unmasked bytes.
    #[serde(default)]
    pub code_changed: bool,
    /// Human-readable rationale / evidence strings.
    pub evidence: Vec<String>,
}

/// Aggregate counters summarizing a [`RelocReport`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RelocSummary {
    pub old_function_count: usize,
    pub new_function_count: usize,
    pub matched_count: usize,
    pub wave1_exact_count: usize,
    pub wave2_structural_count: usize,
    pub wave3_propagation_count: usize,
    #[serde(default)]
    pub code_changed_count: usize,
    pub inlined_count: usize,
    pub ambiguous_count: usize,
    pub unmatched_old_count: usize,
    pub unmatched_new_count: usize,
    pub vtable_diff_count: usize,
    pub vtable_shifted_slot_count: usize,
    pub vtable_inserted_slot_count: usize,
    pub vtable_removed_slot_count: usize,
    pub vtable_target_changed_count: usize,
}

/// Complete cross-build function and vtable relocation report produced by [`relocate_binaries`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelocReport {
    /// Preferred image base of the old PE image.
    pub old_image_base: u64,
    /// Preferred image base of the new PE image.
    pub new_image_base: u64,
    /// Whether PE export names were enabled as Wave 1 anchors.
    pub use_export_names: bool,
    /// Per-function relocation records sorted by `old_rva`.
    pub matches: Vec<FunctionMatch>,
    /// Structured per-vtable diffs sorted by `(class_name, subobject_offset)`.
    pub vtable_diffs: Vec<VtableDiff>,
    /// Sorted RVAs of functions in the new binary with no matched old counterpart.
    pub unmatched_new_functions: Vec<u32>,
    /// Summary statistics.
    pub summary: RelocSummary,
}

impl RelocReport {
    /// Look up the [`FunctionMatch`] record for `old_rva` (binary search, $O(\log N)$).
    pub fn match_for_old(&self, old_rva: u32) -> Option<&FunctionMatch> {
        self.matches
            .binary_search_by_key(&old_rva, |m| m.old_rva)
            .ok()
            .map(|idx| &self.matches[idx])
    }

    /// Return the relocated `new_rva` for `old_rva` if matched.
    pub fn new_rva_for(&self, old_rva: u32) -> Option<u32> {
        self.match_for_old(old_rva).and_then(|m| m.new_rva)
    }

    /// Return the `old_rva` that relocated to `new_rva`, if any.
    pub fn old_rva_for(&self, new_rva: u32) -> Option<u32> {
        self.matches
            .iter()
            .find(|m| m.new_rva == Some(new_rva))
            .map(|m| m.old_rva)
    }

    /// Look up the [`VtableDiff`] for `(class_name, subobject_offset)` matching either
    /// demangled or mangled class name.
    pub fn vtable_diff(&self, class_name: &str, subobject_offset: u32) -> Option<&VtableDiff> {
        self.vtable_diffs.iter().find(|d| {
            (d.class_name == class_name || d.mangled_class_name == class_name)
                && d.subobject_offset == subobject_offset
        })
    }

    /// Return all [`VtableDiff`] entries belonging to `class_name` (primary + secondary).
    pub fn vtable_diffs_for_class(&self, class_name: &str) -> Vec<&VtableDiff> {
        self.vtable_diffs
            .iter()
            .filter(|d| d.class_name == class_name || d.mangled_class_name == class_name)
            .collect()
    }

    /// Return all functions classified as [`RelocStatus::InlinedIntoCallers`].
    pub fn inlined_functions(&self) -> Vec<&FunctionMatch> {
        self.matches
            .iter()
            .filter(|m| matches!(m.status, RelocStatus::InlinedIntoCallers { .. }))
            .collect()
    }

    /// Return all functions classified as [`RelocStatus::Ambiguous`].
    pub fn ambiguous_functions(&self) -> Vec<&FunctionMatch> {
        self.matches
            .iter()
            .filter(|m| matches!(m.status, RelocStatus::Ambiguous { .. }))
            .collect()
    }

    /// Return all matched functions whose code or referenced features changed.
    pub fn code_changed_matches(&self) -> Vec<&FunctionMatch> {
        self.matches.iter().filter(|m| m.code_changed).collect()
    }

    /// Serialize to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

/// Internal committed 1-to-1 match state.
#[derive(Debug, Clone)]
struct CommittedMatch {
    new_rva: u32,
    wave: MatchWave,
    anchor: Option<AnchorKind>,
    confidence: f64,
    evidence: Vec<String>,
}

/// Mutable bijection state shared across all 3 waves.
struct MatchState {
    old_to_new: FastU32Map<CommittedMatch>,
    new_to_old: FastU32Map<u32>,
}

impl MatchState {
    fn new(cap: usize) -> Self {
        Self {
            old_to_new: new_u32_map(cap),
            new_to_old: new_u32_map(cap),
        }
    }

    #[inline]
    fn is_old_matched(&self, old_rva: u32) -> bool {
        self.old_to_new.contains_key(&old_rva)
    }

    #[inline]
    fn is_new_matched(&self, new_rva: u32) -> bool {
        self.new_to_old.contains_key(&new_rva)
    }

    #[inline]
    fn mapped_new(&self, old_rva: u32) -> Option<u32> {
        self.old_to_new.get(&old_rva).map(|m| m.new_rva)
    }

    fn try_commit(
        &mut self,
        old_rva: u32,
        new_rva: u32,
        wave: MatchWave,
        anchor: Option<AnchorKind>,
        confidence: f64,
        evidence: String,
    ) -> bool {
        if self.is_old_matched(old_rva) || self.is_new_matched(new_rva) {
            return false;
        }
        self.old_to_new.insert(
            old_rva,
            CommittedMatch {
                new_rva,
                wave,
                anchor,
                confidence: confidence.clamp(0.0, 1.0),
                evidence: vec![evidence],
            },
        );
        self.new_to_old.insert(new_rva, old_rva);
        true
    }

    fn rva_map(&self) -> FastU32Map<u32> {
        let mut map = new_u32_map(self.old_to_new.len());
        for (&old_rva, cm) in &self.old_to_new {
            map.insert(old_rva, cm.new_rva);
        }
        map
    }
}

/// Compact, self-contained relocation snapshot of one PE32+ binary.
///
/// Extracting a [`PreparedRelocBinary`] from the old build lets callers drop the entire old
/// [`Pe64`] image (raw bytes + strings + unwind tables) and [`CallGraph`] **before** opening
/// the new build from disk — cutting dual-binary peak RAM roughly in half while guaranteeing
/// bit-for-bit identical [`RelocReport`] output.
pub struct PreparedRelocBinary {
    image_base: u64,
    entry_point_rva: u32,
    pe_content_digest: (u64, [u64; 4]),
    exports: Vec<(u32, String)>,
    thunks: FastU32Map<ThunkTarget>,
    features: BinaryFeatures,
    relational: RelationalIndex,
    rtti: RttiIndex,
}

impl PreparedRelocBinary {
    /// Extract all compact relocation features and relational indices from `(pe, graph, rtti)`.
    ///
    /// Takes ownership of `rtti` to avoid cloning it; `pe` and `graph` can be dropped
    /// immediately after this call returns.
    pub fn extract(pe: &Pe64, graph: &CallGraph, rtti: RttiIndex, low_ram: bool) -> Self {
        let batch_size = if low_ram { 1024 } else { 4096 };
        Self::extract_checked(pe, graph, rtti, batch_size, None)
            .expect("unchecked PreparedRelocBinary::extract cannot fail memory limit")
    }

    /// Extract a compact relocation snapshot in bounded parallel batches, cooperatively checking
    /// `guard` after each feature batch when provided.
    pub fn extract_checked(
        pe: &Pe64,
        graph: &CallGraph,
        rtti: RttiIndex,
        batch_size: usize,
        guard: Option<&MemoryGuard>,
    ) -> Result<Self, MemoryLimitExceeded> {
        let pe_content_digest = pe.content_digest();
        let exports = collect_valid_exports(pe, graph);
        let thunks = collect_thunks(graph);
        let features = BinaryFeatures::extract_checked(pe, graph, batch_size, guard)?;
        let relational = RelationalIndex::build(graph, &rtti);
        Ok(Self {
            image_base: pe.image_base,
            entry_point_rva: pe.entry_point_rva,
            pe_content_digest,
            exports,
            thunks,
            features,
            relational,
            rtti,
        })
    }

    /// Borrow the retained [`RttiIndex`] (e.g. for staged [`crate::relocate_hooks_with_precomputed_old`]).
    pub fn rtti(&self) -> &RttiIndex {
        &self.rtti
    }

    /// Number of functions captured in this snapshot.
    pub fn function_count(&self) -> usize {
        self.features.ordered_rvas.len()
    }

    /// Raw PE `(byte_len, 256-bit digest)` used to detect byte-identical inputs.
    pub fn pe_content_digest(&self) -> (u64, [u64; 4]) {
        self.pe_content_digest
    }

    fn as_view(&self) -> PreparedRelocView<'_> {
        PreparedRelocView {
            image_base: self.image_base,
            entry_point_rva: self.entry_point_rva,
            pe_content_digest: self.pe_content_digest,
            exports: &self.exports,
            thunks: &self.thunks,
            features: &self.features,
            relational: &self.relational,
            rtti: &self.rtti,
        }
    }
}

struct PreparedRelocView<'a> {
    image_base: u64,
    entry_point_rva: u32,
    pe_content_digest: (u64, [u64; 4]),
    exports: &'a [(u32, String)],
    thunks: &'a FastU32Map<ThunkTarget>,
    features: &'a BinaryFeatures,
    relational: &'a RelationalIndex,
    rtti: &'a RttiIndex,
}

fn collect_valid_exports(pe: &Pe64, graph: &CallGraph) -> Vec<(u32, String)> {
    let mut exports = Vec::new();
    for exp in &pe.exports {
        if exp.forwarder.is_none() {
            if let Some(ref name) = exp.name {
                if graph.is_function_entry(exp.rva) {
                    exports.push((exp.rva, name.clone()));
                }
            }
        }
    }
    exports
}

fn collect_thunks(graph: &CallGraph) -> FastU32Map<ThunkTarget> {
    let mut thunks = new_u32_map(64);
    for gf in &graph.functions {
        if let Some(ref target) = gf.thunk_target {
            thunks.insert(gf.primary_rva, target.clone());
        }
    }
    thunks
}

/// Run the full 3-Wave Win64 cross-build function & vtable relocator on two staged
/// [`PreparedRelocBinary`] snapshots (allowing callers to drop `old_pe` and `old_graph`
/// completely before loading the new PE from disk).
pub fn relocate_prepared(
    old: &PreparedRelocBinary,
    new: &PreparedRelocBinary,
    opts: &RelocOptions,
) -> RelocReport {
    relocate_views(&old.as_view(), &new.as_view(), opts)
}

/// Run the full 3-Wave Win64 cross-build function & vtable relocator.
pub fn relocate_binaries(
    old_pe: &Pe64,
    old_graph: &CallGraph,
    old_rtti: &RttiIndex,
    new_pe: &Pe64,
    new_graph: &CallGraph,
    new_rtti: &RttiIndex,
    opts: &RelocOptions,
) -> RelocReport {
    let t_stage = std::time::Instant::now();
    if opts.progress {
        eprintln!(
            "[reloc] extracting features ({} old -> {} new functions)...",
            old_graph.functions.len(),
            new_graph.functions.len()
        );
    }

    let batch_size = if opts.low_ram { 1024 } else { 4096 };
    let old_digest = old_pe.content_digest();
    let new_digest = new_pe.content_digest();

    let (old_feats, new_feats, old_rel, new_rel) = {
        let of = BinaryFeatures::extract_checked(old_pe, old_graph, batch_size, None)
            .expect("unchecked feature extraction");
        let nf = BinaryFeatures::extract_checked(new_pe, new_graph, batch_size, None)
            .expect("unchecked feature extraction");
        let or = RelationalIndex::build(old_graph, old_rtti);
        let nr = RelationalIndex::build(new_graph, new_rtti);
        (of, nf, or, nr)
    };
    let old_exports = collect_valid_exports(old_pe, old_graph);
    let new_exports = collect_valid_exports(new_pe, new_graph);
    let old_thunks = collect_thunks(old_graph);
    let new_thunks = collect_thunks(new_graph);

    if opts.progress {
        eprintln!(
            "[reloc] features extracted in {:.2}s; running Wave 1 (exact anchors)...",
            t_stage.elapsed().as_secs_f64()
        );
    }

    let old_view = PreparedRelocView {
        image_base: old_pe.image_base,
        entry_point_rva: old_pe.entry_point_rva,
        pe_content_digest: old_digest,
        exports: &old_exports,
        thunks: &old_thunks,
        features: &old_feats,
        relational: &old_rel,
        rtti: old_rtti,
    };
    let new_view = PreparedRelocView {
        image_base: new_pe.image_base,
        entry_point_rva: new_pe.entry_point_rva,
        pe_content_digest: new_digest,
        exports: &new_exports,
        thunks: &new_thunks,
        features: &new_feats,
        relational: &new_rel,
        rtti: new_rtti,
    };

    relocate_views(&old_view, &new_view, opts)
}

fn vtables_identical(old_rtti: &RttiIndex, new_rtti: &RttiIndex) -> bool {
    if old_rtti.vtables.len() != new_rtti.vtables.len() {
        return false;
    }
    let mut new_by_rva: FastU32Map<&rtti::VtableInfo> = new_u32_map(new_rtti.vtables.len());
    for vt in &new_rtti.vtables {
        if new_by_rva.insert(vt.vtable_rva, vt).is_some() {
            return false;
        }
    }
    for ovt in &old_rtti.vtables {
        let Some(&nvt) = new_by_rva.get(&ovt.vtable_rva) else {
            return false;
        };
        if ovt.subobject_offset != nvt.subobject_offset
            || ovt.mangled_class_name != nvt.mangled_class_name
            || ovt.col_rva != nvt.col_rva
            || ovt.slots.len() != nvt.slots.len()
        {
            return false;
        }
        for (os, ns) in ovt.slots.iter().zip(nvt.slots.iter()) {
            if os.func_rva != ns.func_rva
                || os.resolved_target_rva != ns.resolved_target_rva
                || os.adjustor_delta != ns.adjustor_delta
                || os.is_pure_stub != ns.is_pure_stub
            {
                return false;
            }
        }
    }
    true
}

fn views_code_and_vtables_identical(old: &PreparedRelocView<'_>, new: &PreparedRelocView<'_>) -> bool {
    if old.image_base != new.image_base
        || old.entry_point_rva != new.entry_point_rva
        || old.features.ordered_rvas != new.features.ordered_rvas
    {
        return false;
    }
    for &rva in &old.features.ordered_rvas {
        let (Some(of), Some(nf)) = (old.features.get(rva), new.features.get(rva)) else {
            return false;
        };
        if of.size_bytes != nf.size_bytes || !exact_unmasked_equal(of, nf) {
            return false;
        }
    }
    vtables_identical(old.rtti, new.rtti)
}

fn relocate_identical_views(
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    opts: &RelocOptions,
    byte_identical: bool,
) -> RelocReport {
    let reason = if byte_identical {
        "byte-identical PE image (exact 1:1 RVA match)"
    } else {
        "identical executable code and vtable layout (exact 1:1 RVA match)"
    };
    let old_feats = old.features;
    let mut matches = Vec::with_capacity(old_feats.ordered_rvas.len());
    for &rva in &old_feats.ordered_rvas {
        let sz = old_feats.get(rva).map_or(0, |f| f.size_bytes);
        matches.push(FunctionMatch {
            old_rva: rva,
            new_rva: Some(rva),
            status: RelocStatus::Matched {
                new_rva: rva,
                wave: MatchWave::ExactAnchor,
                anchor: Some(AnchorKind::IdenticalBinary),
            },
            wave: Some(MatchWave::ExactAnchor),
            confidence: 1.0,
            old_size_bytes: sz,
            new_size_bytes: Some(sz),
            code_changed: false,
            evidence: vec![reason.to_string()],
        });
    }

    let mut new_vt_by_rva: FastU32Map<&rtti::VtableInfo> = new_u32_map(new.rtti.vtables.len());
    for vt in &new.rtti.vtables {
        new_vt_by_rva.insert(vt.vtable_rva, vt);
    }

    let mut vtable_diffs = Vec::with_capacity(old.rtti.vtables.len());
    for old_vt in &old.rtti.vtables {
        if let Some(&new_vt) = new_vt_by_rva.get(&old_vt.vtable_rva) {
            let slots = old_vt
                .slots
                .iter()
                .enumerate()
                .map(|(i, s)| crate::vtable::VtableSlotDiff {
                    old_index: Some(i),
                    new_index: Some(i),
                    old_byte_offset: Some((i as u32).saturating_mul(8)),
                    new_byte_offset: Some((i as u32).saturating_mul(8)),
                    old_func_rva: Some(s.func_rva),
                    new_func_rva: Some(s.func_rva),
                    old_resolved_target_rva: Some(s.resolved_target_rva),
                    new_resolved_target_rva: Some(s.resolved_target_rva),
                    old_adjustor_delta: s.adjustor_delta,
                    new_adjustor_delta: s.adjustor_delta,
                    is_pure_stub: s.is_pure_stub,
                    similarity: 1.0,
                    status: VtableSlotStatus::Unchanged,
                })
                .collect();
            vtable_diffs.push(VtableDiff {
                class_name: old_vt.class_name.clone(),
                mangled_class_name: old_vt.mangled_class_name.clone(),
                subobject_offset: old_vt.subobject_offset,
                new_subobject_offset: new_vt.subobject_offset,
                is_primary: old_vt.is_primary,
                base_subobject: old_vt.base_subobject.clone(),
                old_vtable_rva: old_vt.vtable_rva,
                new_vtable_rva: new_vt.vtable_rva,
                old_col_rva: old_vt.col_rva,
                new_col_rva: new_vt.col_rva,
                old_slot_count: old_vt.slots.len(),
                new_slot_count: new_vt.slots.len(),
                slots,
            });
        }
    }
    vtable_diffs.sort_by(|a, b| {
        a.class_name
            .cmp(&b.class_name)
            .then_with(|| a.subobject_offset.cmp(&b.subobject_offset))
            .then_with(|| a.old_vtable_rva.cmp(&b.old_vtable_rva))
    });

    let count = matches.len();
    let summary = RelocSummary {
        old_function_count: count,
        new_function_count: count,
        matched_count: count,
        wave1_exact_count: count,
        wave2_structural_count: 0,
        wave3_propagation_count: 0,
        code_changed_count: 0,
        inlined_count: 0,
        ambiguous_count: 0,
        unmatched_old_count: 0,
        unmatched_new_count: 0,
        vtable_diff_count: vtable_diffs.len(),
        vtable_shifted_slot_count: 0,
        vtable_inserted_slot_count: 0,
        vtable_removed_slot_count: 0,
        vtable_target_changed_count: 0,
    };

    RelocReport {
        old_image_base: old.image_base,
        new_image_base: new.image_base,
        use_export_names: opts.use_export_names,
        summary,
        matches,
        unmatched_new_functions: Vec::new(),
        vtable_diffs,
    }
}

fn relocate_views(
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    opts: &RelocOptions,
) -> RelocReport {
    let t_total = std::time::Instant::now();
    let old_feats = old.features;
    let new_feats = new.features;
    let old_rtti = old.rtti;
    let new_rtti = new.rtti;

    // Fast path for byte-identical PE images or identical code + vtable layouts (e.g., PE
    // header timestamp-only changes), unless caller-supplied symbol hints differ.
    if opts.old_symbol_hints == opts.new_symbol_hints {
        let byte_identical = old.pe_content_digest == new.pe_content_digest
            && old_feats.ordered_rvas == new_feats.ordered_rvas;
        let code_identical = !byte_identical && views_code_and_vtables_identical(old, new);
        if byte_identical || code_identical {
            if opts.progress {
                let kind = if byte_identical {
                    "byte-identical PE images"
                } else {
                    "identical code + vtable layouts"
                };
                eprintln!(
                    "[reloc] {kind} detected ({} functions); matched 100% in {:.2}s",
                    old_feats.ordered_rvas.len(),
                    t_total.elapsed().as_secs_f64()
                );
            }
            return relocate_identical_views(old, new, opts, byte_identical);
        }
    }

    let idf = IdfTable::build(old_feats, new_feats);

    let mut state = MatchState::new(old_feats.ordered_rvas.len().min(new_feats.ordered_rvas.len()));

    // Collect symbol / export hints (empty when `use_export_names == false` and hints are empty).
    let old_names = collect_symbol_names(old, &opts.old_symbol_hints, opts.use_export_names);
    let new_names = collect_symbol_names(new, &opts.new_symbol_hints, opts.use_export_names);

    // =========================================================================
    // WAVE 1: Exact High-Confidence Anchors
    // =========================================================================
    let t_w1 = std::time::Instant::now();

    // Stage 1A: Explicit symbol hints & optional PE export names.
    wave1_symbol_anchors(old, new, opts, &mut state);

    // Stage 1B: PE AddressOfEntryPoint anchor.
    wave1_entry_point_anchor(
        old.entry_point_rva,
        new.entry_point_rva,
        old_feats,
        new_feats,
        &idf,
        &mut state,
    );

    // Stage 1C: Unique ASCII / UTF-16LE string-xref anchors (with caller-dominance inlining resolution).
    wave1_string_anchors(
        old.relational,
        new.relational,
        old_feats,
        new_feats,
        &idf,
        &mut state,
    );

    // Stage 1D: RTTI class & LCS-aligned vtable slot anchors + unique ctor/dtor anchors.
    {
        let known_o2n = state.rva_map();
        let vt_res = align_all_vtables(
            old_rtti,
            new_rtti,
            old_feats,
            new_feats,
            &idf,
            &known_o2n,
            &state.new_to_old,
            &old_names,
            &new_names,
        );
        for (old_rva, new_rva, conf, reason) in vt_res.slot_anchors {
            if old_feats.get(old_rva).is_some() && new_feats.get(new_rva).is_some() {
                state.try_commit(
                    old_rva,
                    new_rva,
                    MatchWave::ExactAnchor,
                    Some(AnchorKind::RttiVtableSlot),
                    conf,
                    reason,
                );
            }
        }
        for (old_rva, new_rva, conf, reason) in vt_res.ctor_dtor_anchors {
            if old_feats.get(old_rva).is_some() && new_feats.get(new_rva).is_some() {
                state.try_commit(
                    old_rva,
                    new_rva,
                    MatchWave::ExactAnchor,
                    Some(AnchorKind::RttiCtorDtor),
                    conf,
                    reason,
                );
            }
        }
    }

    // Stage 1E: Globally unique same-RVA unmasked exact code (any length >= 1B).
    wave1_same_rva_exact_code(old_rtti, new_rtti, old_feats, new_feats, &mut state);

    // Stage 1F: Binary-wide unique RIP-masked byte signatures.
    let weak = wave1_unique_masked_signatures(
        old_rtti,
        new_rtti,
        old_feats,
        new_feats,
        opts.min_exact_sig_bytes,
        &mut state,
    );
    let w1_matched = state.old_to_new.len();
    if opts.progress {
        eprintln!(
            "[reloc] Wave 1 done: {} matched ({:.2}s); running Wave 2 (structural)...",
            w1_matched,
            t_w1.elapsed().as_secs_f64()
        );
    }

    // =========================================================================
    // WAVE 2: Structural, `.xdata` Unwind & IDF-Weighted Constant Fingerprints
    // =========================================================================
    let t_w2 = std::time::Instant::now();
    match_by_call_order(old, new, &idf, &mut state);
    // Lookalikes wait until the functions around them are matched.
    let held = changed_lookalikes(old_feats, new_feats);
    wave2_structural_matching(old, new, &idf, opts, &held, true, &mut state);
    match_by_call_order(old, new, &idf, &mut state);
    wave3_callgraph_propagation(old, new, &idf, opts, &held, &mut state);
    match_by_position(old, new, &idf, &mut state);
    commit_weak_pairs(weak, old, new, &mut state);
    wave2_structural_matching(old, new, &idf, opts, &held, false, &mut state);
    let none = new_u32_map(0);
    let w2_matched = state.old_to_new.len();
    if opts.progress {
        eprintln!(
            "[reloc] Wave 2 done: {} matched (+{}, {:.2}s); running Wave 3 (propagation)...",
            w2_matched,
            w2_matched.saturating_sub(w1_matched),
            t_w2.elapsed().as_secs_f64()
        );
    }

    // =========================================================================
    // WAVE 3: Iterative Call-Graph, `addr_taken_by` & `data_ptr_xref` Propagation
    // =========================================================================
    let t_w3 = std::time::Instant::now();
    match_by_call_order(old, new, &idf, &mut state);
    wave3_callgraph_propagation(old, new, &idf, opts, &none, &mut state);
    if match_by_position(old, new, &idf, &mut state) > 0 {
        wave3_callgraph_propagation(old, new, &idf, opts, &none, &mut state);
    }
    post_wave3_same_rva_exact_tiebreaker(old, new, &mut state);
    post_wave3_bracketed_exact_tiebreaker(old_rtti, new_rtti, old_feats, new_feats, &mut state);
    let w3_matched = state.old_to_new.len();
    if opts.progress {
        eprintln!(
            "[reloc] Wave 3 done: {} matched (+{}, {:.2}s); running post-pass...",
            w3_matched,
            w3_matched.saturating_sub(w2_matched),
            t_w3.elapsed().as_secs_f64()
        );
    }

    // =========================================================================
    // Finalize Vtable Diffs using full 3-wave match map
    // =========================================================================
    let final_o2n = state.rva_map();
    let final_vt = align_all_vtables(
        old_rtti,
        new_rtti,
        old_feats,
        new_feats,
        &idf,
        &final_o2n,
        &state.new_to_old,
        &old_names,
        &new_names,
    );
    let vtable_diffs = final_vt.diffs;

    // =========================================================================
    // Post-Pass: InlinedIntoCallers Detection & Ambiguous Classification
    // =========================================================================
    let unmatched_old: Vec<u32> = old_feats
        .ordered_rvas
        .iter()
        .copied()
        .filter(|r| !state.is_old_matched(*r))
        .collect();
    let unmatched_new: Vec<u32> = new_feats
        .ordered_rvas
        .iter()
        .copied()
        .filter(|r| !state.is_new_matched(*r))
        .collect();

    // Precompute best old score for each unmatched new function to detect reverse near-ties.
    let mut rev_top_scores: FastU32Map<(f64, f64)> = new_u32_map(unmatched_new.len());
    let mut ambig_candidates_by_old: FastU32Map<Vec<AmbiguousCandidate>> =
        new_u32_map(unmatched_old.len());

    if !unmatched_old.is_empty() && !unmatched_new.is_empty() {
        let use_all_pairs =
            unmatched_old.len().saturating_mul(unmatched_new.len()) <= ALL_PAIRS_THRESHOLD;
        let large_index = if use_all_pairs {
            None
        } else {
            Some(LargeBinaryCandidateIndex::build(&unmatched_new, new_feats))
        };

        let score_unmatched_one = |&old_rva: &u32| {
            let Some(of) = old_feats.get(old_rva) else {
                return (old_rva, Vec::new());
            };
            let indexed_cands: Option<Vec<u32>> =
                large_index.as_ref().map(|idx| idx.candidates_for(of));
            let cand_slice: &[u32] = match indexed_cands.as_deref() {
                Some(c) => c,
                None => &unmatched_new,
            };
            let mut scores: Vec<(u32, f64)> = cand_slice
                .iter()
                .filter_map(|&new_rva| {
                    let nf = new_feats.get(new_rva)?;
                    let s = structural_similarity(of, nf, &idf);
                    if s >= opts.min_structural_score {
                        Some((new_rva, s))
                    } else {
                        None
                    }
                })
                .collect();
            scores.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            if let Some(&(_, best)) = scores.first() {
                let near: Vec<AmbiguousCandidate> = scores
                    .into_iter()
                    .filter(|&(_, s)| best - s <= opts.ambiguity_margin)
                    .take(8)
                    .map(|(new_rva, score)| AmbiguousCandidate { new_rva, score })
                    .collect();
                (old_rva, near)
            } else {
                (old_rva, Vec::new())
            }
        };

        let scored_unmatched: Vec<(u32, Vec<AmbiguousCandidate>)> = unmatched_old
            .par_iter()
            .map(score_unmatched_one)
            .collect();

        for (old_rva, cands) in scored_unmatched {
            for c in &cands {
                let entry = rev_top_scores.entry(c.new_rva).or_insert((0.0, 0.0));
                if c.score > entry.0 {
                    entry.1 = entry.0;
                    entry.0 = c.score;
                } else if c.score > entry.1 {
                    entry.1 = c.score;
                }
            }
            if !cands.is_empty() {
                ambig_candidates_by_old.insert(old_rva, cands);
            }
        }
    }

    if opts.progress {
        eprintln!(
            "[reloc] complete in {:.2}s total",
            t_total.elapsed().as_secs_f64()
        );
    }

    // Assemble final sorted `matches` list and `RelocSummary`.
    let mut matches = Vec::with_capacity(old_feats.ordered_rvas.len());
    let mut summary = RelocSummary {
        old_function_count: old_feats.ordered_rvas.len(),
        new_function_count: new_feats.ordered_rvas.len(),
        unmatched_new_count: unmatched_new.len(),
        vtable_diff_count: vtable_diffs.len(),
        ..RelocSummary::default()
    };

    for vd in &vtable_diffs {
        for s in &vd.slots {
            match s.status {
                VtableSlotStatus::SlotShifted { .. } => summary.vtable_shifted_slot_count += 1,
                VtableSlotStatus::Inserted => summary.vtable_inserted_slot_count += 1,
                VtableSlotStatus::Removed => summary.vtable_removed_slot_count += 1,
                VtableSlotStatus::TargetChanged => summary.vtable_target_changed_count += 1,
                VtableSlotStatus::Unchanged => {}
            }
        }
    }

    let same_function_layout = old_feats.ordered_rvas == new_feats.ordered_rvas;
    for &old_rva in &old_feats.ordered_rvas {
        let old_size = old_feats.get(old_rva).map_or(0, |f| f.size_bytes);

        if let Some(cm) = state.old_to_new.get(&old_rva) {
            let (new_size, code_changed) = match (old_feats.get(old_rva), new_feats.get(cm.new_rva))
            {
                (Some(of), Some(nf)) => {
                    let changed = !exact_masked_equal(of, nf)
                        || of.size_bytes != nf.size_bytes
                        || of.insn_count != nf.insn_count
                        || of.imports != nf.imports
                        || of.strings != nf.strings
                        || of.constants != nf.constants
                        || (same_function_layout
                            && old_rva == cm.new_rva
                            && !exact_unmasked_equal(of, nf));
                    (Some(nf.size_bytes), changed)
                }
                (_, nf_opt) => (nf_opt.map(|f| f.size_bytes), false),
            };
            if code_changed {
                summary.code_changed_count += 1;
            }
            summary.matched_count += 1;
            match cm.wave {
                MatchWave::ExactAnchor => summary.wave1_exact_count += 1,
                MatchWave::StructuralFingerprint => summary.wave2_structural_count += 1,
                MatchWave::CallgraphPropagation => summary.wave3_propagation_count += 1,
            }
            matches.push(FunctionMatch {
                old_rva,
                new_rva: Some(cm.new_rva),
                status: RelocStatus::Matched {
                    new_rva: cm.new_rva,
                    wave: cm.wave,
                    anchor: cm.anchor,
                },
                wave: Some(cm.wave),
                confidence: cm.confidence,
                old_size_bytes: old_size,
                new_size_bytes: new_size,
                code_changed,
                evidence: cm.evidence.clone(),
            });
            continue;
        }

        // Skip `InlinedIntoCallers` when a strong standalone candidate still exists on the new build.
        let has_strong_candidate = ambig_candidates_by_old
            .get(&old_rva)
            .and_then(|cands| cands.first())
            .is_some_and(|c| c.score >= 0.85);
        if !has_strong_candidate {
            if let Some((callers_in_new, conf, evidence)) = detect_inlined_into_callers(
                old_rva,
                old.relational,
                new.relational,
                old_feats,
                new_feats,
                &idf,
                &state,
            ) {
                summary.inlined_count += 1;
                matches.push(FunctionMatch {
                    old_rva,
                    new_rva: None,
                    status: RelocStatus::InlinedIntoCallers { callers_in_new },
                    wave: None,
                    confidence: conf,
                    old_size_bytes: old_size,
                    new_size_bytes: None,
                    code_changed: false,
                    evidence,
                });
                continue;
            }
        }

        // Check `Ambiguous` near-ties (e.g. callerless ICF twins).
        if let Some(cands) = ambig_candidates_by_old.get(&old_rva) {
            let is_ambig = cands.len() >= 2
                || (cands.len() == 1
                    && rev_top_scores
                        .get(&cands[0].new_rva)
                        .is_some_and(|&(b1, b2)| b2 > 0.0 && b1 - b2 <= opts.ambiguity_margin));
            if is_ambig {
                let top_score = cands[0].score;
                let cand_list: String = cands
                    .iter()
                    .map(|c| format!("0x{:x} ({:.3})", c.new_rva, c.score))
                    .collect::<Vec<_>>()
                    .join(", ");
                summary.ambiguous_count += 1;
                matches.push(FunctionMatch {
                    old_rva,
                    new_rva: None,
                    status: RelocStatus::Ambiguous {
                        candidates: cands.clone(),
                    },
                    wave: None,
                    confidence: top_score,
                    old_size_bytes: old_size,
                    new_size_bytes: None,
                    code_changed: false,
                    evidence: vec![format!("ambiguous near-tie candidates: {cand_list}")],
                });
                continue;
            }
        }

        summary.unmatched_old_count += 1;
        matches.push(FunctionMatch {
            old_rva,
            new_rva: None,
            status: RelocStatus::Unmatched,
            wave: None,
            confidence: 0.0,
            old_size_bytes: old_size,
            new_size_bytes: None,
            code_changed: false,
            evidence: Vec::new(),
        });
    }

    RelocReport {
        old_image_base: old.image_base,
        new_image_base: new.image_base,
        use_export_names: opts.use_export_names,
        matches,
        vtable_diffs,
        unmatched_new_functions: unmatched_new,
        summary,
    }
}

/// Collect optional `rva -> name` symbol hints and (if enabled) PE export names for valid functions.
fn collect_symbol_names(
    view: &PreparedRelocView<'_>,
    hints: &BTreeMap<u32, String>,
    use_exports: bool,
) -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    if use_exports {
        for (rva, name) in view.exports {
            map.entry(*rva).or_insert_with(|| name.clone());
        }
    }
    for (&rva, name) in hints {
        if view.features.get(rva).is_some() {
            map.insert(rva, name.clone());
        }
    }
    map
}

/// Wave 1A: match unique symbol hints and (when `opts.use_export_names == true`) unique PE exports.
fn wave1_symbol_anchors(
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    opts: &RelocOptions,
    state: &mut MatchState,
) {
    // Explicit symbol hints first.
    if !opts.old_symbol_hints.is_empty() && !opts.new_symbol_hints.is_empty() {
        let mut old_by_name: IndexMap<&str, Vec<u32>> = IndexMap::new();
        for (&rva, name) in &opts.old_symbol_hints {
            if old.features.get(rva).is_some() {
                old_by_name.entry(name.as_str()).or_default().push(rva);
            }
        }
        let mut new_by_name: IndexMap<&str, Vec<u32>> = IndexMap::new();
        for (&rva, name) in &opts.new_symbol_hints {
            if new.features.get(rva).is_some() {
                new_by_name.entry(name.as_str()).or_default().push(rva);
            }
        }
        for (name, old_rvas) in old_by_name {
            if old_rvas.len() == 1 {
                if let Some(new_rvas) = new_by_name.get(name) {
                    if new_rvas.len() == 1 {
                        state.try_commit(
                            old_rvas[0],
                            new_rvas[0],
                            MatchWave::ExactAnchor,
                            Some(AnchorKind::SymbolHint),
                            1.0,
                            format!("symbol hint `{name}`"),
                        );
                    }
                }
            }
        }
    }

    // Optional PE export names.
    if opts.use_export_names {
        let mut old_by_name: IndexMap<&str, Vec<u32>> = IndexMap::new();
        for (rva, name) in old.exports {
            old_by_name.entry(name.as_str()).or_default().push(*rva);
        }
        let mut new_by_name: IndexMap<&str, Vec<u32>> = IndexMap::new();
        for (rva, name) in new.exports {
            new_by_name.entry(name.as_str()).or_default().push(*rva);
        }
        for (name, old_rvas) in old_by_name {
            if old_rvas.len() == 1 {
                if let Some(new_rvas) = new_by_name.get(name) {
                    if new_rvas.len() == 1 {
                        state.try_commit(
                            old_rvas[0],
                            new_rvas[0],
                            MatchWave::ExactAnchor,
                            Some(AnchorKind::ExportName),
                            1.0,
                            format!("PE export `{name}`"),
                        );
                    }
                }
            }
        }
    }
}

/// Wave 1B: anchor PE `AddressOfEntryPoint` when present in both builds and compatible.
fn wave1_entry_point_anchor(
    old_ep: u32,
    new_ep: u32,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    idf: &IdfTable,
    state: &mut MatchState,
) {
    if old_ep == 0 || new_ep == 0 || state.is_old_matched(old_ep) || state.is_new_matched(new_ep) {
        return;
    }
    if let (Some(of), Some(nf)) = (old_feats.get(old_ep), new_feats.get(new_ep)) {
        if !has_hard_semantic_conflict(of, nf) {
            let sim = structural_similarity(of, nf, idf);
            if sim >= 0.35 {
                let conf = if sim >= 0.95 { 1.0 } else { 0.98 };
                state.try_commit(
                    old_ep,
                    new_ep,
                    MatchWave::ExactAnchor,
                    Some(AnchorKind::EntryPoint),
                    conf,
                    format!("PE entry point 0x{old_ep:x} -> 0x{new_ep:x}"),
                );
            }
        }
    }
}

/// Wave 1C: match functions via binary-wide unique ASCII / UTF-16LE string literal xrefs,
/// resolving many-to-1 conflicts caused by callee inlining via call-graph caller dominance.
fn wave1_string_anchors(
    old_rel: &RelationalIndex,
    new_rel: &RelationalIndex,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    idf: &IdfTable,
    state: &mut MatchState,
) {
    let mut old_str_refs: IndexMap<(bool, String), Vec<u32>> = IndexMap::new();
    for &rva in &old_feats.ordered_rvas {
        if let Some(f) = old_feats.get(rva) {
            for s in &f.strings {
                if s.1.len() >= 3 {
                    old_str_refs.entry(s.clone()).or_default().push(rva);
                }
            }
        }
    }

    let mut new_str_refs: IndexMap<(bool, String), Vec<u32>> = IndexMap::new();
    for &rva in &new_feats.ordered_rvas {
        if let Some(f) = new_feats.get(rva) {
            for s in &f.strings {
                if s.1.len() >= 3 {
                    new_str_refs.entry(s.clone()).or_default().push(rva);
                }
            }
        }
    }

    // Collect all unique-in-both-builds string proposals.
    let mut by_old: BTreeMap<u32, BTreeMap<u32, Vec<String>>> = BTreeMap::new();
    let mut by_new: BTreeMap<u32, BTreeMap<u32, Vec<String>>> = BTreeMap::new();

    for (key, old_list) in &old_str_refs {
        if old_list.len() != 1 {
            continue;
        }
        let Some(new_list) = new_str_refs.get(key) else {
            continue;
        };
        if new_list.len() != 1 {
            continue;
        }
        let old_rva = old_list[0];
        let new_rva = new_list[0];
        let label = if key.0 {
            format!("u\"{}\"", key.1)
        } else {
            format!("\"{}\"", key.1)
        };
        by_old
            .entry(old_rva)
            .or_default()
            .entry(new_rva)
            .or_default()
            .push(label.clone());
        by_new
            .entry(new_rva)
            .or_default()
            .entry(old_rva)
            .or_default()
            .push(label);
    }

    // Pass 1: clean 1-to-1 unique string anchors with zero conflicts.
    for (&old_rva, new_targets) in &by_old {
        if new_targets.len() != 1 {
            continue;
        }
        let (&new_rva, labels) = new_targets.iter().next().unwrap();
        if by_new.get(&new_rva).is_some_and(|m| m.len() == 1) {
            state.try_commit(
                old_rva,
                new_rva,
                MatchWave::ExactAnchor,
                Some(AnchorKind::UniqueStringXref),
                0.99,
                format!("unique string xref {}", labels.join(", ")),
            );
        }
    }

    // Pass 2: Many-to-1 conflicts onto a single `new_rva` (classic inlining absorption, e.g.
    // `entry_alpha` + `mid_beta` both claiming `entry_alpha_v2` via their respective strings).
    for (&new_rva, claimants_map) in &by_new {
        if state.is_new_matched(new_rva) || claimants_map.len() < 2 {
            continue;
        }
        let claimants: Vec<u32> = claimants_map
            .keys()
            .copied()
            .filter(|&o| !state.is_old_matched(o))
            .collect();
        if claimants.len() < 2 {
            continue;
        }

        if let Some(winner) = resolve_caller_dominance(&claimants, old_rel) {
            let labels = &claimants_map[&winner];
            state.try_commit(
                winner,
                new_rva,
                MatchWave::ExactAnchor,
                Some(AnchorKind::UniqueStringXref),
                0.97,
                format!(
                    "unique string xref {} (caller dominates inlined callee in conflict set)",
                    labels.join(", ")
                ),
            );
            continue;
        }

        // Fallback if no caller-callee relationship: require more unique strings AND strong structural lead.
        let Some(nf) = new_feats.get(new_rva) else {
            continue;
        };
        let mut ranked: Vec<(u32, usize, f64)> = claimants
            .iter()
            .filter_map(|&o| {
                let of = old_feats.get(o)?;
                let cnt = claimants_map[&o].len();
                let sim = structural_similarity(of, nf, idf);
                Some((o, cnt, sim))
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.total_cmp(&a.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        if ranked.len() >= 2 && ranked[0].1 > ranked[1].1 && ranked[0].2 >= ranked[1].2 + 0.15 {
            let winner = ranked[0].0;
            let labels = &claimants_map[&winner];
            state.try_commit(
                winner,
                new_rva,
                MatchWave::ExactAnchor,
                Some(AnchorKind::UniqueStringXref),
                0.94,
                format!("dominant unique string xref {}", labels.join(", ")),
            );
        }
    }

    // Pass 3: 1-to-Many conflicts from a single `old_rva` (outlining in new build).
    for (&old_rva, targets_map) in &by_old {
        if state.is_old_matched(old_rva) || targets_map.len() < 2 {
            continue;
        }
        let targets: Vec<u32> = targets_map
            .keys()
            .copied()
            .filter(|&n| !state.is_new_matched(n))
            .collect();
        if targets.len() < 2 {
            continue;
        }
        if let Some(winner) = resolve_caller_dominance(&targets, new_rel) {
            let labels = &targets_map[&winner];
            state.try_commit(
                old_rva,
                winner,
                MatchWave::ExactAnchor,
                Some(AnchorKind::UniqueStringXref),
                0.96,
                format!(
                    "unique string xref {} (outer caller over outlined helper)",
                    labels.join(", ")
                ),
            );
        }
    }
}

/// Given a conflict set of functions in `rel`, return the unique root caller that calls
/// (directly or transitively up to depth 4) at least one other member without being called
/// by any other member.
fn resolve_caller_dominance(members: &[u32], rel: &RelationalIndex) -> Option<u32> {
    let member_set: BTreeSet<u32> = members.iter().copied().collect();
    let mut reachable: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for &m in members {
        let mut reaches = BTreeSet::new();
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut queue: VecDeque<(u32, usize)> = VecDeque::new();
        seen.insert(m);
        queue.push_back((m, 0));
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= 4 {
                continue;
            }
            if let Some(callees) = rel.callees.get(&cur) {
                for &(target, _) in callees {
                    if target != m && member_set.contains(&target) {
                        reaches.insert(target);
                    }
                    if depth + 1 < 4 && seen.insert(target) {
                        queue.push_back((target, depth + 1));
                    }
                }
            }
        }
        reachable.insert(m, reaches);
    }

    let mut roots = Vec::new();
    for &m in members {
        let mut dominates = 0usize;
        let mut dominated_by = 0usize;
        for &other in members {
            if other == m {
                continue;
            }
            let m_calls_other = reachable.get(&m).is_some_and(|s| s.contains(&other));
            let other_calls_m = reachable.get(&other).is_some_and(|s| s.contains(&m));
            if m_calls_other && !other_calls_m {
                dominates += 1;
            } else if other_calls_m && !m_calls_other {
                dominated_by += 1;
            }
        }
        if dominated_by == 0 && dominates > 0 {
            roots.push(m);
        }
    }

    if roots.len() == 1 {
        Some(roots[0])
    } else {
        None
    }
}

/// Match globally unique exact unmasked code sitting at the same RVA (any byte length >= 1).
fn wave1_same_rva_exact_code(
    old_rtti: &RttiIndex,
    new_rtti: &RttiIndex,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    state: &mut MatchState,
) {
    type DigestKey = (usize, u32, [u64; 4]);
    let mut old_buckets: IndexMap<DigestKey, Vec<u32>> = IndexMap::new();
    for &rva in &old_feats.ordered_rvas {
        if let Some(f) = old_feats.get(rva) {
            if f.masked_len >= 1 {
                old_buckets
                    .entry((f.masked_len, f.masked_chunk_count, f.exact_digest))
                    .or_default()
                    .push(rva);
            }
        }
    }

    let mut new_buckets: IndexMap<DigestKey, Vec<u32>> = IndexMap::new();
    for &rva in &new_feats.ordered_rvas {
        if let Some(f) = new_feats.get(rva) {
            if f.masked_len >= 1 {
                new_buckets
                    .entry((f.masked_len, f.masked_chunk_count, f.exact_digest))
                    .or_default()
                    .push(rva);
            }
        }
    }

    for (key, old_list) in old_buckets {
        if old_list.len() != 1 {
            continue;
        }
        let Some(new_list) = new_buckets.get(&key) else {
            continue;
        };
        if new_list.len() != 1 {
            continue;
        }
        let old_rva = old_list[0];
        let new_rva = new_list[0];
        if old_rva != new_rva || state.is_old_matched(old_rva) || state.is_new_matched(new_rva) {
            continue;
        }
        let (Some(of), Some(nf)) = (old_feats.get(old_rva), new_feats.get(new_rva)) else {
            continue;
        };
        if has_hard_semantic_conflict(of, nf)
            || has_rtti_class_conflict(old_rva, new_rva, old_rtti, new_rtti)
        {
            continue;
        }
        state.try_commit(
            old_rva,
            new_rva,
            MatchWave::ExactAnchor,
            Some(AnchorKind::UniqueMaskedSignature),
            0.99,
            format!(
                "unique same-RVA exact code ({}B, hash=0x{:016x})",
                of.masked_len, of.exact_digest[0]
            ),
        );
    }
}

/// Guarded post-Wave-3 tie-breaker for remaining unmatched `(rva, rva)` pairs with identical
/// unmasked machine code when layout continuity holds or RIP-relative bytes themselves match.
fn post_wave3_same_rva_exact_tiebreaker(
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    state: &mut MatchState,
) {
    let (old_rtti, new_rtti) = (old.rtti, new.rtti);
    let (old_feats, new_feats) = (old.features, new.features);
    let same_rva_matches = state
        .old_to_new
        .iter()
        .filter(|&(&old_rva, cm)| cm.new_rva == old_rva)
        .count();
    let strong_layout_continuity =
        !state.old_to_new.is_empty() && same_rva_matches.saturating_mul(2) >= state.old_to_new.len();

    for &rva in &old_feats.ordered_rvas {
        if state.is_old_matched(rva) || state.is_new_matched(rva) {
            continue;
        }
        let (Some(of), Some(nf)) = (old_feats.get(rva), new_feats.get(rva)) else {
            continue;
        };
        let has_identical_rip_target = of.exact_digest != of.masked_digest && of.masked_len >= 5;
        if !strong_layout_continuity && !has_identical_rip_target {
            continue;
        }
        if !exact_unmasked_equal(of, nf)
            || has_hard_semantic_conflict(of, nf)
            || has_rtti_class_conflict(rva, rva, old_rtti, new_rtti)
        {
            continue;
        }
        // The same call target address is a coincidence if the function there moved. Without a
        // matched callee to confirm it, only an unchanged layout is good enough.
        let callees = old.relational.callees.get(&rva).map_or(&[][..], Vec::as_slice);
        let mut mapped = callees.iter().filter_map(|&(c, _)| Some((c, state.mapped_new(c)?))).peekable();
        if !callees.is_empty() && mapped.peek().is_none() && !strong_layout_continuity {
            continue;
        }
        if mapped.any(|(c, n)| c != n) {
            continue;
        }
        state.try_commit(
            rva,
            rva,
            MatchWave::ExactAnchor,
            Some(AnchorKind::UniqueMaskedSignature),
            0.97,
            format!("same-RVA exact unmasked code tie-breaker ({}B)", of.masked_len),
        );
    }
}

/// Break ambiguous/unmatched ties inside small address-ordered brackets bounded by
/// matched neighbors when a RIP-masked exact code signature is unique on both sides
/// within that bracket and features agree completely.
fn post_wave3_bracketed_exact_tiebreaker(
    old_rtti: &RttiIndex,
    new_rtti: &RttiIndex,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    state: &mut MatchState,
) {
    type DigestKey = (usize, u32, [u64; 4]);

    let mut new_index_by_rva: FastU32Map<usize> = new_u32_map(new_feats.ordered_rvas.len());
    for (idx, &rva) in new_feats.ordered_rvas.iter().enumerate() {
        new_index_by_rva.insert(rva, idx);
    }

    for _pass in 0..2 {
        let mut anchors: Vec<(usize, usize)> = Vec::new();
        for (old_idx, &old_rva) in old_feats.ordered_rvas.iter().enumerate() {
            if let Some(cm) = state.old_to_new.get(&old_rva) {
                if let Some(&new_idx) = new_index_by_rva.get(&cm.new_rva) {
                    anchors.push((old_idx, new_idx));
                }
            }
        }
        if anchors.len() < 2 {
            break;
        }

        let mut committed_any = false;
        for w in anchors.windows(2) {
            let (i0, n0) = w[0];
            let (i1, n1) = w[1];
            if i1 <= i0 + 1 || i1 - i0 > 32 || n1 <= n0 + 1 || n1 - n0 > 32 {
                continue;
            }

            let mut old_buckets: IndexMap<DigestKey, Vec<u32>> = IndexMap::new();
            for &old_rva in &old_feats.ordered_rvas[(i0 + 1)..i1] {
                if state.is_old_matched(old_rva) {
                    continue;
                }
                if let Some(f) = old_feats.get(old_rva) {
                    if f.masked_len >= 1 {
                        old_buckets
                            .entry((f.masked_len, f.masked_chunk_count, f.masked_digest))
                            .or_default()
                            .push(old_rva);
                    }
                }
            }
            if old_buckets.is_empty() {
                continue;
            }

            let mut new_buckets: IndexMap<DigestKey, Vec<u32>> = IndexMap::new();
            for &new_rva in &new_feats.ordered_rvas[(n0 + 1)..n1] {
                if state.is_new_matched(new_rva) {
                    continue;
                }
                if let Some(f) = new_feats.get(new_rva) {
                    if f.masked_len >= 1 {
                        new_buckets
                            .entry((f.masked_len, f.masked_chunk_count, f.masked_digest))
                            .or_default()
                            .push(new_rva);
                    }
                }
            }

            for (key, old_list) in old_buckets {
                if old_list.len() != 1 {
                    continue;
                }
                let Some(new_list) = new_buckets.get(&key) else {
                    continue;
                };
                if new_list.len() != 1 {
                    continue;
                }
                let old_rva = old_list[0];
                let new_rva = new_list[0];
                if state.is_old_matched(old_rva) || state.is_new_matched(new_rva) {
                    continue;
                }
                let (Some(of), Some(nf)) = (old_feats.get(old_rva), new_feats.get(new_rva)) else {
                    continue;
                };
                if has_hard_semantic_conflict(of, nf)
                    || has_rtti_class_conflict(old_rva, new_rva, old_rtti, new_rtti)
                    || of.imports != nf.imports
                    || of.strings != nf.strings
                    || of.constants != nf.constants
                {
                    continue;
                }
                if state.try_commit(
                    old_rva,
                    new_rva,
                    MatchWave::CallgraphPropagation,
                    None,
                    0.95,
                    "bracketed exact masked code between matched neighbors".to_string(),
                ) {
                    committed_any = true;
                }
            }
        }

        if !committed_any {
            break;
        }
    }
}

/// across the ENTIRE old binary and unique across the ENTIRE new binary.
fn wave1_unique_masked_signatures(
    old_rtti: &RttiIndex,
    new_rtti: &RttiIndex,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    min_sig_bytes: usize,
    state: &mut MatchState,
) -> Vec<WeakPair> {
    type DigestKey = (usize, u32, [u64; 4]);
    let (old_shapes, new_shapes) = (shape_groups(old_feats), shape_groups(new_feats));
    let mut weak = Vec::new();
    let mut old_buckets: IndexMap<DigestKey, Vec<u32>> = IndexMap::new();
    for &rva in &old_feats.ordered_rvas {
        if let Some(f) = old_feats.get(rva) {
            if f.masked_len >= min_sig_bytes {
                old_buckets
                    .entry((f.masked_len, f.masked_chunk_count, f.masked_digest))
                    .or_default()
                    .push(rva);
            }
        }
    }

    let mut new_buckets: IndexMap<DigestKey, Vec<u32>> = IndexMap::new();
    for &rva in &new_feats.ordered_rvas {
        if let Some(f) = new_feats.get(rva) {
            if f.masked_len >= min_sig_bytes {
                new_buckets
                    .entry((f.masked_len, f.masked_chunk_count, f.masked_digest))
                    .or_default()
                    .push(rva);
            }
        }
    }

    for (key, old_list) in old_buckets {
        if old_list.len() != 1 {
            continue;
        }
        let Some(new_list) = new_buckets.get(&key) else {
            continue;
        };
        if new_list.len() != 1 {
            continue;
        }
        let old_rva = old_list[0];
        let new_rva = new_list[0];
        if state.is_old_matched(old_rva) || state.is_new_matched(new_rva) {
            continue;
        }
        let (Some(of), Some(nf)) = (old_feats.get(old_rva), new_feats.get(new_rva)) else {
            continue;
        };
        if has_hard_semantic_conflict(of, nf) {
            continue;
        }
        if has_rtti_class_conflict(old_rva, new_rva, old_rtti, new_rtti) {
            continue;
        }
        // Alone in its shape, or in a group that is the same in both builds: nothing shifted.
        if old_shapes.get(&of.shape_hash) != new_shapes.get(&nf.shape_hash) {
            weak.push((old_rva, new_rva));
            continue;
        }
        state.try_commit(
            old_rva,
            new_rva,
            MatchWave::ExactAnchor,
            Some(AnchorKind::UniqueMaskedSignature),
            0.96,
            format!(
                "unique RIP-masked signature ({}B, hash=0x{:016x})",
                of.masked_len, of.masked_hash
            ),
        );
    }
    weak
}

/// Largest call-sequence alignment, in cells (old calls x new calls).
const MAX_ALIGN_CELLS: usize = 1 << 20;

/// Most functions between two matched neighbours that are aligned by address order.
const MAX_ADDRESS_GAP: usize = 256;

/// Signature matches that are unique by their bytes, but only because of a small number such as a
/// vtable slot: other functions have the same shape, so the slot may simply have shifted onto them.
type WeakPair = (u32, u32);

/// Functions per shape, as sorted digests, to see whether a group of lookalikes changed at all.
fn shape_groups(feats: &BinaryFeatures) -> HashMap<u64, Vec<[u64; 4]>> {
    let mut groups: HashMap<u64, Vec<[u64; 4]>> = HashMap::new();
    for f in feats.by_rva.values() {
        groups.entry(f.shape_hash).or_default().push(f.masked_digest);
    }
    for g in groups.values_mut() {
        g.sort_unstable();
    }
    groups
}

/// Old functions that share their shape with others, in a group that differs between the builds.
fn changed_lookalikes(old: &BinaryFeatures, new: &BinaryFeatures) -> FastU32Map<()> {
    let (old_shapes, new_shapes) = (shape_groups(old), shape_groups(new));
    old.by_rva
        .values()
        .filter(|f| {
            let (a, b) = (old_shapes.get(&f.shape_hash), new_shapes.get(&f.shape_hash));
            a.map_or(0, Vec::len).max(b.map_or(0, Vec::len)) > 1 && a != b
        })
        .map(|f| (f.primary_rva, ()))
        .collect()
}

/// Match callees by their position in the call sequences of already matched callers.
fn match_by_call_order(
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    idf: &IdfTable,
    state: &mut MatchState,
) -> usize {
    let mut total = 0;
    for _round in 0..6 {
        let votes: Vec<(u32, u32)> = state
            .old_to_new
            .par_iter()
            .filter_map(|(caller, cm)| {
                let a = old.relational.call_seq.get(caller)?;
                let b = new.relational.call_seq.get(&cm.new_rva)?;
                Some(call_order_votes(a, b, old, new, idf, state))
            })
            .flatten_iter()
            .collect();

        // Keep pairs on which every caller agrees, in both directions.
        let mut by_old: FastU32Map<Option<u32>> = new_u32_map(votes.len());
        let mut by_new: FastU32Map<Option<u32>> = new_u32_map(votes.len());
        for &(o, n) in &votes {
            let e = by_old.entry(o).or_insert(Some(n));
            if *e != Some(n) {
                *e = None;
            }
            let e = by_new.entry(n).or_insert(Some(o));
            if *e != Some(o) {
                *e = None;
            }
        }
        let mut agreed: Vec<(u32, u32)> = by_old
            .iter()
            .filter_map(|(&o, n)| n.map(|n| (o, n)))
            .filter(|(o, n)| by_new.get(n) == Some(&Some(*o)))
            .collect();
        agreed.sort_unstable();

        let mut committed = 0;
        for (o, n) in agreed {
            let (Some(of), Some(nf)) = (old.features.get(o), new.features.get(n)) else {
                continue;
            };
            if has_hard_semantic_conflict(of, nf)
                || has_rtti_class_conflict(o, n, old.rtti, new.rtti)
            {
                continue;
            }
            let confidence = if exact_masked_equal(of, nf) { 0.95 } else { 0.9 };
            let evidence = "same position in the call sequence of matched callers".to_string();
            let wave = MatchWave::CallgraphPropagation;
            committed += usize::from(state.try_commit(o, n, wave, None, confidence, evidence));
        }
        total += committed;
        if committed == 0 {
            break;
        }
    }
    total
}

/// Pairs of unmatched callees that sit between the same matched calls in both sequences.
fn call_order_votes(
    a: &[u32],
    b: &[u32],
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    idf: &IdfTable,
    state: &MatchState,
) -> Vec<(u32, u32)> {
    if a.iter().all(|&o| state.is_old_matched(o)) || b.iter().all(|&n| state.is_new_matched(n)) {
        return Vec::new();
    }
    // Anchors: callees called once on each side, in the same order (longest increasing run).
    let once = |seq: &[u32]| {
        let mut at: FastU32Map<Option<usize>> = new_u32_map(seq.len());
        for (i, &f) in seq.iter().enumerate() {
            at.entry(f).and_modify(|p| *p = None).or_insert(Some(i));
        }
        at
    };
    let (once_a, once_b) = (once(a), once(b));
    let anchors: Vec<(usize, usize)> = a
        .iter()
        .enumerate()
        .filter(|&(i, o)| once_a.get(o) == Some(&Some(i)))
        .filter_map(|(i, &o)| Some((i, (*once_b.get(&state.mapped_new(o)?)?)?)))
        .collect();
    let mut chain = longest_increasing(&anchors);
    chain.push((a.len(), b.len()));

    let mut votes = Vec::new();
    let (mut i0, mut j0) = (0, 0);
    for (i1, j1) in chain {
        let ga: Vec<u32> =
            a[i0..i1].iter().copied().filter(|&o| !state.is_old_matched(o)).collect();
        let gb: Vec<u32> =
            b[j0..j1].iter().copied().filter(|&n| !state.is_new_matched(n)).collect();
        (i0, j0) = (i1 + 1, j1 + 1);
        align_functions(&ga, &gb, |o, n| pair_score(o, n, old, new, idf, state), &mut votes);
    }
    votes
}

/// Longest run of pairs that increases on both sides. `pairs` is sorted by its first value.
fn longest_increasing(pairs: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = Vec::with_capacity(pairs.len());
    for (k, &(_, j)) in pairs.iter().enumerate() {
        let pos = tails.partition_point(|&t| pairs[t].1 < j);
        prev.push(pos.checked_sub(1).map(|p| tails[p]));
        if pos == tails.len() {
            tails.push(k);
        } else {
            tails[pos] = k;
        }
    }
    let mut run = Vec::with_capacity(tails.len());
    let mut cur = tails.last().copied();
    while let Some(k) = cur {
        run.push(pairs[k]);
        cur = prev[k];
    }
    run.reverse();
    run
}

/// Match rows of lookalikes by their order in the file, between matched neighbours that kept
/// their order. Areas from which a function moved away, or into which one moved, are skipped.
fn match_by_address_order(
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    idf: &IdfTable,
    state: &mut MatchState,
) -> usize {
    let (a, b) = (&old.features.ordered_rvas, &new.features.ordered_rvas);
    let anchors: Vec<(usize, usize)> = a
        .iter()
        .enumerate()
        .filter_map(|(i, &o)| Some((i, b.binary_search(&state.mapped_new(o)?).ok()?)))
        .collect();
    let votes: Vec<(u32, u32)> = longest_increasing(&anchors)
        .par_windows(2)
        .flat_map_iter(|w| {
            let (ga, gb) = (&a[w[0].0 + 1..w[1].0], &b[w[0].1 + 1..w[1].1]);
            let mut votes = Vec::new();
            if ga.len().max(gb.len()) <= MAX_ADDRESS_GAP
                && !ga.iter().any(|&o| state.is_old_matched(o))
                && !gb.iter().any(|&n| state.is_new_matched(n))
            {
                let score = |o, n| pair_score(o, n, old, new, idf, state);
                align_functions(ga, gb, score, &mut votes);
            }
            votes
        })
        .collect();
    let mut committed = 0;
    for (o, n) in votes {
        let (Some(of), Some(nf)) = (old.features.get(o), new.features.get(n)) else {
            continue;
        };
        // Order alone proves nothing: identical twins without any link stay ambiguous.
        if !exact_masked_equal(of, nf) || !share_a_link(o, n, old, new, state) {
            continue;
        }
        let evidence = "same position between matched neighbours".to_string();
        let wave = MatchWave::CallgraphPropagation;
        committed += usize::from(state.try_commit(o, n, wave, None, 0.9, evidence));
    }
    committed
}

/// Alternate between call order and address order until neither finds more.
fn match_by_position(
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    idf: &IdfTable,
    state: &mut MatchState,
) -> usize {
    let mut total = match_by_call_order(old, new, idf, state);
    for _round in 0..8 {
        let found = match_by_address_order(old, new, idf, state);
        if found == 0 {
            break;
        }
        total += found + match_by_call_order(old, new, idf, state);
    }
    total
}

/// How well two functions fit in an alignment; 0 if the evidence speaks against the pair.
fn pair_score(
    o: u32,
    n: u32,
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    idf: &IdfTable,
    state: &MatchState,
) -> u32 {
    let (Some(of), Some(nf)) = (old.features.get(o), new.features.get(n)) else {
        return 0;
    };
    // Equal bytes only break ties: when slots shift, a neighbour has the old bytes.
    let score = if exact_masked_equal(of, nf) {
        16
    } else if of.shape_hash == nf.shape_hash {
        15
    } else if structural_similarity(of, nf, idf) >= 0.6 {
        10
    } else {
        return 0;
    };
    if has_hard_semantic_conflict(of, nf)
        || has_rtti_class_conflict(o, n, old.rtti, new.rtti)
        || callers_disagree(o, n, old.relational, new.relational, state)
        || callees_disagree(o, n, old.relational, new.relational, state)
    {
        return 0;
    }
    // Wrappers look alike, so compare the one function that each of them calls.
    let only_callee = |rel: &RelationalIndex, f| match rel.callees.get(&f).map(Vec::as_slice) {
        Some(&[(c, _)]) => Some(c),
        _ => None,
    };
    if let (Some(oc), Some(nc)) = (only_callee(old.relational, o), only_callee(new.relational, n)) {
        if state.mapped_new(oc).is_none() {
            if state.is_new_matched(nc) {
                return 0;
            }
            if let (Some(of), Some(nf)) = (old.features.get(oc), new.features.get(nc)) {
                if of.shape_hash != nf.shape_hash
                    && (has_hard_semantic_conflict(of, nf)
                        || structural_similarity(of, nf, idf) < 0.75)
                {
                    return 0;
                }
            }
        }
    }
    score
}

/// Align two rows of functions and vote for the pairs that every best alignment contains.
fn align_functions(
    a: &[u32],
    b: &[u32],
    pair_score: impl Fn(u32, u32) -> u32,
    votes: &mut Vec<(u32, u32)>,
) {
    let (n, m) = (a.len(), b.len());
    let cells = n.saturating_mul(m);
    if cells == 0 || cells > MAX_ALIGN_CELLS {
        return;
    }
    let score: Vec<u32> =
        a.iter().flat_map(|&o| b.iter().map(move |&c| (o, c))).map(|(o, c)| pair_score(o, c)).collect();
    // Best score before and after each position.
    let w = m + 1;
    let mut pre = vec![0u32; (n + 1) * w];
    let mut suf = vec![0u32; (n + 1) * w];
    for x in 0..n {
        for y in 0..m {
            pre[(x + 1) * w + y + 1] = (pre[x * w + y] + score[x * m + y])
                .max(pre[x * w + y + 1])
                .max(pre[(x + 1) * w + y]);
        }
    }
    for x in (0..n).rev() {
        for y in (0..m).rev() {
            suf[x * w + y] = (suf[(x + 1) * w + y + 1] + score[x * m + y])
                .max(suf[(x + 1) * w + y])
                .max(suf[x * w + y + 1]);
        }
    }
    let best = suf[0];
    for x in 0..n {
        if (0..=m).any(|y| pre[x * w + y] + suf[(x + 1) * w + y] == best) {
            continue; // Some best alignment leaves this call out.
        }
        let mut fits = (0..m).filter(|&y| {
            let s = score[x * m + y];
            s > 0 && pre[x * w + y] + s + suf[(x + 1) * w + y + 1] == best
        });
        if let (Some(y), None) = (fits.next(), fits.next()) {
            votes.push((a[x], b[y]));
        }
    }
}

/// True if the old function has matched callers and none of them calls the new function.
fn callers_disagree(
    o: u32,
    n: u32,
    old_rel: &RelationalIndex,
    new_rel: &RelationalIndex,
    state: &MatchState,
) -> bool {
    let actual = new_rel.callers.get(&n).map_or(&[][..], Vec::as_slice);
    let mut expected = old_rel
        .callers
        .get(&o)
        .into_iter()
        .flatten()
        .filter_map(|&(c, _)| state.mapped_new(c))
        .peekable();
    expected.peek().is_some()
        && !expected.any(|e| actual.binary_search_by_key(&e, |&(c, _)| c).is_ok())
}

/// True if the old function calls a matched function that the new function does not call.
fn callees_disagree(
    o: u32,
    n: u32,
    old_rel: &RelationalIndex,
    new_rel: &RelationalIndex,
    state: &MatchState,
) -> bool {
    let actual = new_rel.callees.get(&n).map_or(&[][..], Vec::as_slice);
    old_rel
        .callees
        .get(&o)
        .into_iter()
        .flatten()
        .filter_map(|&(c, _)| state.mapped_new(c))
        .any(|e| actual.binary_search_by_key(&e, |&(c, _)| c).is_err())
}

/// True if a caller or callee ties the two functions together: one that is already matched, or
/// a single callee of the same shape.
fn share_a_link(
    o: u32,
    n: u32,
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    state: &MatchState,
) -> bool {
    let list = |map: &FastU32Map<Vec<(u32, CallKind)>>, f| -> Vec<u32> {
        map.get(&f).into_iter().flatten().map(|&(c, _)| c).collect()
    };
    let shares = |a: &[u32], b: &[u32]| {
        a.iter().filter_map(|&c| state.mapped_new(c)).any(|c| b.contains(&c))
    };
    let (oc, nc) = (list(&old.relational.callees, o), list(&new.relational.callees, n));
    if shares(&oc, &nc)
        || shares(&list(&old.relational.callers, o), &list(&new.relational.callers, n))
    {
        return true;
    }
    let ([oc], [nc]) = (&oc[..], &nc[..]) else {
        return false;
    };
    match (old.features.get(*oc), new.features.get(*nc)) {
        (Some(a), Some(b)) => a.shape_hash == b.shape_hash,
        _ => false,
    }
}

/// Commit signature matches that no caller contradicts.
fn commit_weak_pairs(
    weak: Vec<WeakPair>,
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    state: &mut MatchState,
) {
    for (o, n) in weak {
        if callers_disagree(o, n, old.relational, new.relational, state) {
            continue;
        }
        state.try_commit(
            o,
            n,
            MatchWave::StructuralFingerprint,
            None,
            0.85,
            "unique RIP-masked signature, but similar functions exist".to_string(),
        );
    }
}

/// True if both functions appear in RTTI vtables yet share zero common class names.
fn has_rtti_class_conflict(
    old_rva: u32,
    new_rva: u32,
    old_rtti: &RttiIndex,
    new_rtti: &RttiIndex,
) -> bool {
    let old_refs = old_rtti.vtables_containing_func(old_rva);
    let new_refs = new_rtti.vtables_containing_func(new_rva);
    if old_refs.is_empty() || new_refs.is_empty() {
        return false;
    }
    let old_classes: BTreeSet<&str> = old_refs.iter().map(|r| r.class_name.as_str()).collect();
    !new_refs
        .iter()
        .any(|r| old_classes.contains(r.class_name.as_str()))
}

/// Wave 2: parallel structural, `.xdata` unwind, and IDF-constant fingerprint matching
/// with iterative greedy mutual-best bipartite assignment.
///
/// `lookalikes` are left out if `skip` is set, and otherwise need callers that agree.
fn wave2_structural_matching(
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    idf: &IdfTable,
    opts: &RelocOptions,
    lookalikes: &FastU32Map<()>,
    skip: bool,
    state: &mut MatchState,
) {
    let (old_feats, new_feats) = (old.features, new.features);
    // Up to 4 mutual-best rounds so committing a clear match unblocks clean secondary pairs
    // without breaking true ties (ICF twins remain tied on every round).
    for _round in 0..4 {
        let old_unmatched: Vec<u32> = old_feats
            .ordered_rvas
            .iter()
            .copied()
            .filter(|r| !state.is_old_matched(*r) && !(skip && lookalikes.contains_key(r)))
            .collect();
        let new_unmatched: Vec<u32> = new_feats
            .ordered_rvas
            .iter()
            .copied()
            .filter(|r| !state.is_new_matched(*r))
            .collect();

        if old_unmatched.is_empty() || new_unmatched.is_empty() {
            break;
        }

        let use_all_pairs =
            old_unmatched.len().saturating_mul(new_unmatched.len()) <= ALL_PAIRS_THRESHOLD;

        // Build candidate index only if we are on a huge binary.
        let large_index = if use_all_pairs {
            None
        } else {
            Some(LargeBinaryCandidateIndex::build(&new_unmatched, new_feats))
        };

        struct Wave2OldScore {
            old_rva: u32,
            best: Option<(u32, f64, f64)>,
            strong_pairs: Vec<(u32, f64)>,
        }

        let score_wave2_one = |&old_rva: &u32| {
            let Some(of) = old_feats.get(old_rva) else {
                return Wave2OldScore {
                    old_rva,
                    best: None,
                    strong_pairs: Vec::new(),
                };
            };
            let indexed_cands: Option<Vec<u32>> = large_index.as_ref().map(|idx| idx.candidates_for(of));
            let cand_slice: &[u32] = match indexed_cands.as_deref() {
                Some(c) => c,
                None => &new_unmatched,
            };

            let mut best_new = 0u32;
            let mut best_score = -1.0f64;
            let mut second_score = -1.0f64;
            let mut strong_pairs = Vec::new();

            for &new_rva in cand_slice {
                let Some(nf) = new_feats.get(new_rva) else {
                    continue;
                };
                let s = structural_similarity(of, nf, idf);
                if s >= opts.min_structural_score - opts.ambiguity_margin {
                    strong_pairs.push((new_rva, s));
                }
                if s > best_score || (s == best_score && new_rva < best_new) {
                    second_score = best_score;
                    best_score = s;
                    best_new = new_rva;
                } else if s > second_score {
                    second_score = s;
                }
            }

            let best = if best_score >= opts.min_structural_score {
                Some((best_new, best_score, second_score.max(0.0)))
            } else {
                None
            };
            Wave2OldScore {
                old_rva,
                best,
                strong_pairs,
            }
        };

        // Score candidates per unmatched old function across the active Rayon thread pool.
        let per_old: Vec<Wave2OldScore> = old_unmatched
            .par_iter()
            .map(score_wave2_one)
            .collect();

        // Compute reverse best & second-best per `new_rva`.
        let mut best_for_new: FastU32Map<(u32, f64, f64)> = new_u32_map(new_unmatched.len());
        for entry_old in &per_old {
            for &(new_rva, s) in &entry_old.strong_pairs {
                let entry = best_for_new.entry(new_rva).or_insert((0, -1.0, -1.0));
                if s > entry.1 || (s == entry.1 && entry_old.old_rva < entry.0) {
                    entry.2 = entry.1;
                    entry.1 = s;
                    entry.0 = entry_old.old_rva;
                } else if s > entry.2 {
                    entry.2 = s;
                }
            }
        }

        // Collect strictly mutual-best pairs exceeding `min_structural_score` and `ambiguity_margin`.
        let mut mutual: Vec<(u32, u32, f64)> = Vec::new();
        for entry_old in &per_old {
            let Some((new_rva, old_best, old_second)) = entry_old.best else {
                continue;
            };
            if old_best - old_second < opts.ambiguity_margin {
                continue;
            }
            if let Some(&(rev_old, new_best, new_second)) = best_for_new.get(&new_rva) {
                let rev_margin = new_best - new_second.max(0.0);
                if rev_old == entry_old.old_rva && rev_margin >= opts.ambiguity_margin {
                    mutual.push((entry_old.old_rva, new_rva, old_best));
                }
            }
        }

        if mutual.is_empty() {
            break;
        }

        mutual.sort_by(|a, b| {
            b.2.total_cmp(&a.2)
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });

        let mut committed = 0usize;
        for (old_rva, new_rva, mut score) in mutual {
            if lookalikes.contains_key(&old_rva) {
                if callers_disagree(old_rva, new_rva, old.relational, new.relational, state) {
                    continue;
                }
                score = score.min(0.85);
            }
            if state.try_commit(
                old_rva,
                new_rva,
                MatchWave::StructuralFingerprint,
                None,
                score,
                format!("structural/unwind/IDF fingerprint mutual-best (score={score:.3})"),
            ) {
                committed += 1;
            }
        }
        if committed == 0 {
            break;
        }
    }
}

/// Inverted index for fast candidate generation on very large binaries (`> 200k` unmatched pairs).
struct LargeBinaryCandidateIndex {
    by_masked_hash: BTreeMap<u64, Vec<u32>>,
    by_constant: BTreeMap<u64, Vec<u32>>,
    by_import: BTreeMap<String, Vec<u32>>,
    by_string: BTreeMap<(bool, String), Vec<u32>>,
    by_profile: BTreeMap<(u64, u8, u32, bool, bool), Vec<u32>>,
    by_insn_sorted: Vec<(u32, u32, u32)>, // `(insn_count, size_bytes, rva)`
}

impl LargeBinaryCandidateIndex {
    fn build(new_unmatched: &[u32], new_feats: &BinaryFeatures) -> Self {
        let mut by_masked_hash: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        let mut by_constant: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        let mut by_import: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        let mut by_string: BTreeMap<(bool, String), Vec<u32>> = BTreeMap::new();
        let mut by_profile: BTreeMap<(u64, u8, u32, bool, bool), Vec<u32>> = BTreeMap::new();
        let mut by_insn_sorted = Vec::with_capacity(new_unmatched.len());

        for &rva in new_unmatched {
            let Some(f) = new_feats.get(rva) else {
                continue;
            };
            if f.masked_len > 0 {
                by_masked_hash.entry(f.masked_hash).or_default().push(rva);
            }
            for &(c, _) in &f.constants {
                by_constant.entry(c).or_default().push(rva);
            }
            for (imp, _) in &f.imports {
                by_import.entry(imp.clone()).or_default().push(rva);
            }
            for s in &f.strings {
                by_string.entry(s.clone()).or_default().push(rva);
            }
            let pkey = (
                f.unwind.stack_alloc_bytes,
                f.unwind.pushed_nonvol_count,
                f.vtable_call_count,
                f.unwind.has_ehandler,
                f.unwind.has_cold_chunks,
            );
            by_profile.entry(pkey).or_default().push(rva);
            by_insn_sorted.push((f.insn_count, f.size_bytes, rva));
        }

        by_insn_sorted.sort_unstable();
        Self {
            by_masked_hash,
            by_constant,
            by_import,
            by_string,
            by_profile,
            by_insn_sorted,
        }
    }

    fn candidates_for(&self, of: &FunctionFeatures) -> Vec<u32> {
        let mut priority: Vec<u32> = Vec::new();
        let mut votes: FastU32Map<u32> = new_u32_map(64);

        // Exact masked-body hash matches ensure ICF twins are always recovered in O(1),
        // centered around `of.primary_rva` when many twins exist.
        if of.masked_len > 0 {
            if let Some(list) = self.by_masked_hash.get(&of.masked_hash) {
                for &rva in centered_slice(list, of.primary_rva, 16) {
                    priority.push(rva);
                    *votes.entry(rva).or_insert(0) += 100;
                }
            }
        }

        for &(c, _) in &of.constants {
            if let Some(list) = self.by_constant.get(&c) {
                if list.len() <= 64 {
                    for &rva in list {
                        *votes.entry(rva).or_insert(0) += 4;
                    }
                }
            }
        }
        for (imp, _) in &of.imports {
            if let Some(list) = self.by_import.get(imp) {
                if list.len() <= 64 {
                    for &rva in list {
                        *votes.entry(rva).or_insert(0) += 3;
                    }
                }
            }
        }
        for s in &of.strings {
            if let Some(list) = self.by_string.get(s) {
                if list.len() <= 64 {
                    for &rva in list {
                        *votes.entry(rva).or_insert(0) += 8;
                    }
                }
            }
        }
        let pkey = (
            of.unwind.stack_alloc_bytes,
            of.unwind.pushed_nonvol_count,
            of.vtable_call_count,
            of.unwind.has_ehandler,
            of.unwind.has_cold_chunks,
        );
        if let Some(list) = self.by_profile.get(&pkey) {
            for &rva in centered_slice(list, of.primary_rva, 64) {
                *votes.entry(rva).or_insert(0) += 2;
            }
        }

        // Add nearest neighbors in `insn_count` window, centered on `of.primary_rva` on ties.
        let pos = self.by_insn_sorted.partition_point(|&(ic, sz, r)| {
            (ic, sz, r) < (of.insn_count, of.size_bytes, of.primary_rva)
        });
        let half = LARGE_BINARY_MAX_CANDIDATES / 2;
        let lo = pos.saturating_sub(half);
        let hi = (pos + half).min(self.by_insn_sorted.len());
        for &(_, _, rva) in &self.by_insn_sorted[lo..hi] {
            *votes.entry(rva).or_insert(0) += 1;
        }

        if votes.len() <= LARGE_BINARY_MAX_CANDIDATES {
            let mut out: Vec<u32> = votes.into_keys().collect();
            out.sort_unstable();
            return out;
        }

        let mut ranked: Vec<(u32, u32)> = votes.into_iter().collect();
        ranked.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(LARGE_BINARY_MAX_CANDIDATES);
        let mut out: Vec<u32> = ranked.into_iter().map(|(rva, _)| rva).collect();
        for rva in priority {
            if !out.contains(&rva) {
                out.push(rva);
            }
        }
        out.sort_unstable();
        out
    }
}

/// Return up to `max_len` entries from sorted `list` centered around `target_rva`.
fn centered_slice(list: &[u32], target_rva: u32, max_len: usize) -> &[u32] {
    if list.len() <= max_len {
        return list;
    }
    let pos = list.partition_point(|&r| r < target_rva);
    let half = max_len / 2;
    let mut lo = pos.saturating_sub(half);
    let mut hi = lo.saturating_add(max_len);
    if hi > list.len() {
        hi = list.len();
        lo = hi.saturating_sub(max_len);
    }
    &list[lo..hi]
}

/// Clustered contiguous `DataPtrXref` table (e.g. static callback table `g_callback_table`).
struct DataPtrTable {
    start_rva: u32,
    /// `(relative_byte_offset, target_func_rva)`
    entries: Vec<(u32, u32)>,
    /// Functions that reference `start_rva` (or nearby inside the table) via `DataRef`.
    referenced_by: BTreeSet<u32>,
}

/// Precomputed relational neighborhood index for Wave 3 propagation.
struct RelationalIndex {
    callees: FastU32Map<Vec<(u32, CallKind)>>,
    callers: FastU32Map<Vec<(u32, CallKind)>>,
    /// Direct and tail call targets in code order, for callers with at least two calls.
    call_seq: FastU32Map<Box<[u32]>>,
    addr_taken_by: FastU32Map<BTreeSet<u32>>,
    addr_takes: FastU32Map<BTreeSet<u32>>,
    tables: Vec<DataPtrTable>,
    /// `func_rva -> Vec<(table_idx, relative_byte_offset)>`
    func_table_slots: FastU32Map<Vec<(usize, u32)>>,
    /// `func_rva -> BTreeSet<mangled_class_name>` for constructors/destructors
    ctor_dtor_classes: FastU32Map<BTreeSet<String>>,
}

impl RelationalIndex {
    fn build(graph: &CallGraph, rtti: &RttiIndex) -> Self {
        let cap = graph.functions.len();
        let mut callees: FastU32Map<Vec<(u32, CallKind)>> = new_u32_map(cap);
        let mut callers: FastU32Map<Vec<(u32, CallKind)>> = new_u32_map(cap);
        let mut addr_taken_by: FastU32Map<BTreeSet<u32>> = new_u32_map(cap);
        let mut addr_takes: FastU32Map<BTreeSet<u32>> = new_u32_map(cap);

        for edge in &graph.call_edges {
            if matches!(edge.kind, CallKind::DirectCall | CallKind::TailCall)
                && edge.callee_rva != 0
                && edge.caller_rva != edge.callee_rva
            {
                callees
                    .entry(edge.caller_rva)
                    .or_default()
                    .push((edge.callee_rva, edge.kind));
                callers
                    .entry(edge.callee_rva)
                    .or_default()
                    .push((edge.caller_rva, edge.kind));
                if edge.via_thunk
                    && edge.raw_target_rva != edge.callee_rva
                    && edge.caller_rva != edge.raw_target_rva
                {
                    callers
                        .entry(edge.raw_target_rva)
                        .or_default()
                        .push((edge.caller_rva, edge.kind));
                }
            }
        }
        // `call_edges` is sorted by caller and call site.
        let call_seq = callees
            .iter()
            .filter(|(_, l)| l.len() > 1)
            .map(|(&c, l)| (c, l.iter().map(|&(t, _)| t).collect()))
            .collect();
        for list in callees.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        for list in callers.values_mut() {
            list.sort_unstable();
            list.dedup();
        }

        for xref in &graph.data_xrefs {
            if xref.kind == graph::XrefKind::CodeAddrTaken {
                addr_taken_by
                    .entry(xref.target_rva)
                    .or_default()
                    .insert(xref.func_rva);
                addr_takes
                    .entry(xref.func_rva)
                    .or_default()
                    .insert(xref.target_rva);
            }
        }

        // Cluster `data_ptr_xrefs` into contiguous 8-byte pointer tables.
        let mut sorted_ptrs = graph.data_ptr_xrefs.clone();
        sorted_ptrs.sort_unstable_by_key(|p| (p.ptr_rva, p.target_rva));
        let mut tables: Vec<DataPtrTable> = Vec::new();
        for p in sorted_ptrs {
            let append = tables.last().is_some_and(|t| {
                let last_rva = t.start_rva + t.entries.last().map_or(0, |e| e.0);
                p.ptr_rva >= last_rva && p.ptr_rva - last_rva == 8
            });
            if append {
                let t = tables.last_mut().unwrap();
                t.entries.push((p.ptr_rva - t.start_rva, p.target_rva));
            } else {
                tables.push(DataPtrTable {
                    start_rva: p.ptr_rva,
                    entries: vec![(0, p.target_rva)],
                    referenced_by: BTreeSet::new(),
                });
            }
        }

        // Map `DataRef` xrefs onto pointer tables (by table start RVA).
        let mut table_by_start: FastU32Map<usize> = new_u32_map(tables.len());
        let mut func_table_slots: FastU32Map<Vec<(usize, u32)>> = new_u32_map(cap);
        for (tid, t) in tables.iter().enumerate() {
            table_by_start.insert(t.start_rva, tid);
            for &(off, target) in &t.entries {
                func_table_slots.entry(target).or_default().push((tid, off));
            }
        }
        for xref in &graph.data_xrefs {
            if xref.kind == graph::XrefKind::DataRef {
                if let Some(&tid) = table_by_start.get(&xref.target_rva) {
                    tables[tid].referenced_by.insert(xref.func_rva);
                }
            }
        }

        // Map constructors/destructors to owning mangled class names.
        let mut ctor_dtor_classes: FastU32Map<BTreeSet<String>> = new_u32_map(rtti.classes.len() * 2);
        for cls in &rtti.classes {
            for &c in &cls.ctors {
                ctor_dtor_classes
                    .entry(c)
                    .or_default()
                    .insert(cls.mangled_name.clone());
            }
            for &d in &cls.dtors {
                ctor_dtor_classes
                    .entry(d)
                    .or_default()
                    .insert(cls.mangled_name.clone());
            }
        }

        Self {
            callees,
            callers,
            call_seq,
            addr_taken_by,
            addr_takes,
            tables,
            func_table_slots,
            ctor_dtor_classes,
        }
    }
}

/// Precomputed sorted matched-neighbor vectors for a single function during a Wave 3 iteration.
struct NeighborVecs {
    callers: Vec<(u32, CallKind)>,
    callees: Vec<(u32, CallKind)>,
    refs: Vec<u32>,
    takes: Vec<u32>,
}

#[inline]
fn sorted_inter_union<T: Ord>(a: &[T], b: &[T]) -> (usize, usize) {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut inter = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let union = a.len() + b.len() - inter;
    (inter, union)
}

fn has_single_unmatched_callee_old(
    c_old: u32,
    old_rel: &RelationalIndex,
    state: &MatchState,
) -> bool {
    let Some(list) = old_rel.callees.get(&c_old) else {
        return false;
    };
    let mut first: Option<u32> = None;
    for &(k, _) in list {
        if !state.is_old_matched(k) {
            match first {
                None => first = Some(k),
                Some(prev) if prev == k => {}
                Some(_) => return false,
            }
        }
    }
    first.is_some()
}

fn has_single_unmatched_callee_new(
    c_new: u32,
    new_rel: &RelationalIndex,
    state: &MatchState,
) -> bool {
    let Some(list) = new_rel.callees.get(&c_new) else {
        return false;
    };
    let mut first: Option<u32> = None;
    for &(k, _) in list {
        if !state.is_new_matched(k) {
            match first {
                None => first = Some(k),
                Some(prev) if prev == k => {}
                Some(_) => return false,
            }
        }
    }
    first.is_some()
}

/// Wave 3: iterative fixed-point propagation across matched callers, callees (direct + tail),
/// `addr_taken_by`, aligned `data_ptr_xref` tables, thunks, and RTTI class membership.
fn wave3_callgraph_propagation(
    old: &PreparedRelocView<'_>,
    new: &PreparedRelocView<'_>,
    idf: &IdfTable,
    opts: &RelocOptions,
    held: &FastU32Map<()>,
    state: &mut MatchState,
) {
    let old_rel = old.relational;
    let new_rel = new.relational;
    let old_rtti = old.rtti;
    let new_rtti = new.rtti;
    let old_feats = old.features;
    let new_feats = new.features;

    // Precompute matched RTTI class mangled names.
    let matched_classes: BTreeSet<String> = match_rtti_classes(old_rtti, new_rtti)
        .into_iter()
        .map(|p| p.old_class.mangled_name.clone())
        .collect();

    // Pre-index new thunks by target so Wave 3 thunk lookup is O(1) even on 100k+ function binaries.
    let mut new_fn_thunks: FastU32Map<Vec<u32>> = new_u32_map(64);
    let mut new_adj_thunks: BTreeMap<(u32, i64), Vec<u32>> = BTreeMap::new();
    let mut new_imp_thunks: BTreeMap<(String, Option<String>, Option<u16>), Vec<u32>> =
        BTreeMap::new();
    for (&rva, target) in new.thunks {
        match target {
            ThunkTarget::Function(t) => {
                new_fn_thunks.entry(*t).or_default().push(rva);
            }
            ThunkTarget::ThisAdjustor {
                target_rva,
                displacement,
            } => {
                new_adj_thunks
                    .entry((*target_rva, *displacement))
                    .or_default()
                    .push(rva);
            }
            ThunkTarget::Import(imp) => {
                new_imp_thunks
                    .entry((imp.dll.to_ascii_lowercase(), imp.name.clone(), imp.ordinal))
                    .or_default()
                    .push(rva);
            }
        }
    }

    // Pre-index new `DataPtrTable`s once so `align_data_ptr_tables` runs in O(T) per iteration.
    let mut new_tables_by_ref: FastU32Map<Vec<usize>> = new_u32_map(new_rel.tables.len());
    let mut new_tables_by_entry: BTreeMap<(u32, u32), Vec<usize>> = BTreeMap::new();
    for (ntid, nt) in new_rel.tables.iter().enumerate() {
        for &r in &nt.referenced_by {
            new_tables_by_ref.entry(r).or_default().push(ntid);
        }
        for &(off, tgt) in &nt.entries {
            new_tables_by_entry.entry((off, tgt)).or_default().push(ntid);
        }
    }

    let strong_floor = opts.min_propagation_score - opts.ambiguity_margin;

    for _iter in 0..opts.max_propagation_iters {
        let old_unmatched: Vec<u32> = old_feats
            .ordered_rvas
            .iter()
            .copied()
            .filter(|r| !state.is_old_matched(*r) && !held.contains_key(r))
            .collect();
        if old_unmatched.is_empty() {
            break;
        }
        let new_unmatched: Vec<u32> = new_feats
            .ordered_rvas
            .iter()
            .copied()
            .filter(|r| !state.is_new_matched(*r))
            .collect();
        if new_unmatched.is_empty() {
            break;
        }

        // Align `data_ptr_xref` tables in O(T) based on currently matched targets/referencers.
        let aligned_tables = align_data_ptr_tables(
            &old_rel.tables,
            &new_tables_by_ref,
            &new_tables_by_entry,
            state,
        );

        // Precompute which matched callers have exactly one unmatched callee in both builds.
        let single_unm_callers: FastU32Map<()> = {
            let mut map = new_u32_map(state.old_to_new.len() / 8 + 16);
            for (&c_old, cm) in &state.old_to_new {
                if has_single_unmatched_callee_old(c_old, old_rel, state)
                    && has_single_unmatched_callee_new(cm.new_rva, new_rel, state)
                {
                    map.insert(cm.new_rva, ());
                }
            }
            map
        };

        // Precompute sorted matched-neighbor vectors for every unmatched new function once per iteration.
        let build_new_nv = |&new_rva: &u32| {
            let mut callers: Vec<(u32, CallKind)> = new_rel
                .callers
                .get(&new_rva)
                .into_iter()
                .flatten()
                .copied()
                .filter(|&(c, _)| state.is_new_matched(c))
                .collect();
            callers.sort_unstable();
            callers.dedup();

            let mut callees: Vec<(u32, CallKind)> = new_rel
                .callees
                .get(&new_rva)
                .into_iter()
                .flatten()
                .copied()
                .filter(|&(k, _)| state.is_new_matched(k))
                .collect();
            callees.sort_unstable();
            callees.dedup();

            let refs: Vec<u32> = new_rel
                .addr_taken_by
                .get(&new_rva)
                .into_iter()
                .flatten()
                .copied()
                .filter(|&r| state.is_new_matched(r))
                .collect();
            let takes: Vec<u32> = new_rel
                .addr_takes
                .get(&new_rva)
                .into_iter()
                .flatten()
                .copied()
                .filter(|&t| state.is_new_matched(t))
                .collect();

            (
                new_rva,
                NeighborVecs {
                    callers,
                    callees,
                    refs,
                    takes,
                },
            )
        };
        let new_neighbor_pairs: Vec<(u32, NeighborVecs)> =
            new_unmatched.par_iter().map(build_new_nv).collect();
        let mut new_neighbors: FastU32Map<NeighborVecs> = new_u32_map(new_neighbor_pairs.len());
        for (rva, nv) in new_neighbor_pairs {
            new_neighbors.insert(rva, nv);
        }

        struct Wave3OldScore {
            old_rva: u32,
            best: Option<(u32, f64, f64, String)>,
            strong_pairs: Vec<(u32, f64)>,
        }

        let score_one_old = |&old_rva: &u32| -> Option<Wave3OldScore> {
            let of = old_feats.get(old_rva)?;
            let old_thunk = old.thunks.get(&old_rva);

            let mut cand_votes: FastU32Map<u32> = new_u32_map(16);

            // 1. From matched callers: unmatched callees of the matched new caller (capped for mega-hubs).
            if let Some(old_callers) = old_rel.callers.get(&old_rva) {
                for &(c_old, _) in old_callers {
                    if let Some(c_new) = state.mapped_new(c_old) {
                        if let Some(new_callees) = new_rel.callees.get(&c_new) {
                            if new_callees.len() <= MAX_WAVE3_HUB_DEGREE {
                                for &(k_new, _) in new_callees {
                                    if !state.is_new_matched(k_new) {
                                        *cand_votes.entry(k_new).or_insert(0) += 4;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2. From matched callees: unmatched callers of the matched new callee (skip mega-hubs).
            if let Some(old_callees) = old_rel.callees.get(&old_rva) {
                for &(k_old, _) in old_callees {
                    if let Some(k_new) = state.mapped_new(k_old) {
                        if let Some(new_callers) = new_rel.callers.get(&k_new) {
                            if new_callers.len() <= MAX_WAVE3_HUB_DEGREE {
                                for &(c_new, _) in new_callers {
                                    if !state.is_new_matched(c_new) {
                                        *cand_votes.entry(c_new).or_insert(0) += 3;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3. From matched `addr_taken_by` referencers.
            if let Some(old_refs) = old_rel.addr_taken_by.get(&old_rva) {
                for &r_old in old_refs {
                    if let Some(r_new) = state.mapped_new(r_old) {
                        if let Some(new_takes) = new_rel.addr_takes.get(&r_new) {
                            if new_takes.len() <= MAX_WAVE3_HUB_DEGREE {
                                for &t_new in new_takes {
                                    if !state.is_new_matched(t_new) {
                                        *cand_votes.entry(t_new).or_insert(0) += 5;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 4. From matched `addr_takes` targets.
            if let Some(old_takes) = old_rel.addr_takes.get(&old_rva) {
                for &t_old in old_takes {
                    if let Some(t_new) = state.mapped_new(t_old) {
                        if let Some(new_refs) = new_rel.addr_taken_by.get(&t_new) {
                            if new_refs.len() <= MAX_WAVE3_HUB_DEGREE {
                                for &r_new in new_refs {
                                    if !state.is_new_matched(r_new) {
                                        *cand_votes.entry(r_new).or_insert(0) += 5;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 5. From aligned `data_ptr_xref` tables (same table & matching slot offset).
            if let Some(old_slots) = old_rel.func_table_slots.get(&old_rva) {
                for &(old_tid, off) in old_slots {
                    if let Some(new_tids) = aligned_tables.get(&old_tid) {
                        for &new_tid in new_tids {
                            for &(n_off, n_target) in &new_rel.tables[new_tid].entries {
                                if n_off == off && !state.is_new_matched(n_target) {
                                    *cand_votes.entry(n_target).or_insert(0) += 12;
                                }
                            }
                        }
                    }
                }
            }

            // 6. From thunk targets (transparent JMP, `this`-adjustor, or import thunks) in O(1).
            match old_thunk {
                Some(ThunkTarget::Function(ot)) => {
                    if let Some(nt) = state.mapped_new(*ot) {
                        if let Some(thunks) = new_fn_thunks.get(&nt) {
                            for &r in thunks {
                                if !state.is_new_matched(r) {
                                    *cand_votes.entry(r).or_insert(0) += 20;
                                }
                            }
                        }
                    }
                }
                Some(ThunkTarget::ThisAdjustor {
                    target_rva: ot,
                    displacement: od,
                }) => {
                    if let Some(nt) = state.mapped_new(*ot) {
                        if let Some(thunks) = new_adj_thunks.get(&(nt, *od)) {
                            for &r in thunks {
                                if !state.is_new_matched(r) {
                                    *cand_votes.entry(r).or_insert(0) += 20;
                                }
                            }
                        }
                    }
                }
                Some(ThunkTarget::Import(oi)) => {
                    let key = (oi.dll.to_ascii_lowercase(), oi.name.clone(), oi.ordinal);
                    if let Some(thunks) = new_imp_thunks.get(&key) {
                        for &r in thunks {
                            if !state.is_new_matched(r) {
                                *cand_votes.entry(r).or_insert(0) += 20;
                            }
                        }
                    }
                }
                None => {}
            }

            // 7. From matched RTTI class ctors/dtors.
            if let Some(old_classes) = old_rel.ctor_dtor_classes.get(&old_rva) {
                for cls_name in old_classes {
                    if matched_classes.contains(cls_name) {
                        if let Some(new_cls) = new_rtti.class_by_name(cls_name) {
                            for &r in new_cls.ctors.iter().chain(new_cls.dtors.iter()) {
                                if !state.is_new_matched(r) {
                                    *cand_votes.entry(r).or_insert(0) += 12;
                                }
                            }
                        }
                    }
                }
            }

            if cand_votes.is_empty() {
                return None;
            }

            // Bound candidate pool deterministically by highest shared-neighbor vote count.
            let candidate_news: Vec<u32> = if cand_votes.len() <= MAX_WAVE3_CANDIDATES {
                let mut v: Vec<u32> = cand_votes.into_keys().collect();
                v.sort_unstable();
                v
            } else {
                let mut ranked: Vec<(u32, u32)> = cand_votes.into_iter().collect();
                ranked.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                ranked.truncate(MAX_WAVE3_CANDIDATES);
                let mut v: Vec<u32> = ranked.into_iter().map(|(r, _)| r).collect();
                v.sort_unstable();
                v
            };

            // Precompute `old_rva`'s mapped neighbor slices ONCE across all candidates.
            let mut old_mapped_callers: Vec<(u32, CallKind)> = old_rel
                .callers
                .get(&old_rva)
                .into_iter()
                .flatten()
                .filter_map(|&(c, k)| state.mapped_new(c).map(|cn| (cn, k)))
                .collect();
            old_mapped_callers.sort_unstable();
            old_mapped_callers.dedup();

            let mut old_mapped_callees: Vec<(u32, CallKind)> = old_rel
                .callees
                .get(&old_rva)
                .into_iter()
                .flatten()
                .filter_map(|&(k, kind)| state.mapped_new(k).map(|kn| (kn, kind)))
                .collect();
            old_mapped_callees.sort_unstable();
            old_mapped_callees.dedup();

            let mut old_mapped_refs: Vec<u32> = old_rel
                .addr_taken_by
                .get(&old_rva)
                .into_iter()
                .flatten()
                .filter_map(|&r| state.mapped_new(r))
                .collect();
            old_mapped_refs.sort_unstable();
            old_mapped_refs.dedup();

            let mut old_mapped_takes: Vec<u32> = old_rel
                .addr_takes
                .get(&old_rva)
                .into_iter()
                .flatten()
                .filter_map(|&t| state.mapped_new(t))
                .collect();
            old_mapped_takes.sort_unstable();
            old_mapped_takes.dedup();

            let old_nv = NeighborVecs {
                callers: old_mapped_callers,
                callees: old_mapped_callees,
                refs: old_mapped_refs,
                takes: old_mapped_takes,
            };

            let mut old_best_rva = 0u32;
            let mut old_best_score = -1.0f64;
            let mut old_second_score = -1.0f64;
            let mut old_best_reason = String::new();
            let mut strong_pairs: Vec<(u32, f64)> = Vec::new();

            for new_rva in candidate_news {
                let Some(nf) = new_feats.get(new_rva) else {
                    continue;
                };
                let new_thunk = new.thunks.get(&new_rva);
                let Some(new_nv) = new_neighbors.get(&new_rva) else {
                    continue;
                };

                let Some((score, reason)) = score_propagation_candidate(
                    old_rva,
                    new_rva,
                    of,
                    nf,
                    old_thunk,
                    new_thunk,
                    &old_nv,
                    new_nv,
                    old_rel,
                    new_rel,
                    &aligned_tables,
                    &single_unm_callers,
                    idf,
                    state,
                ) else {
                    continue;
                };

                if score >= strong_floor {
                    strong_pairs.push((new_rva, score));
                }

                if score > old_best_score
                    || (score == old_best_score && new_rva < old_best_rva)
                {
                    old_second_score = old_best_score;
                    old_best_score = score;
                    old_best_rva = new_rva;
                    old_best_reason = reason;
                } else if score > old_second_score {
                    old_second_score = score;
                }
            }

            let best = if old_best_score >= opts.min_propagation_score {
                Some((
                    old_best_rva,
                    old_best_score,
                    old_second_score.max(0.0),
                    old_best_reason,
                ))
            } else {
                None
            };

            if best.is_none() && strong_pairs.is_empty() {
                None
            } else {
                Some(Wave3OldScore {
                    old_rva,
                    best,
                    strong_pairs,
                })
            }
        };

        // Candidate generation & scoring across all unmatched old functions.
        let per_old: Vec<Wave3OldScore> = old_unmatched
            .par_iter()
            .filter_map(score_one_old)
            .collect();

        // Aggregate reverse best & second-best per `new_rva`.
        let mut best_for_new: FastU32Map<(u32, f64, f64)> = new_u32_map(per_old.len());
        for entry_old in &per_old {
            for &(new_rva, score) in &entry_old.strong_pairs {
                let rev = best_for_new.entry(new_rva).or_insert((0, -1.0, -1.0));
                if score > rev.1 || (score == rev.1 && entry_old.old_rva < rev.0) {
                    rev.2 = rev.1;
                    rev.1 = score;
                    rev.0 = entry_old.old_rva;
                } else if score > rev.2 {
                    rev.2 = score;
                }
            }
        }

        // Commit mutual-best Wave 3 matches exceeding `min_propagation_score` and `ambiguity_margin`.
        let mut mutual: Vec<(u32, u32, f64, String)> = Vec::new();
        for entry_old in per_old {
            let Some((new_rva, old_best, old_second, reason)) = entry_old.best else {
                continue;
            };
            if old_best - old_second < opts.ambiguity_margin {
                continue;
            }
            if let Some(&(rev_old, new_best, new_second)) = best_for_new.get(&new_rva) {
                let rev_margin = new_best - new_second.max(0.0);
                if rev_old == entry_old.old_rva && rev_margin >= opts.ambiguity_margin {
                    mutual.push((entry_old.old_rva, new_rva, old_best, reason));
                }
            }
        }

        if mutual.is_empty() {
            break;
        }

        mutual.sort_by(|a, b| {
            b.2.total_cmp(&a.2)
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });

        let mut committed = 0usize;
        for (old_rva, new_rva, score, reason) in mutual {
            if state.try_commit(
                old_rva,
                new_rva,
                MatchWave::CallgraphPropagation,
                None,
                score,
                reason,
            ) {
                committed += 1;
            }
        }
        if committed == 0 {
            break;
        }
    }
}

fn thunk_targets_match(
    old_t: &ThunkTarget,
    new_t: Option<&ThunkTarget>,
    state: &MatchState,
) -> bool {
    let Some(nt) = new_t else {
        return false;
    };
    match (old_t, nt) {
        (ThunkTarget::Function(ot), ThunkTarget::Function(nt)) => state.mapped_new(*ot) == Some(*nt),
        (
            ThunkTarget::ThisAdjustor {
                target_rva: ot,
                displacement: od,
            },
            ThunkTarget::ThisAdjustor {
                target_rva: nt,
                displacement: nd,
            },
        ) => od == nd && state.mapped_new(*ot) == Some(*nt),
        (ThunkTarget::Import(oi), ThunkTarget::Import(ni)) => {
            oi.dll.eq_ignore_ascii_case(&ni.dll) && oi.name == ni.name && oi.ordinal == ni.ordinal
        }
        _ => false,
    }
}

/// Align old `DataPtrTable`s to new `DataPtrTable`s in O(T) via inverted `new_tables` maps,
/// keeping only the highest-hit candidate table(s) (capped at 2 tied matches).
fn align_data_ptr_tables(
    old_tables: &[DataPtrTable],
    new_tables_by_ref: &FastU32Map<Vec<usize>>,
    new_tables_by_entry: &BTreeMap<(u32, u32), Vec<usize>>,
    state: &MatchState,
) -> BTreeMap<usize, Vec<usize>> {
    let mut aligned: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (otid, ot) in old_tables.iter().enumerate() {
        let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
        for &r in &ot.referenced_by {
            if let Some(rn) = state.mapped_new(r) {
                if let Some(ntids) = new_tables_by_ref.get(&rn) {
                    for &ntid in ntids {
                        *counts.entry(ntid).or_insert(0) += 1;
                    }
                }
            }
        }
        for &(off, tgt) in &ot.entries {
            if let Some(nt) = state.mapped_new(tgt) {
                if let Some(ntids) = new_tables_by_entry.get(&(off, nt)) {
                    for &ntid in ntids {
                        *counts.entry(ntid).or_insert(0) += 1;
                    }
                }
            }
        }
        if let Some(&max_hits) = counts.values().max() {
            let best: Vec<usize> = counts
                .into_iter()
                .filter_map(|(ntid, c)| (c == max_hits).then_some(ntid))
                .collect();
            if best.len() <= 2 {
                aligned.insert(otid, best);
            }
        }
    }
    aligned
}

/// Score a Wave 3 propagation candidate `(old_rva, new_rva)` using precomputed sorted neighbor slices.
#[allow(clippy::too_many_arguments)]
fn score_propagation_candidate(
    old_rva: u32,
    new_rva: u32,
    of: &FunctionFeatures,
    nf: &FunctionFeatures,
    old_thunk: Option<&ThunkTarget>,
    new_thunk: Option<&ThunkTarget>,
    old_nv: &NeighborVecs,
    new_nv: &NeighborVecs,
    old_rel: &RelationalIndex,
    new_rel: &RelationalIndex,
    aligned_tables: &BTreeMap<usize, Vec<usize>>,
    single_unm_callers: &FastU32Map<()>,
    idf: &IdfTable,
    state: &MatchState,
) -> Option<(f64, String)> {
    // Direct thunk target match (e.g. `this`-adjustor or wrapper thunk).
    if let Some(ot) = old_thunk {
        if thunk_targets_match(ot, new_thunk, state) {
            return Some((0.96, "propagated via matched thunk target".to_string()));
        }
    }

    let struct_sim = structural_similarity(of, nf, idf);
    if struct_sim < 0.25 {
        return None;
    }

    let mut signals: Vec<String> = Vec::new();
    let mut rel_accum = 0.0f64;
    let mut rel_weight = 0.0f64;
    let mut unique_neighbor_bonus = 0.0f64;

    // 1. Matched callers overlap (zero-allocation sorted slice scan).
    if !old_nv.callers.is_empty() || !new_nv.callers.is_empty() {
        let mut i = 0usize;
        let mut j = 0usize;
        let mut inter = 0usize;
        while i < old_nv.callers.len() && j < new_nv.callers.len() {
            match old_nv.callers[i].cmp(&new_nv.callers[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    inter += 1;
                    let c_new = old_nv.callers[i].0;
                    if unique_neighbor_bonus == 0.0 && single_unm_callers.contains_key(&c_new) {
                        unique_neighbor_bonus = 0.12;
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        let union = old_nv.callers.len() + new_nv.callers.len() - inter;
        let jacc = if union > 0 { inter as f64 / union as f64 } else { 0.0 };
        rel_accum += 0.40 * jacc;
        rel_weight += 0.40;
        if inter > 0 {
            signals.push(format!("{inter} shared matched caller(s)"));
        }
    }

    // 2. Matched callees overlap.
    if !old_nv.callees.is_empty() || !new_nv.callees.is_empty() {
        let (inter, union) = sorted_inter_union(&old_nv.callees, &new_nv.callees);
        let jacc = if union > 0 { inter as f64 / union as f64 } else { 0.0 };
        rel_accum += 0.35 * jacc;
        rel_weight += 0.35;
        if inter > 0 {
            signals.push(format!("{inter} shared matched callee(s)"));
        }
    }

    // 3. `addr_taken_by` overlap.
    if !old_nv.refs.is_empty() || !new_nv.refs.is_empty() {
        let (inter, union) = sorted_inter_union(&old_nv.refs, &new_nv.refs);
        let jacc = if union > 0 { inter as f64 / union as f64 } else { 0.0 };
        rel_accum += 0.30 * jacc;
        rel_weight += 0.30;
        if inter > 0 {
            signals.push(format!("{inter} shared addr_taken_by ref(s)"));
        }
    }

    // 4. `addr_takes` overlap.
    if !old_nv.takes.is_empty() || !new_nv.takes.is_empty() {
        let (inter, union) = sorted_inter_union(&old_nv.takes, &new_nv.takes);
        let jacc = if union > 0 { inter as f64 / union as f64 } else { 0.0 };
        rel_accum += 0.30 * jacc;
        rel_weight += 0.30;
        if inter > 0 {
            signals.push(format!("{inter} shared addr_taken target(s)"));
        }
    }

    // 5. Aligned `data_ptr_xref` table slot match.
    let mut table_hit = false;
    if let (Some(oslots), Some(nslots)) = (
        old_rel.func_table_slots.get(&old_rva),
        new_rel.func_table_slots.get(&new_rva),
    ) {
        for &(otid, ooff) in oslots {
            if let Some(ntids) = aligned_tables.get(&otid) {
                for &(ntid, noff) in nslots {
                    if ooff == noff && ntids.binary_search(&ntid).is_ok() {
                        table_hit = true;
                        break;
                    }
                }
            }
            if table_hit {
                break;
            }
        }
    }
    if table_hit {
        rel_accum += 0.40;
        rel_weight += 0.40;
        signals.push("aligned data_ptr_xref table slot".to_string());
    }

    // 6. Matched RTTI class ctor/dtor membership.
    if let (Some(ocls), Some(ncls)) = (
        old_rel.ctor_dtor_classes.get(&old_rva),
        new_rel.ctor_dtor_classes.get(&new_rva),
    ) {
        if !ocls.is_disjoint(ncls) {
            rel_accum += 0.35;
            rel_weight += 0.35;
            signals.push("shared RTTI ctor/dtor class".to_string());
        }
    }

    if signals.is_empty() || rel_weight == 0.0 {
        return None;
    }

    let rel_sim = ((rel_accum / rel_weight) + unique_neighbor_bonus).clamp(0.0, 1.0);

    // If exact masked-byte match (e.g., ICF twin disambiguated by unique caller/callee/table),
    // weight relational evidence directly on top of the exact body match.
    let exact_masked = exact_masked_equal(of, nf) && !has_hard_semantic_conflict(of, nf);

    let combined = if exact_masked {
        (0.50 + 0.50 * rel_sim).clamp(0.0, 1.0)
    } else {
        (0.55 * rel_sim + 0.45 * struct_sim).clamp(0.0, 1.0)
    };

    Some((
        combined,
        format!(
            "callgraph propagation: {} (rel={rel_sim:.3}, struct={struct_sim:.3})",
            signals.join(", ")
        ),
    ))
}

/// Detect whether an unmatched old function `old_rva` was inlined into one or more matched callers.
fn detect_inlined_into_callers(
    old_rva: u32,
    old_rel: &RelationalIndex,
    new_rel: &RelationalIndex,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    idf: &IdfTable,
    state: &MatchState,
) -> Option<(Vec<u32>, f64, Vec<String>)> {
    let of = old_feats.get(old_rva)?;

    // Gather matched direct/tail callers `(c_old, c_new)`.
    let mut matched_callers: BTreeMap<u32, u32> = BTreeMap::new();
    if let Some(callers) = old_rel.callers.get(&old_rva) {
        for &(caller_rva, _) in callers {
            if caller_rva != old_rva {
                if let Some(c_new) = state.mapped_new(caller_rva) {
                    matched_callers.entry(c_new).or_insert(caller_rva);
                }
            }
        }
    }
    if matched_callers.is_empty() {
        return None;
    }

    // Callees of `old_rva` (mapped to new RVAs).
    let old_mapped_callees: BTreeSet<u32> = old_rel
        .callees
        .get(&old_rva)
        .into_iter()
        .flatten()
        .filter_map(|&(callee_rva, _)| state.mapped_new(callee_rva))
        .collect();

    // Functions whose address `old_rva` takes (mapped to new RVAs).
    let old_mapped_takes: BTreeSet<u32> = old_rel
        .addr_takes
        .get(&old_rva)
        .into_iter()
        .flatten()
        .filter_map(|&target_rva| state.mapped_new(target_rva))
        .collect();

    let mut callers_in_new = Vec::new();
    let mut best_conf = 0.0f64;
    let mut all_evidence = Vec::new();

    for (c_new, c_old) in matched_callers {
        let (Some(cf_old), Some(cf_new)) = (old_feats.get(c_old), new_feats.get(c_new)) else {
            continue;
        };

        let size_grew = cf_new.size_bytes > cf_old.size_bytes || cf_new.insn_count > cf_old.insn_count;

        // 1. Absorbed direct/tail callees: callee of `old_rva` not directly called by `c_old`, now called by `c_new`.
        let c_old_mapped_callees: BTreeSet<u32> = old_rel
            .callees
            .get(&c_old)
            .into_iter()
            .flatten()
            .filter_map(|&(callee_rva, _)| state.mapped_new(callee_rva))
            .collect();
        let c_new_callees: BTreeSet<u32> = new_rel
            .callees
            .get(&c_new)
            .into_iter()
            .flatten()
            .map(|&(callee_rva, _)| callee_rva)
            .collect();
        let absorbed_callees: Vec<u32> = old_mapped_callees
            .iter()
            .copied()
            .filter(|&k| k != c_new && !c_old_mapped_callees.contains(&k) && c_new_callees.contains(&k))
            .collect();

        // 2. Absorbed import calls.
        let absorbed_imports: Vec<&String> = of
            .imports
            .iter()
            .map(|(imp, _)| imp)
            .filter(|imp| {
                !slice_map_contains_key(&cf_old.imports, *imp)
                    && slice_map_contains_key(&cf_new.imports, *imp)
            })
            .collect();

        // 3. Absorbed string literals.
        let absorbed_strings: Vec<&(bool, String)> = of
            .strings
            .iter()
            .filter(|s| {
                !slice_set_contains(&cf_old.strings, *s) && slice_set_contains(&cf_new.strings, *s)
            })
            .collect();

        // 4. Absorbed rare constants (IDF weighted).
        let absorbed_constants: Vec<(u64, f64)> = of
            .constants
            .iter()
            .map(|&(c, _)| c)
            .filter(|c| {
                !slice_map_contains_key(&cf_old.constants, c)
                    && slice_map_contains_key(&cf_new.constants, c)
            })
            .map(|c| (c, idf.weight(c)))
            .filter(|&(_, w)| w >= 2.0)
            .collect();

        // 5. Absorbed `CodeAddrTaken` targets.
        let c_old_takes: BTreeSet<u32> = old_rel
            .addr_takes
            .get(&c_old)
            .into_iter()
            .flatten()
            .filter_map(|&target_rva| state.mapped_new(target_rva))
            .collect();
        let c_new_takes: BTreeSet<u32> = new_rel
            .addr_takes
            .get(&c_new)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        let absorbed_takes: Vec<u32> = old_mapped_takes
            .iter()
            .copied()
            .filter(|t| !c_old_takes.contains(t) && c_new_takes.contains(t))
            .collect();

        // Compute transparent inlining evidence score.
        let mut score = 0.0f64;
        let mut details = Vec::new();
        let mut has_semantic_absorption = false;

        if !absorbed_callees.is_empty() {
            has_semantic_absorption = true;
            score += (0.45 * absorbed_callees.len() as f64).min(0.70);
            let list: Vec<String> = absorbed_callees.iter().map(|r| format!("0x{r:x}")).collect();
            details.push(format!("absorbed callee(s) [{}]", list.join(", ")));
        }
        if !absorbed_imports.is_empty() {
            has_semantic_absorption = true;
            score += (0.40 * absorbed_imports.len() as f64).min(0.60);
            let list: Vec<&str> = absorbed_imports.iter().map(|s| s.as_str()).collect();
            details.push(format!("absorbed import(s) [{}]", list.join(", ")));
        }
        if !absorbed_strings.is_empty() {
            has_semantic_absorption = true;
            score += (0.55 * absorbed_strings.len() as f64).min(0.80);
            let list: Vec<String> = absorbed_strings
                .iter()
                .map(|(w, s)| if *w { format!("u\"{s}\"") } else { format!("\"{s}\"") })
                .collect();
            details.push(format!("absorbed string(s) [{}]", list.join(", ")));
        }
        if !absorbed_constants.is_empty() {
            has_semantic_absorption = true;
            let const_weight: f64 = absorbed_constants.iter().map(|&(_, w)| w).sum();
            score += (0.12 * const_weight).min(0.65);
            let list: Vec<String> = absorbed_constants
                .iter()
                .take(4)
                .map(|&(c, _)| format!("0x{c:x}"))
                .collect();
            details.push(format!("absorbed constant(s) [{}]", list.join(", ")));
        }
        if !absorbed_takes.is_empty() {
            has_semantic_absorption = true;
            score += (0.40 * absorbed_takes.len() as f64).min(0.60);
            details.push(format!("absorbed {} addr-taken target(s)", absorbed_takes.len()));
        }

        if size_grew {
            score += 0.20;
            details.push(format!(
                "caller grew {}B/{} insns -> {}B/{} insns",
                cf_old.size_bytes, cf_old.insn_count, cf_new.size_bytes, cf_new.insn_count
            ));
        }

        // Fallback for pure small arithmetic leaf helpers with no callees/strings/rare constants:
        // check whether the caller grew AND absorbed most of `old_rva`'s non-prologue mnemonics.
        // Skip transparent 1-instruction thunks (`is_thunk`) so adding an unrelated `jmp` to a
        // caller does not falsely mark a jump stub as inlined.
        if !has_semantic_absorption && size_grew && !of.is_thunk && !of.mnemonic_hist.is_empty() {
            let mut total_m = 0u32;
            let mut absorbed_m = 0u32;
            for &(m, cnt) in &of.mnemonic_hist {
                total_m += cnt;
                let old_c = slice_map_get(&cf_old.mnemonic_hist, &m).unwrap_or(0);
                let new_c = slice_map_get(&cf_new.mnemonic_hist, &m).unwrap_or(0);
                let delta = new_c.saturating_sub(old_c);
                absorbed_m += cnt.min(delta);
            }
            let ratio = if total_m >= 4 {
                f64::from(absorbed_m) / f64::from(total_m)
            } else {
                0.0
            };
            if ratio >= 0.70 {
                score += 0.35 * ratio;
                details.push(format!("mnemonic delta absorption {:.0}%", ratio * 100.0));
            }
        }

        if score >= 0.45
            && (size_grew
                || (score >= 0.55
                    && (!absorbed_callees.is_empty()
                        || !absorbed_strings.is_empty()
                        || !absorbed_takes.is_empty())))
        {
            let clamped = score.clamp(0.0, 1.0);
            callers_in_new.push(c_new);
            if clamped > best_conf {
                best_conf = clamped;
            }
            all_evidence.push(format!(
                "inlined into caller 0x{c_new:x} (was 0x{c_old:x}): {}",
                details.join("; ")
            ));
        }
    }

    if callers_in_new.is_empty() {
        None
    } else {
        callers_in_new.sort_unstable();
        callers_in_new.dedup();
        Some((callers_in_new, best_conf, all_evidence))
    }
}

#[cfg(test)]
mod large_index_tests {
    use super::*;
    use crate::features::UnwindSignature;

    fn dummy_feature(rva: u32, insn_count: u32, size_bytes: u32, masked_hash: u64) -> FunctionFeatures {
        FunctionFeatures {
            primary_rva: rva,
            size_bytes,
            insn_count,
            is_leaf_inferred: false,
            is_thunk: false,
            masked_chunk_count: 1,
            masked_len: size_bytes as usize,
            masked_hash,
            masked_digest: [masked_hash, masked_hash, masked_hash, masked_hash],
            exact_digest: [masked_hash, masked_hash, masked_hash, masked_hash],
            shape_hash: masked_hash,
            mnemonic_hist: Box::new([]),
            mnemonic_bigrams: Box::new([]),
            intra_branch_count: 0,
            cond_branch_count: 0,
            basic_block_count: 1,
            direct_call_count: 0,
            tail_call_count: 0,
            import_call_count: 0,
            vtable_call_count: 0,
            other_indirect_call_count: 0,
            unwind: UnwindSignature::default(),
            imports: Box::new([]),
            strings: Box::new([]),
            constants: Box::new([]),
        }
    }

    #[test]
    fn call_order_beats_equal_bytes_when_slots_shift() {
        // Five one-line wrappers of the same shape. Every slot moved by one, so the bytes of each
        // old wrapper now belong to the next one.
        let feats = |first: u32, digest: u64, count: u32| {
            let mut by_rva = new_u32_map(8);
            for k in 0..count {
                let mut f = dummy_feature(first + k, 2, 7, digest + u64::from(k));
                f.shape_hash = 1;
                by_rva.insert(first + k, f);
            }
            BinaryFeatures { by_rva, ordered_rvas: (first..first + count).collect() }
        };
        let (old, new) = (feats(100, 50, 5), feats(200, 49, 5));
        let score = |a: &BinaryFeatures, b: &BinaryFeatures, o, n| {
            15 + u32::from(exact_masked_equal(a.get(o).unwrap(), b.get(n).unwrap()))
        };
        let mut votes = Vec::new();
        align_functions(&old.ordered_rvas, &new.ordered_rvas, |o, n| score(&old, &new, o, n), &mut votes);
        let expected: Vec<(u32, u32)> = (0..5).map(|k| (100 + k, 200 + k)).collect();
        assert_eq!(votes, expected);

        // One more lookalike without any other hint: several alignments are equally good.
        let new = feats(200, 80, 6);
        votes.clear();
        align_functions(&old.ordered_rvas, &new.ordered_rvas, |o, n| score(&old, &new, o, n), &mut votes);
        assert!(votes.is_empty(), "{votes:?}");
    }

    #[test]
    fn large_candidate_index_bounds_candidates_and_finds_masked_hash_twins() {
        // 600 unmatched functions: 600 * 600 = 360_000 > ALL_PAIRS_THRESHOLD (200_000).
        let n = 600u32;
        assert!((n as usize) * (n as usize) > ALL_PAIRS_THRESHOLD);

        let mut by_rva = new_u32_map(n as usize);
        let mut ordered_rvas = Vec::with_capacity(n as usize);
        for i in 0..n {
            let rva = 0x1000 + i * 0x20;
            // Place two identical-body ICF twins far apart in insn_count/index order.
            let (ic, hash) = if i == 5 || i == 590 {
                (12, 0xCAFE_BABE_1234_5678)
            } else {
                (4 + (i % 80), 0x1000_0000 + u64::from(i))
            };
            by_rva.insert(rva, dummy_feature(rva, ic, 16 + (i % 32), hash));
            ordered_rvas.push(rva);
        }
        let new_feats = BinaryFeatures {
            by_rva,
            ordered_rvas: ordered_rvas.clone(),
        };
        let index = LargeBinaryCandidateIndex::build(&ordered_rvas, &new_feats);

        let query = dummy_feature(0x9000, 12, 24, 0xCAFE_BABE_1234_5678);
        let cands = index.candidates_for(&query);
        let twin_a = 0x1000 + 5 * 0x20;
        let twin_b = 0x1000 + 590 * 0x20;
        assert!(cands.contains(&twin_a), "missing first ICF twin via masked_hash");
        assert!(cands.contains(&twin_b), "missing second ICF twin via masked_hash");
        assert!(
            cands.len() < ordered_rvas.len() / 2,
            "candidate set should stay tightly bounded, got {}",
            cands.len()
        );
    }

    #[test]
    fn large_candidate_index_caps_constant_heavy_functions_while_preserving_twins() {
        let n = 800u32;
        let mut by_rva = new_u32_map(n as usize);
        let mut ordered_rvas = Vec::with_capacity(n as usize);
        for i in 0..n {
            let rva = 0x1000 + i * 0x20;
            let hash = if i == 7 || i == 777 {
                0xDEAD_BEEF_CAFE_0001
            } else {
                0x2000_0000 + u64::from(i)
            };
            let mut feat = dummy_feature(rva, 20 + (i % 40), 32, hash);
            // Bucket 50 functions per constant across 16 constants -> raw union would be 800.
            let bucket = u64::from(i / 50);
            feat.constants = Box::new([(0xA000 + bucket, 1)]);
            by_rva.insert(rva, feat);
            ordered_rvas.push(rva);
        }
        let new_feats = BinaryFeatures {
            by_rva,
            ordered_rvas: ordered_rvas.clone(),
        };
        let index = LargeBinaryCandidateIndex::build(&ordered_rvas, &new_feats);

        let mut query = dummy_feature(0x9000, 20, 32, 0xDEAD_BEEF_CAFE_0001);
        query.constants = (0..16u64).map(|b| (0xA000 + b, 1)).collect::<Vec<_>>().into_boxed_slice();
        let cands = index.candidates_for(&query);
        assert!(
            cands.len() <= LARGE_BINARY_MAX_CANDIDATES + 16,
            "constant-heavy candidate pool was not capped: {}",
            cands.len()
        );
        assert!(cands.contains(&(0x1000 + 7 * 0x20)));
        assert!(cands.contains(&(0x1000 + 777 * 0x20)));
    }

    #[test]
    fn sorted_inter_union_and_indexed_table_alignment_are_exact() {
        assert_eq!(sorted_inter_union(&[1u32, 3, 5, 7], &[2, 3, 5, 8, 9]), (2, 7));
        assert_eq!(sorted_inter_union::<u32>(&[], &[1, 2]), (0, 2));
        assert_eq!(sorted_inter_union(&[4u32, 8], &[4, 8]), (2, 2));

        let mut state = MatchState::new(4);
        state.try_commit(
            0x1000,
            0x2000,
            MatchWave::ExactAnchor,
            None,
            1.0,
            "seed".to_string(),
        );
        state.try_commit(
            0x1100,
            0x2100,
            MatchWave::ExactAnchor,
            None,
            1.0,
            "ref".to_string(),
        );

        let old_tables = [
            DataPtrTable {
                start_rva: 0x5000,
                entries: vec![(0, 0x1000), (8, 0x1200)],
                referenced_by: BTreeSet::from([0x1100]),
            },
            DataPtrTable {
                start_rva: 0x6000,
                entries: vec![(0, 0x1999)],
                referenced_by: BTreeSet::new(),
            },
        ];
        let new_tables = [
            DataPtrTable {
                start_rva: 0x7000,
                entries: vec![(0, 0x2000), (8, 0x2200)],
                referenced_by: BTreeSet::from([0x2100]),
            },
            DataPtrTable {
                start_rva: 0x8000,
                entries: vec![(0, 0x2999)],
                referenced_by: BTreeSet::new(),
            },
        ];
        let mut by_ref: FastU32Map<Vec<usize>> = new_u32_map(2);
        let mut by_entry: BTreeMap<(u32, u32), Vec<usize>> = BTreeMap::new();
        for (ntid, nt) in new_tables.iter().enumerate() {
            for &r in &nt.referenced_by {
                by_ref.entry(r).or_default().push(ntid);
            }
            for &(off, tgt) in &nt.entries {
                by_entry.entry((off, tgt)).or_default().push(ntid);
            }
        }

        let aligned = align_data_ptr_tables(&old_tables, &by_ref, &by_entry, &state);
        assert_eq!(aligned.get(&0), Some(&vec![0]));
        assert_eq!(aligned.get(&1), None);
    }
}
