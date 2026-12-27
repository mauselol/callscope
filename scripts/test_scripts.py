#!/usr/bin/env python3
"""Comprehensive stdlib-only unittest suite for `callmap_sqlite.py` and `c2scope_odl_bridge.py`.

Run with:
    python3 -m unittest scripts/test_scripts.py -v
"""

from __future__ import annotations

import ast
import json
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from typing import Any

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import c2scope_odl_bridge as bridge  # noqa: E402
import callmap_sqlite as cm_sql  # noqa: E402


def build_sample_callmap_bundle() -> dict[str, Any]:
    """Construct a complete, realistic `callmap.v1` bundle matching `crates/export/src/bundle.rs`."""
    image_base = 0x140000000
    return {
        "schema": "callmap.v1",
        "binary_name": "fixture_v1.dll",
        "pe_summary": {
            "image_base": image_base,
            "size_of_image": 0x9000,
            "entry_point_rva": 0x1000,
            "timestamp": 0,
            "section_count": 6,
            "import_count": 2,
            "export_count": 24,
            "reloc_dir64_count": 36,
            "runtime_function_count": 30,
            "function_count": 29,
            "chained_chunk_count": 1,
            "string_count": 4,
        },
        "image_base": image_base,
        "symbols": {
            "4560": "leaf_gamma",
            "4624": "mid_beta",
            "4688": "entry_alpha",
            "4736": "tail_target",
            "4768": "tail_caller",
            "4864": "dispatch_all",
            "4992": "make_leaf",
            "5120": "Derived::render",
            "5248": "LeafDerived::render",
            "5312": "Derived::render_thunk_BaseB",
            "5376": "hook_clean_frame",
            "5440": "hook_rip_in_prologue",
            "5504": "hook_short_leaf",
            "5568": "hook_chained_cold",
            "5696": "icf_twin_a",
            "8192": "Derived::`vftable'",
        },
        "graph_summary": {
            "function_count": 15,
            "pdata_function_count": 14,
            "inferred_leaf_count": 1,
            "cold_chunk_function_count": 1,
            "thunk_count": 1,
            "call_edge_count": 7,
            "direct_call_count": 5,
            "tail_call_count": 1,
            "import_call_count": 1,
            "indirect_call_count": 2,
            "vtable_slot_call_count": 1,
            "data_xref_count": 5,
            "string_xref_count": 3,
            "code_addr_taken_count": 1,
            "data_ptr_xref_count": 2,
            "icf_group_count": 1,
            "masked_icf_group_count": 1,
        },
        "rtti_summary": {
            "class_count": 4,
            "vtable_count": 3,
            "primary_vtable_count": 2,
            "secondary_vtable_count": 1,
            "total_slot_count": 4,
            "pure_stub_slot_count": 1,
            "adjustor_thunk_slot_count": 1,
            "mi_class_count": 2,
            "vi_class_count": 0,
            "ctor_count": 1,
            "dtor_count": 0,
            "vcall_count": 1,
            "exact_local_vcall_count": 1,
            "hierarchy_narrowed_vcall_count": 0,
            "slot_wide_vcall_count": 0,
        },
        "functions": [
            {
                "primary_rva": 4560,
                "name": "leaf_gamma",
                "chunks": [{"start": 4560, "end": 4608}],
                "size_bytes": 48,
                "insn_count": 10,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 7,
                "stack_alloc_bytes": 40,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 1,
                "callees_count": 0,
                "strings": ["CALLSCOPE_ANCHOR_ALPHA"],
            },
            {
                "primary_rva": 4624,
                "name": "mid_beta",
                "chunks": [{"start": 4624, "end": 4680}],
                "size_bytes": 56,
                "insn_count": 12,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 7,
                "stack_alloc_bytes": 40,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 1,
                "callees_count": 1,
                "strings": ["CALLSCOPE_WIDE_BETA"],
            },
            {
                "primary_rva": 4688,
                "name": "entry_alpha",
                "chunks": [{"start": 4688, "end": 4732}],
                "size_bytes": 44,
                "insn_count": 9,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 7,
                "stack_alloc_bytes": 40,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 2,
                "strings": [],
            },
            {
                "primary_rva": 4736,
                "name": "tail_target",
                "chunks": [{"start": 4736, "end": 4760}],
                "size_bytes": 24,
                "insn_count": 6,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 0,
                "stack_alloc_bytes": 0,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 1,
                "callees_count": 0,
                "strings": [],
            },
            {
                "primary_rva": 4768,
                "name": "tail_caller",
                "chunks": [{"start": 4768, "end": 4784}],
                "size_bytes": 16,
                "insn_count": 3,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 0,
                "stack_alloc_bytes": 0,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 1,
                "strings": [],
            },
            {
                "primary_rva": 4864,
                "name": "dispatch_all",
                "chunks": [{"start": 4864, "end": 4980}],
                "size_bytes": 116,
                "insn_count": 28,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 8,
                "stack_alloc_bytes": 48,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 2,
                "strings": [],
            },
            {
                "primary_rva": 4992,
                "name": "make_leaf",
                "chunks": [{"start": 4992, "end": 5060}],
                "size_bytes": 68,
                "insn_count": 14,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 4,
                "stack_alloc_bytes": 32,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 1,
                "callees_count": 0,
                "strings": [],
            },
            {
                "primary_rva": 5120,
                "name": "Derived::render",
                "chunks": [{"start": 5120, "end": 5184}],
                "size_bytes": 64,
                "insn_count": 15,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 4,
                "stack_alloc_bytes": 32,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "strings": [],
            },
            {
                "primary_rva": 5248,
                "name": "LeafDerived::render",
                "chunks": [{"start": 5248, "end": 5304}],
                "size_bytes": 56,
                "insn_count": 13,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 4,
                "stack_alloc_bytes": 32,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "strings": [],
            },
            {
                "primary_rva": 5376,
                "name": "hook_clean_frame",
                "chunks": [{"start": 5376, "end": 5432}],
                "size_bytes": 56,
                "insn_count": 14,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 7,
                "stack_alloc_bytes": 56,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "strings": ["CALLSCOPE_HOOK_TARGET"],
            },
            {
                "primary_rva": 5504,
                "name": "hook_short_leaf",
                "chunks": [{"start": 5504, "end": 5507}],
                "size_bytes": 3,
                "insn_count": 2,
                "is_leaf_inferred": True,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 0,
                "stack_alloc_bytes": 0,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "strings": [],
            },
            {
                "primary_rva": 5568,
                "name": "hook_chained_cold",
                "chunks": [{"start": 5568, "end": 5620}, {"start": 5800, "end": 5864}],
                "size_bytes": 116,
                "insn_count": 26,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": True,
                "icf_group_id": None,
                "prolog_size": 8,
                "stack_alloc_bytes": 64,
                "has_ehandler": True,
                "eh_kind": "CxxFrameHandler4",
                "callers_count": 1,
                "callees_count": 1,
                "strings": ["CALLSCOPE_COLD_CHUNK"],
            },
            {
                "primary_rva": 5696,
                "name": "icf_twin_a",
                "chunks": [{"start": 5696, "end": 5709}],
                "size_bytes": 13,
                "insn_count": 4,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": 0,
                "prolog_size": 0,
                "stack_alloc_bytes": 0,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "strings": [],
            },
            {
                # Unnamed function to test zero-leak sanitization (never emit `sub_2200`!)
                "primary_rva": 0x2200,
                "name": None,
                "chunks": [{"start": 0x2200, "end": 0x2240}],
                "size_bytes": 64,
                "insn_count": 14,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 4,
                "stack_alloc_bytes": 32,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "strings": [],
            },
            {
                # Adversarial symbol name containing raw leak tokens
                "primary_rva": 0x2300,
                "name": "bad_sub_deadbeef_game.exe+0x1234_ghidra",
                "chunks": [{"start": 0x2300, "end": 0x2330}],
                "size_bytes": 48,
                "insn_count": 10,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 4,
                "stack_alloc_bytes": 32,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "strings": [],
            },
        ],
        "call_edges": [
            {
                "caller_rva": 4688,
                "site_rva": 4712,
                "raw_target_rva": 4624,
                "callee_rva": 4624,
                "kind": "DirectCall",
                "via_thunk": False,
                "import": None,
            },
            {
                "caller_rva": 4688,
                "site_rva": 4720,
                "raw_target_rva": 5568,
                "callee_rva": 5568,
                "kind": "DirectCall",
                "via_thunk": False,
                "import": None,
            },
            {
                "caller_rva": 4624,
                "site_rva": 4664,
                "raw_target_rva": 4560,
                "callee_rva": 4560,
                "kind": "DirectCall",
                "via_thunk": False,
                "import": None,
            },
            {
                "caller_rva": 4768,
                "site_rva": 4778,
                "raw_target_rva": 4736,
                "callee_rva": 4736,
                "kind": "TailCall",
                "via_thunk": False,
                "import": None,
            },
            {
                "caller_rva": 4864,
                "site_rva": 4880,
                "raw_target_rva": 4992,
                "callee_rva": 4992,
                "kind": "DirectCall",
                "via_thunk": False,
                "import": None,
            },
            {
                "caller_rva": 4864,
                "site_rva": 4940,
                "raw_target_rva": 0x4000,
                "callee_rva": 0x4000,
                "kind": "ImportCall",
                "via_thunk": False,
                "import": {
                    "iat_rva": 0x4000,
                    "dll": "synthetic_host.dll",
                    "name": "host_trace_sink",
                    "ordinal": None,
                },
            },
            {
                "caller_rva": 5568,
                "site_rva": 5600,
                "raw_target_rva": 4560,
                "callee_rva": 4560,
                "kind": "DirectCall",
                "via_thunk": False,
                "import": None,
            },
        ],
        "indirect_calls": [
            {
                "caller_rva": 4864,
                "site_rva": 4912,
                "kind": "VtableSlot",
                "base_reg": "rax",
                "slot_offset": 24,
                "rip_target": None,
                "is_tail": False,
            },
            {
                "caller_rva": 4864,
                "site_rva": 4960,
                "kind": "RegDirect",
                "base_reg": "rcx",
                "slot_offset": None,
                "rip_target": None,
                "is_tail": False,
            },
        ],
        "classes": [
            {
                "mangled_name": ".?AVBaseA@@",
                "demangled_name": "BaseA",
                "type_descriptor_rva": 0x3000,
                "hierarchy_rva": 0x3100,
                "attributes": 0,
                "bases": [],
                "direct_bases": [],
                "derived_classes": ["Derived", "LeafDerived"],
                "vtables": [],
                "ctors": [],
                "dtors": [],
            },
            {
                "mangled_name": ".?AVBaseB@@",
                "demangled_name": "BaseB",
                "type_descriptor_rva": 0x3040,
                "hierarchy_rva": 0x3140,
                "attributes": 0,
                "bases": [],
                "direct_bases": [],
                "derived_classes": ["Derived", "LeafDerived"],
                "vtables": [],
                "ctors": [],
                "dtors": [],
            },
            {
                "mangled_name": ".?AVDerived@@",
                "demangled_name": "Derived",
                "type_descriptor_rva": 0x3080,
                "hierarchy_rva": 0x3180,
                "attributes": 1,  # CHD_MULTINH
                "bases": [],
                "direct_bases": ["BaseA", "BaseB"],
                "derived_classes": ["LeafDerived"],
                "vtables": [
                    {"vtable_rva": 8192},
                    {"vtable_rva": 8256},
                ],
                "ctors": [],
                "dtors": [],
            },
            {
                "mangled_name": ".?AVLeafDerived@@",
                "demangled_name": "LeafDerived",
                "type_descriptor_rva": 0x30C0,
                "hierarchy_rva": 0x31C0,
                "attributes": 1,  # CHD_MULTINH
                "bases": [],
                "direct_bases": ["Derived"],
                "derived_classes": [],
                "vtables": [
                    {"vtable_rva": 8320},
                ],
                "ctors": [4992],
                "dtors": [],
            },
        ],
        "vtables": [
            {
                "class_name": "Derived",
                "mangled_class_name": ".?AVDerived@@",
                "vtable_rva": 8192,
                "col_rva": 8128,
                "subobject_offset": 0,
                "cd_offset": 0,
                "is_primary": True,
                "base_subobject": None,
                "slots": [
                    {
                        "index": 3,
                        "byte_offset": 24,
                        "func_rva": 5120,
                        "is_pure_stub": False,
                        "adjustor_delta": None,
                        "resolved_target_rva": 5120,
                    },
                    {
                        "index": 4,
                        "byte_offset": 32,
                        "func_rva": 5999,
                        "is_pure_stub": True,
                        "adjustor_delta": None,
                        "resolved_target_rva": 5999,
                    },
                ],
            },
            {
                "class_name": "Derived",
                "mangled_class_name": ".?AVDerived@@",
                "vtable_rva": 8256,
                "col_rva": 8224,
                "subobject_offset": 16,
                "cd_offset": 0,
                "is_primary": False,
                "base_subobject": "BaseB",
                "slots": [
                    {
                        "index": 0,
                        "byte_offset": 0,
                        "func_rva": 5312,
                        "is_pure_stub": False,
                        "adjustor_delta": -16,
                        "resolved_target_rva": 5120,
                    }
                ],
            },
            {
                "class_name": "LeafDerived",
                "mangled_class_name": ".?AVLeafDerived@@",
                "vtable_rva": 8320,
                "col_rva": 8288,
                "subobject_offset": 0,
                "cd_offset": 0,
                "is_primary": True,
                "base_subobject": None,
                "slots": [
                    {
                        "index": 3,
                        "byte_offset": 24,
                        "func_rva": 5248,
                        "is_pure_stub": False,
                        "adjustor_delta": None,
                        "resolved_target_rva": 5248,
                    }
                ],
            },
        ],
        "vcall_resolutions": [
            {
                "caller_rva": 4864,
                "site_rva": 4912,
                "slot_offset": 24,
                "slot_index": 3,
                "base_reg": "rax",
                "is_tail": False,
                "confidence": "ExactLocal",
                "narrowed_class": "LeafDerived",
                "candidates": [
                    {
                        "class_name": "LeafDerived",
                        "mangled_class_name": ".?AVLeafDerived@@",
                        "vtable_rva": 8320,
                        "subobject_offset": 0,
                        "func_rva": 5248,
                        "resolved_target_rva": 5248,
                        "adjustor_delta": None,
                    }
                ],
            }
        ],
        "hook_audits": [
            {
                "target_rva": 5376,
                "target_va": image_base + 5376,
                "export_names": ["hook_clean_frame"],
                "func_primary_rva": 5376,
                "is_mid_function": False,
                "overall_verdict": "Safe",
                "recommended_strategy": "InlineDetour5B",
                "strategies": [],
                "detour_5b": {
                    "verdict": "Safe",
                    "reloc_patches": [],
                    "branch_hazards": [],
                    "unwind": {"splits_prolog": False},
                    "liveness": {"has_non_standard_abi": False},
                },
                "detour_14b": {
                    "verdict": "Safe",
                    "reloc_patches": [],
                    "branch_hazards": [],
                    "unwind": {"splits_prolog": False},
                    "liveness": {"has_non_standard_abi": False},
                },
                "signature": {
                    "pattern": "53 56 57 48 83 EC 20 48 8B D9 8B F2",
                    "is_unique": True,
                    "match_count": 1,
                },
            },
            {
                "target_rva": 5568,
                "target_va": image_base + 5568,
                "export_names": ["hook_chained_cold"],
                "func_primary_rva": 5568,
                "is_mid_function": False,
                "overall_verdict": "Caution",
                "recommended_strategy": "InlineDetour5B",
                "strategies": [],
                "detour_5b": {
                    "verdict": "Caution",
                    "reloc_patches": [{"offset": 0}],
                    "branch_hazards": [],
                    "unwind": {"splits_prolog": True},
                    "liveness": {"has_non_standard_abi": True},
                },
                "detour_14b": {
                    "verdict": "Caution",
                    "reloc_patches": [{"offset": 0}],
                    "branch_hazards": [],
                    "unwind": {"splits_prolog": False},
                    "liveness": {"has_non_standard_abi": True},
                },
                "signature": {
                    "pattern": "48 89 5C 24 08 48 8D 05 ? ? ? ? 85 C9",
                    "is_unique": True,
                    "match_count": 1,
                },
            },
            {
                "target_rva": 5504,
                "target_va": image_base + 5504,
                "export_names": ["hook_short_leaf"],
                "func_primary_rva": 5504,
                "is_mid_function": False,
                "overall_verdict": "Unsafe",
                "recommended_strategy": None,
                "strategies": [],
                "detour_5b": {
                    "verdict": "Unsafe",
                    "reloc_patches": [],
                    "branch_hazards": [{"site_rva": 5506}],
                    "unwind": {"splits_prolog": False},
                    "liveness": {"has_non_standard_abi": False},
                },
                "detour_14b": {
                    "verdict": "Unsafe",
                    "reloc_patches": [],
                    "branch_hazards": [{"site_rva": 5506}],
                    "unwind": {"splits_prolog": False},
                    "liveness": {"has_non_standard_abi": False},
                },
                "signature": {
                    "pattern": "31 C0 C3",
                    "is_unique": False,
                    "match_count": 4,
                },
            },
        ],
        "reloc": {
            "matches": [
                {
                    "old_rva": 4624,
                    "new_rva": None,
                    "status": {"InlinedIntoCallers": {"callers_in_new": [4800]}},
                }
            ]
        },
        "hook_portfolio": None,
        "unwind": None,
        "merged_trace": None,
        "addrlib_validation": None,
        "contract_report": None,
    }


def run_cli(script_name: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(SCRIPTS_DIR / script_name), *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


class TestStdlibOnlyGuard(unittest.TestCase):
    """Verify every Python script under `scripts/` has zero third-party imports."""

    def test_zero_third_party_imports(self) -> None:
        local_modules = {p.stem for p in SCRIPTS_DIR.glob("*.py")}
        stdlib = sys.stdlib_module_names
        for py_file in sorted(SCRIPTS_DIR.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertTrue(
                            top in stdlib or top in local_modules,
                            f"{py_file.name} imports non-stdlib module {top!r}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertTrue(
                        top in stdlib or top in local_modules,
                        f"{py_file.name} imports from non-stdlib module {top!r}",
                    )


class TestCallmapSqlite(unittest.TestCase):
    """End-to-end tests for every `callmap_sqlite.py` subcommand and read-only SQL guard."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = pathlib.Path(self._tmp.name)
        self.bundle_path = self.tmp_dir / "fixture_v1.callmap.json"
        self.db_path = self.tmp_dir / "callmap.sqlite3"
        self.bundle = build_sample_callmap_bundle()
        self.bundle_path.write_text(json.dumps(self.bundle, indent=2), encoding="utf-8")

        res = run_cli("callmap_sqlite.py", ["ingest", str(self.bundle_path), "--db", str(self.db_path), "--json"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.ingest_out = json.loads(res.stdout)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_ingest_tables_and_indexes(self) -> None:
        self.assertEqual(self.ingest_out["schema"], "callmap.v1")
        self.assertEqual(self.ingest_out["binary_name"], "fixture_v1.dll")
        counts = self.ingest_out["counts"]
        self.assertEqual(counts["functions"], len(self.bundle["functions"]))
        self.assertEqual(counts["call_edges"], len(self.bundle["call_edges"]))
        self.assertEqual(counts["indirect_calls"], len(self.bundle["indirect_calls"]))
        self.assertEqual(counts["classes"], len(self.bundle["classes"]))
        self.assertEqual(counts["vtables"], len(self.bundle["vtables"]))
        self.assertEqual(counts["vtable_slots"], 4)
        self.assertEqual(counts["vcall_resolutions"], 1)
        self.assertEqual(counts["hook_audits"], 3)
        self.assertEqual(counts["strings"], 4)

        # Verify all required normalized tables & B-tree indexes exist
        conn = sqlite3.connect(str(self.db_path))
        try:
            tables = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            for expected in (
                "meta",
                "functions",
                "call_edges",
                "indirect_calls",
                "classes",
                "vtables",
                "vtable_slots",
                "vcall_resolutions",
                "hook_audits",
                "strings",
            ):
                self.assertIn(expected, tables)

            indexes = {
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'"
                ).fetchall()
            }
            self.assertGreaterEqual(len(indexes), 15)
        finally:
            conn.close()

    def test_ingest_rejects_wrong_schema(self) -> None:
        bad_path = self.tmp_dir / "bad.json"
        bad_path.write_text(json.dumps({"schema": "wrong.v99"}), encoding="utf-8")
        res = run_cli("callmap_sqlite.py", ["ingest", str(bad_path), "--db", str(self.tmp_dir / "bad.db")])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unsupported bundle schema", res.stderr)

    def test_ingest_failure_preserves_existing_db(self) -> None:
        conn = sqlite3.connect(str(self.db_path))
        try:
            before = conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0]
        finally:
            conn.close()
        self.assertGreater(before, 0)

        # Corrupt bundle with duplicate primary_rva so SQLite raises UNIQUE constraint error.
        bad_bundle = json.loads(json.dumps(self.bundle))
        bad_bundle["functions"].append(bad_bundle["functions"][0])
        bad_bundle["graph_summary"]["function_count"] = len(bad_bundle["functions"])
        bad_path = self.tmp_dir / "dup_funcs.json"
        bad_path.write_text(json.dumps(bad_bundle), encoding="utf-8")

        res = run_cli("callmap_sqlite.py", ["ingest", str(bad_path), "--db", str(self.db_path)])
        self.assertNotEqual(res.returncode, 0)

        conn = sqlite3.connect(str(self.db_path))
        try:
            after = conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(after, before)
        # Ensure no leftover sibling temp files remain.
        leftovers = list(self.tmp_dir.glob(f".{self.db_path.name}.*.tmp"))
        self.assertEqual(leftovers, [])

    def test_truncated_vcall_ingest_and_queries(self) -> None:
        trunc_bundle = json.loads(json.dumps(self.bundle))
        trunc_bundle["vcall_resolutions"].append(
            {
                "caller_rva": 4096,
                "site_rva": 4120,
                "slot_offset": 24,
                "slot_index": 3,
                "base_reg": "rax",
                "is_tail": False,
                "confidence": "SlotWide",
                "narrowed_class": None,
                "candidates": [],
                "total_candidate_count": 33,
                "candidates_truncated": True,
            }
        )
        trunc_bundle["rtti_summary"]["vcall_count"] = len(trunc_bundle["vcall_resolutions"])
        trunc_path = self.tmp_dir / "trunc.callmap.json"
        trunc_db = self.tmp_dir / "trunc.sqlite3"
        trunc_path.write_text(json.dumps(trunc_bundle), encoding="utf-8")

        res = run_cli("callmap_sqlite.py", ["ingest", str(trunc_path), "--db", str(trunc_db), "--json"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)

        conn = sqlite3.connect(str(trunc_db))
        try:
            row = conn.execute(
                "SELECT candidate_count, candidates_truncated FROM vcall_resolutions WHERE site_rva = ?",
                (4120,),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row, (33, 1))

        # `callers` on slot-3 target `LeafDerived::render` (5248) must find the truncated caller via vtable_slots.
        callers_res = run_cli(
            "callmap_sqlite.py",
            ["callers", "LeafDerived::render", "--db", str(trunc_db), "--json"],
        )
        self.assertEqual(callers_res.returncode, 0, msg=callers_res.stderr)
        callers_data = json.loads(callers_res.stdout)
        trunc_callers = [v for v in callers_data["vcall_callers"] if v["site_rva"] == 4120]
        self.assertEqual(len(trunc_callers), 1)
        self.assertEqual(trunc_callers[0]["candidate_count"], 33)
        self.assertTrue(trunc_callers[0]["candidates_truncated"])
        self.assertIn("LeafDerived", trunc_callers[0]["matched_classes"])

        # `callees` on caller 4096 must report candidate_count=33, candidates_truncated=True, and human label.
        callees_res = run_cli(
            "callmap_sqlite.py",
            ["callees", "0x1000", "--db", str(trunc_db), "--json"],
        )
        self.assertEqual(callees_res.returncode, 0, msg=callees_res.stderr)
        callees_data = json.loads(callees_res.stdout)
        self.assertEqual(len(callees_data["vcall_resolutions"]), 1)
        self.assertEqual(callees_data["vcall_resolutions"][0]["candidate_count"], 33)
        self.assertTrue(callees_data["vcall_resolutions"][0]["candidates_truncated"])

        callees_txt = run_cli("callmap_sqlite.py", ["callees", "0x1000", "--db", str(trunc_db)])
        self.assertEqual(callees_txt.returncode, 0, msg=callees_txt.stderr)
        self.assertIn("(33 candidates omitted)", callees_txt.stdout)

    def test_ingest_rejects_missing_required_field_preserving_existing_db(self) -> None:
        before_bytes = self.db_path.read_bytes()

        incomplete = json.loads(json.dumps(self.bundle))
        del incomplete["functions"]
        bad_path = self.tmp_dir / "missing_functions.json"
        bad_path.write_text(json.dumps(incomplete), encoding="utf-8")

        res = run_cli("callmap_sqlite.py", ["ingest", str(bad_path), "--db", str(self.db_path)])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing required field 'functions'", res.stderr)
        self.assertEqual(self.db_path.read_bytes(), before_bytes)

    def test_ingest_rejects_inconsistent_summary_counts_preserving_existing_db(self) -> None:
        before_bytes = self.db_path.read_bytes()
        mutations = [
            ("empty_functions", lambda b: b.__setitem__("functions", [])),
            ("dropped_function", lambda b: b.__setitem__("functions", b["functions"][:-1])),
            ("empty_call_edges", lambda b: b.__setitem__("call_edges", [])),
            ("empty_vtables", lambda b: b.__setitem__("vtables", [])),
        ]
        for label, mutate in mutations:
            broken = json.loads(json.dumps(self.bundle))
            mutate(broken)
            bad_path = self.tmp_dir / f"{label}.json"
            bad_path.write_text(json.dumps(broken), encoding="utf-8")
            res = run_cli("callmap_sqlite.py", ["ingest", str(bad_path), "--db", str(self.db_path)])
            self.assertNotEqual(res.returncode, 0, msg=f"{label} unexpectedly succeeded")
            self.assertIn("inconsistent callmap.v1 bundle", res.stderr, msg=label)
            self.assertEqual(self.db_path.read_bytes(), before_bytes, msg=f"{label} corrupted existing DB")

        # Also verify missing or null summary counts (even paired with emptied lists) are rejected.
        for label, mutate in [
            (
                "deleted_function_count_and_empty",
                lambda b: (b.__setitem__("functions", []), b["graph_summary"].pop("function_count", None)),
            ),
            (
                "null_function_count_and_empty",
                lambda b: (b.__setitem__("functions", []), b["graph_summary"].__setitem__("function_count", None)),
            ),
            (
                "missing_call_edge_count",
                lambda b: (b.__setitem__("call_edges", []), b["graph_summary"].pop("call_edge_count", None)),
            ),
            (
                "null_indirect_call_count",
                lambda b: (b.__setitem__("indirect_calls", []), b["graph_summary"].__setitem__("indirect_call_count", None)),
            ),
            (
                "missing_class_count",
                lambda b: (b.__setitem__("classes", []), b["rtti_summary"].pop("class_count", None)),
            ),
            (
                "null_vtable_count",
                lambda b: (b.__setitem__("vtables", []), b["rtti_summary"].__setitem__("vtable_count", None)),
            ),
            (
                "missing_vcall_count",
                lambda b: (b.__setitem__("vcall_resolutions", []), b["rtti_summary"].pop("vcall_count", None)),
            ),
        ]:
            broken = json.loads(json.dumps(self.bundle))
            mutate(broken)
            bad_path = self.tmp_dir / f"{label}.json"
            bad_path.write_text(json.dumps(broken), encoding="utf-8")
            res = run_cli("callmap_sqlite.py", ["ingest", str(bad_path), "--db", str(self.db_path)])
            self.assertNotEqual(res.returncode, 0, msg=f"{label} unexpectedly succeeded")
            self.assertIn("missing required summary count", res.stderr, msg=label)
            self.assertEqual(self.db_path.read_bytes(), before_bytes, msg=f"{label} corrupted existing DB")

    def test_multi_root_hierarchy_and_pure_stub_exclusion_in_sqlite(self) -> None:
        bundle = json.loads(json.dumps(self.bundle))
        # Add a pure-virtual stub slot at slot_index=3 targeting a new function 0x1600 (`pure_trap_stub`)
        bundle["functions"].append(
            {
                "primary_rva": 0x1600,
                "name": "pure_trap_stub",
                "chunks": [{"start": 0x1600, "end": 0x1604}],
                "size_bytes": 4,
                "insn_count": 1,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 0,
                "stack_alloc_bytes": 0,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "strings": [],
            }
        )
        bundle["vtables"].append(
            {
                "class_name": "TrapClass",
                "mangled_class_name": ".?AVTrapClass@@",
                "vtable_rva": 0x2200,
                "col_rva": 0x21F0,
                "subobject_offset": 0,
                "cd_offset": 0,
                "is_primary": True,
                "base_subobject": None,
                "slots": [
                    {
                        "index": 3,
                        "byte_offset": 24,
                        "func_rva": 0x1600,
                        "is_pure_stub": True,
                        "adjustor_delta": None,
                        "resolved_target_rva": 0x1600,
                    }
                ],
            }
        )
        # 1. Multi-root truncated HierarchyNarrowed (`narrowed_class=None`, `narrowed_classes=["BaseA", "Derived"]`)
        bundle["vcall_resolutions"].append(
            {
                "caller_rva": 4096,
                "site_rva": 4130,
                "slot_offset": 24,
                "slot_index": 3,
                "base_reg": "rax",
                "is_tail": False,
                "confidence": "HierarchyNarrowed",
                "narrowed_class": None,
                "narrowed_classes": ["BaseA", "Derived"],
                "candidates": [],
                "total_candidate_count": 34,
                "candidates_truncated": True,
            }
        )
        # 2. Truncated SlotWide site at slot_index=3 (concrete slots exist, so pure_trap_stub must be excluded!)
        bundle["vcall_resolutions"].append(
            {
                "caller_rva": 4096,
                "site_rva": 4140,
                "slot_offset": 24,
                "slot_index": 3,
                "base_reg": "rax",
                "is_tail": False,
                "confidence": "SlotWide",
                "narrowed_class": None,
                "narrowed_classes": [],
                "candidates": [],
                "total_candidate_count": 35,
                "candidates_truncated": True,
            }
        )
        bundle["graph_summary"]["function_count"] = len(bundle["functions"])
        bundle["rtti_summary"]["vtable_count"] = len(bundle["vtables"])
        bundle["rtti_summary"]["vcall_count"] = len(bundle["vcall_resolutions"])

        test_path = self.tmp_dir / "multi_root_pure.json"
        test_db = self.tmp_dir / "multi_root_pure.sqlite3"
        test_path.write_text(json.dumps(bundle), encoding="utf-8")
        res = run_cli("callmap_sqlite.py", ["ingest", str(test_path), "--db", str(test_db), "--json"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)

        # Concrete target `LeafDerived::render` (5248) is matched by BOTH the multi-root HierarchyNarrowed
        # site (4130) and the SlotWide site (4140).
        callers_concrete = json.loads(
            run_cli(
                "callmap_sqlite.py",
                ["callers", "LeafDerived::render", "--db", str(test_db), "--json"],
            ).stdout
        )
        sites_concrete = {v["site_rva"] for v in callers_concrete["vcall_callers"]}
        self.assertIn(4130, sites_concrete)
        self.assertIn(4140, sites_concrete)

        # Excluded pure-virtual stub `pure_trap_stub` (0x1600) must NOT match either truncated site!
        callers_pure = json.loads(
            run_cli(
                "callmap_sqlite.py",
                ["callers", "pure_trap_stub", "--db", str(test_db), "--json"],
            ).stdout
        )
        self.assertEqual(callers_pure["vcall_callers"], [])

    def test_secondary_mi_vtable_excluded_by_narrowed_roots_in_sqlite(self) -> None:
        bundle = json.loads(json.dumps(self.bundle))
        # Give Derived explicit RTTIBaseClassArray PMD layout (BaseA at +0, BaseB at +16)
        # and add an unrelated slot 3 method on Derived's secondary BaseB vtable (+16).
        for cls in bundle["classes"]:
            if cls["demangled_name"] == "Derived":
                cls["bases"] = [
                    {
                        "mangled_name": ".?AVDerived@@",
                        "demangled_name": "Derived",
                        "type_descriptor_rva": 0x3080,
                        "num_contained_bases": 2,
                        "pmd": {"mdisp": 0, "pdisp": -1, "vdisp": 0},
                        "attributes": 0,
                        "hierarchy_rva": 0x3180,
                    },
                    {
                        "mangled_name": ".?AVBaseA@@",
                        "demangled_name": "BaseA",
                        "type_descriptor_rva": 0x3000,
                        "num_contained_bases": 0,
                        "pmd": {"mdisp": 0, "pdisp": -1, "vdisp": 0},
                        "attributes": 0,
                        "hierarchy_rva": 0x3100,
                    },
                    {
                        "mangled_name": ".?AVBaseB@@",
                        "demangled_name": "BaseB",
                        "type_descriptor_rva": 0x3040,
                        "num_contained_bases": 0,
                        "pmd": {"mdisp": 16, "pdisp": -1, "vdisp": 0},
                        "attributes": 0,
                        "hierarchy_rva": 0x3140,
                    },
                ]
        bundle["functions"].append(
            {
                "primary_rva": 0x1700,
                "name": "Derived::secondary_only_slot3",
                "chunks": [{"start": 0x1700, "end": 0x1720}],
                "size_bytes": 32,
                "insn_count": 6,
                "is_leaf_inferred": False,
                "is_thunk": False,
                "has_cold_chunks": False,
                "icf_group_id": None,
                "prolog_size": 4,
                "stack_alloc_bytes": 32,
                "has_ehandler": False,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "strings": [],
            }
        )
        for vt in bundle["vtables"]:
            if vt["vtable_rva"] == 8256:  # Derived secondary BaseB vtable at subobject_offset=16
                vt["slots"].append(
                    {
                        "index": 3,
                        "byte_offset": 24,
                        "func_rva": 0x1700,
                        "is_pure_stub": False,
                        "adjustor_delta": None,
                        "resolved_target_rva": 0x1700,
                    }
                )
        bundle["vcall_resolutions"].append(
            {
                "caller_rva": 4096,
                "site_rva": 4150,
                "slot_offset": 24,
                "slot_index": 3,
                "base_reg": "rax",
                "is_tail": False,
                "confidence": "HierarchyNarrowed",
                "narrowed_class": "BaseA",
                "narrowed_classes": ["BaseA"],
                "narrowed_roots": [{"class_name": "BaseA", "subobject_offset": 0}],
                "candidates": [],
                "total_candidate_count": 34,
                "candidates_truncated": True,
            }
        )
        bundle["graph_summary"]["function_count"] = len(bundle["functions"])
        bundle["rtti_summary"]["vcall_count"] = len(bundle["vcall_resolutions"])

        mi_path = self.tmp_dir / "mi_narrowed_roots.json"
        mi_db = self.tmp_dir / "mi_narrowed_roots.sqlite3"
        mi_path.write_text(json.dumps(bundle), encoding="utf-8")
        res = run_cli("callmap_sqlite.py", ["ingest", str(mi_path), "--db", str(mi_db), "--json"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)

        # Primary BaseA slot 3 (`Derived::render`) MUST match site 4150.
        callers_primary = json.loads(
            run_cli(
                "callmap_sqlite.py",
                ["callers", "Derived::render", "--db", str(mi_db), "--json"],
            ).stdout
        )
        self.assertIn(4150, {v["site_rva"] for v in callers_primary["vcall_callers"]})

        # Unrelated secondary BaseB slot 3 (`Derived::secondary_only_slot3`) MUST be excluded!
        callers_sec = json.loads(
            run_cli(
                "callmap_sqlite.py",
                ["callers", "Derived::secondary_only_slot3", "--db", str(mi_db), "--json"],
            ).stdout
        )
        self.assertEqual(callers_sec["vcall_callers"], [])

    def test_stats_json_and_text(self) -> None:
        res_json = run_cli("callmap_sqlite.py", ["stats", "--db", str(self.db_path), "--json"])
        self.assertEqual(res_json.returncode, 0, msg=res_json.stderr)
        data = json.loads(res_json.stdout)
        self.assertEqual(data["binary_name"], "fixture_v1.dll")
        self.assertEqual(data["eh_kinds"], {"CxxFrameHandler4": 1})
        self.assertEqual(data["hook_verdicts"], {"Caution": 1, "Safe": 1, "Unsafe": 1})
        self.assertIn("reloc", data["optional_sections"])

        res_txt = run_cli("callmap_sqlite.py", ["stats", "--db", str(self.db_path)])
        self.assertEqual(res_txt.returncode, 0, msg=res_txt.stderr)
        self.assertIn("fixture_v1.dll", res_txt.stdout)
        self.assertIn("CxxFrameHandler4=1", res_txt.stdout)

    def test_search_functions_classes_and_strings(self) -> None:
        # Search matching functions + classes
        res = run_cli("callmap_sqlite.py", ["search", "Derived", "--db", str(self.db_path), "--json"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        data = json.loads(res.stdout)
        fn_names = {f["display_name"] for f in data["functions"]}
        cls_names = {c["demangled_name"] for c in data["classes"]}
        self.assertIn("Derived::render", fn_names)
        self.assertIn("LeafDerived::render", fn_names)
        self.assertIn("Derived", cls_names)
        self.assertIn("LeafDerived", cls_names)

        # Search matching strings + limit
        res_str = run_cli(
            "callmap_sqlite.py",
            ["search", "CALLSCOPE_", "--db", str(self.db_path), "--limit", "2", "--json"],
        )
        self.assertEqual(res_str.returncode, 0, msg=res_str.stderr)
        sdata = json.loads(res_str.stdout)
        self.assertEqual(len(sdata["strings"]), 2)

        # Human output smoke test
        res_txt = run_cli("callmap_sqlite.py", ["search", "ANCHOR_ALPHA", "--db", str(self.db_path)])
        self.assertEqual(res_txt.returncode, 0, msg=res_txt.stderr)
        self.assertIn("CALLSCOPE_ANCHOR_ALPHA", res_txt.stdout)
        self.assertIn("leaf_gamma", res_txt.stdout)

    def test_callers_by_name_rva_va_and_vtable(self) -> None:
        # By symbol name: leaf_gamma called by mid_beta and hook_chained_cold
        res = run_cli("callmap_sqlite.py", ["callers", "leaf_gamma", "--db", str(self.db_path), "--json"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["target_rva"], 4560)
        caller_names = {c["caller_name"] for c in data["direct_callers"]}
        self.assertEqual(caller_names, {"mid_beta", "hook_chained_cold"})

        # By hex VA (0x140000000 + 4560 = 0x1400011d0)
        res_va = run_cli("callmap_sqlite.py", ["callers", "0x1400011d0", "--db", str(self.db_path), "--json"])
        self.assertEqual(res_va.returncode, 0, msg=res_va.stderr)
        self.assertEqual(json.loads(res_va.stdout)["target_rva"], 4560)

        # Virtual method callers: Derived::render appears in primary & secondary adjustor vtable slots
        res_vt = run_cli("callmap_sqlite.py", ["callers", "Derived::render", "--db", str(self.db_path), "--json"])
        self.assertEqual(res_vt.returncode, 0, msg=res_vt.stderr)
        vdata = json.loads(res_vt.stdout)
        self.assertEqual(len(vdata["vtable_slots"]), 2)
        deltas = {s["adjustor_delta"] for s in vdata["vtable_slots"]}
        self.assertEqual(deltas, {None, -16})

        # Vcall caller resolution: LeafDerived::render is targeted by ExactLocal vcall in dispatch_all
        res_vc = run_cli("callmap_sqlite.py", ["callers", "0x1480", "--db", str(self.db_path), "--json"])
        self.assertEqual(res_vc.returncode, 0, msg=res_vc.stderr)
        vcdata = json.loads(res_vc.stdout)
        self.assertEqual(len(vcdata["vcall_callers"]), 1)
        self.assertEqual(vcdata["vcall_callers"][0]["caller_name"], "dispatch_all")

        # Import target callers
        res_imp = run_cli(
            "callmap_sqlite.py",
            ["callers", "synthetic_host.dll!host_trace_sink", "--db", str(self.db_path), "--json"],
        )
        self.assertEqual(res_imp.returncode, 0, msg=res_imp.stderr)
        self.assertEqual(json.loads(res_imp.stdout)["direct_callers"][0]["caller_name"], "dispatch_all")

    def test_callees_depth_and_indirect_vcalls(self) -> None:
        # Depth 1 vs depth 2 on entry_alpha -> mid_beta -> leaf_gamma
        res1 = run_cli("callmap_sqlite.py", ["callees", "entry_alpha", "--db", str(self.db_path), "--json"])
        self.assertEqual(res1.returncode, 0, msg=res1.stderr)
        d1 = json.loads(res1.stdout)
        self.assertEqual({c["callee_name"] for c in d1["direct_callees"]}, {"mid_beta", "hook_chained_cold"})

        res2 = run_cli(
            "callmap_sqlite.py",
            ["callees", "entry_alpha", "--depth", "2", "--db", str(self.db_path), "--json"],
        )
        self.assertEqual(res2.returncode, 0, msg=res2.stderr)
        d2 = json.loads(res2.stdout)
        self.assertIn("leaf_gamma", {c["callee_name"] for c in d2["direct_callees"]})

        # Indirect calls & vcall resolutions inside dispatch_all
        res_disp = run_cli("callmap_sqlite.py", ["callees", "dispatch_all", "--db", str(self.db_path), "--json"])
        self.assertEqual(res_disp.returncode, 0, msg=res_disp.stderr)
        dd = json.loads(res_disp.stdout)
        self.assertEqual(len(dd["indirect_calls"]), 2)
        self.assertEqual(len(dd["vcall_resolutions"]), 1)
        self.assertEqual(dd["vcall_resolutions"][0]["narrowed_class"], "LeafDerived")

        # Human output smoke test
        res_txt = run_cli("callmap_sqlite.py", ["callees", "dispatch_all", "--db", str(self.db_path)])
        self.assertEqual(res_txt.returncode, 0, msg=res_txt.stderr)
        self.assertIn("synthetic_host.dll!host_trace_sink", res_txt.stdout)

    def test_class_hierarchy_and_vtable_slots(self) -> None:
        res = run_cli("callmap_sqlite.py", ["class", "Derived", "--db", str(self.db_path), "--json"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["match_count"], 2)
        by_name = {c["demangled_name"]: c for c in data["classes"]}
        derived = by_name["Derived"]
        self.assertTrue(derived["has_multiple_inheritance"])
        self.assertEqual(derived["direct_bases"], ["BaseA", "BaseB"])
        self.assertEqual(len(derived["vtables"]), 2)
        sec_vt = [v for v in derived["vtables"] if not v["is_primary"]][0]
        self.assertEqual(sec_vt["base_subobject"], "BaseB")
        self.assertEqual(sec_vt["slots"][0]["adjustor_delta"], -16)

        res_txt = run_cli("callmap_sqlite.py", ["class", "Derived", "--db", str(self.db_path)])
        self.assertEqual(res_txt.returncode, 0, msg=res_txt.stderr)
        self.assertIn("this-16", res_txt.stdout)
        self.assertIn("pure", res_txt.stdout)

    def test_hooks_verdict_filters(self) -> None:
        res_all = run_cli("callmap_sqlite.py", ["hooks", "--db", str(self.db_path), "--json"])
        self.assertEqual(res_all.returncode, 0, msg=res_all.stderr)
        self.assertEqual(json.loads(res_all.stdout)["count"], 3)

        for verdict, expected_name in (("Safe", "hook_clean_frame"), ("Caution", "hook_chained_cold"), ("Unsafe", "hook_short_leaf")):
            res = run_cli(
                "callmap_sqlite.py",
                ["hooks", "--verdict", verdict.lower(), "--db", str(self.db_path), "--json"],
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            d = json.loads(res.stdout)
            self.assertEqual(d["verdict_filter"], verdict)
            self.assertEqual(d["count"], 1)
            self.assertEqual(d["hook_audits"][0]["target_name"], expected_name)

        res_bad = run_cli("callmap_sqlite.py", ["hooks", "--verdict", "Bogus", "--db", str(self.db_path)])
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("invalid --verdict", res_bad.stderr)

    def test_sql_readonly_select_and_write_rejection(self) -> None:
        # Valid SELECT succeeds
        res = run_cli(
            "callmap_sqlite.py",
            [
                "sql",
                "SELECT display_name, size_bytes FROM functions WHERE has_cold_chunks = 1",
                "--db",
                str(self.db_path),
                "--json",
            ],
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        d = json.loads(res.stdout)
        self.assertEqual(d["row_count"], 1)
        self.assertEqual(d["rows"][0]["display_name"], "hook_chained_cold")

        # PRAGMA table_info(functions) must succeed under read-only authorizer.
        r_info = run_cli(
            "callmap_sqlite.py",
            ["sql", "PRAGMA table_info(functions)", "--db", str(self.db_path), "--json"],
        )
        self.assertEqual(r_info.returncode, 0, msg=r_info.stderr)
        info_cols = {row["name"] for row in json.loads(r_info.stdout)["rows"]}
        self.assertIn("primary_rva", info_cols)

        # Every mutating / DDL / ATTACH / PRAGMA-write statement MUST be rejected!
        forbidden_queries = [
            "DROP TABLE functions",
            "INSERT INTO meta(key, value) VALUES ('pwn', '1')",
            "DELETE FROM functions",
            "UPDATE functions SET name = 'oops'",
            "CREATE TABLE evil(x INT)",
            "CREATE TEMP TABLE temp_evil(x INT)",
            "ATTACH DATABASE ':memory:' AS mem",
            "PRAGMA query_only = OFF",
            "PRAGMA journal_mode = WAL",
        ]
        for stmt in forbidden_queries:
            r = run_cli("callmap_sqlite.py", ["sql", stmt, "--db", str(self.db_path)])
            self.assertNotEqual(r.returncode, 0, msg=f"Read-only SQL unexpectedly allowed: {stmt}")

        # Verify database remains completely intact after rejected writes
        res_verify = run_cli("callmap_sqlite.py", ["stats", "--db", str(self.db_path), "--json"])
        self.assertEqual(res_verify.returncode, 0)
        self.assertEqual(json.loads(res_verify.stdout)["counts"]["functions"], len(self.bundle["functions"]))

    def test_duplicate_demangled_class_names_in_sqlite(self) -> None:
        bundle = json.loads(json.dumps(self.bundle))
        bundle["classes"].extend(
            [
                {
                    "mangled_name": ".?AVSharedWidget@Alpha@@",
                    "demangled_name": "SharedWidget",
                    "type_descriptor_rva": 0x3400,
                    "hierarchy_rva": 0x3440,
                    "attributes": 0,
                    "bases": [],
                    "direct_bases": [],
                    "derived_classes": [],
                    "vtables": [{"vtable_rva": 0x2400}],
                    "ctors": [],
                    "dtors": [],
                },
                {
                    "mangled_name": ".?AVSharedWidget@Beta@@",
                    "demangled_name": "SharedWidget",
                    "type_descriptor_rva": 0x3500,
                    "hierarchy_rva": 0x3540,
                    "attributes": 0,
                    "bases": [],
                    "direct_bases": [],
                    "derived_classes": [],
                    "vtables": [{"vtable_rva": 0x2500}],
                    "ctors": [],
                    "dtors": [],
                },
            ]
        )
        bundle["vtables"].extend(
            [
                {
                    "class_name": "SharedWidget",
                    "mangled_class_name": ".?AVSharedWidget@Alpha@@",
                    "vtable_rva": 0x2400,
                    "col_rva": 0x23C0,
                    "subobject_offset": 0,
                    "cd_offset": 0,
                    "is_primary": True,
                    "base_subobject": None,
                    "slots": [],
                },
                {
                    "class_name": "SharedWidget",
                    "mangled_class_name": ".?AVSharedWidget@Beta@@",
                    "vtable_rva": 0x2500,
                    "col_rva": 0x24C0,
                    "subobject_offset": 0,
                    "cd_offset": 0,
                    "is_primary": True,
                    "base_subobject": None,
                    "slots": [],
                },
            ]
        )
        bundle["rtti_summary"]["class_count"] = len(bundle["classes"])
        bundle["rtti_summary"]["vtable_count"] = len(bundle["vtables"])
        dup_path = self.tmp_dir / "dup_classes.json"
        dup_db = self.tmp_dir / "dup_classes.sqlite3"
        dup_path.write_text(json.dumps(bundle), encoding="utf-8")

        ing = run_cli("callmap_sqlite.py", ["ingest", str(dup_path), "--db", str(dup_db), "--json"])
        self.assertEqual(ing.returncode, 0, msg=ing.stderr)
        cls_res = run_cli(
            "callmap_sqlite.py",
            ["class", ".?AVSharedWidget@Beta@@", "--db", str(dup_db), "--json"],
        )
        self.assertEqual(cls_res.returncode, 0, msg=cls_res.stderr)
        cls_data = json.loads(cls_res.stdout)
        self.assertEqual(cls_data["match_count"], 1)
        vt_rvas = {v["vtable_rva"] for v in cls_data["classes"][0]["vtables"]}
        self.assertEqual(vt_rvas, {0x2500})

        all_res = run_cli(
            "callmap_sqlite.py",
            ["class", "SharedWidget", "--db", str(dup_db), "--json"],
        )
        self.assertEqual(all_res.returncode, 0, msg=all_res.stderr)
        all_data = json.loads(all_res.stdout)
        self.assertEqual(all_data["match_count"], 2)
        by_mangled = {
            c["mangled_name"]: {v["vtable_rva"] for v in c["vtables"]}
            for c in all_data["classes"]
        }
        self.assertEqual(
            by_mangled,
            {
                ".?AVSharedWidget@Alpha@@": {0x2400},
                ".?AVSharedWidget@Beta@@": {0x2500},
            },
        )


class TestC2ScopeOdlBridge(unittest.TestCase):
    """Comprehensive tests for `c2scope_odl_bridge.py` converters and zero-leak enforcement."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = pathlib.Path(self._tmp.name)
        self.bundle_path = self.tmp_dir / "fixture_v1.callmap.json"
        self.bundle = build_sample_callmap_bundle()
        self.bundle_path.write_text(json.dumps(self.bundle, indent=2), encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_from_c2build_real_format_and_pdb_only(self) -> None:
        # Matches exact upstream NoahBPeterson/c2scope tools/c2builds/*.json structure
        c2build_data = {
            "version": "19.29.30159-x64",
            "c2_sha256": "61ee5bb3ce2a8ab74107f83b8fd73ab1e97053eaf11618128d3f9df2e3812062",
            "image_base": "10000000",
            "arch": "x64",
            "gen17": True,
            "partial": True,
            "note": "Public S_PUB32 entries verified against MSDL PDB.",
            "globals": {
                "_OpSchedInfoK8": "100e5c70",
                "_TupOpcodeName": "100e28b8",
            },
            "functions": {
                "@AddrModes@4": ["164170", 944, "pdb", "?AddrModes@@YIXPAUtagFUNC@@@Z"],
                "@Color@4": ["4a8722", 839, "pdb", "?Color@@YIXPAUtagFUNC@@@Z"],
                "ManualProbeFn": ["200100", 120, "contrib", ""],
                "PdbNameOnlyFn": ["200200", 80, "pdb-name", ""],
            },
        }
        in_path = self.tmp_dir / "19.29.30159-x64.json"
        in_path.write_text(json.dumps(c2build_data, indent=2), encoding="utf-8")

        # 1. With --pdb-only: ONLY source == "pdb" entries exported
        out_pdb = self.tmp_dir / "c2_pdb_symbols.json"
        res = run_cli(
            "c2scope_odl_bridge.py",
            ["from-c2build", str(in_path), "--out", str(out_pdb), "--pdb-only", "--json"],
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        summary = json.loads(res.stdout)
        self.assertEqual(summary["exported_count"], 2)
        self.assertEqual(summary["skipped_count"], 2)

        overlay = json.loads(out_pdb.read_text(encoding="utf-8"))
        self.assertEqual(overlay, {"0x164170": "@AddrModes@4", "0x4a8722": "@Color@4"})
        # Must NOT pollute overlay map with build metadata keys!
        self.assertNotIn("version", overlay)
        self.assertNotIn("c2_sha256", overlay)
        self.assertNotIn("image_base", overlay)

        # Provenance preserved separately in sidecar file
        prov_path = pathlib.Path(summary["provenance_out"])
        self.assertTrue(prov_path.exists())
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
        self.assertEqual(prov["schema"], bridge.SYMBOL_PROVENANCE_SCHEMA_V1)
        self.assertEqual(prov["version"], "19.29.30159-x64")
        self.assertEqual(prov["c2_sha256"], c2build_data["c2_sha256"])
        self.assertEqual(prov["source_tag_counts"], {"contrib": 1, "pdb": 2, "pdb-name": 1})
        self.assertEqual(prov["decorated_aliases"]["0x164170"], "?AddrModes@@YIXPAUtagFUNC@@@Z")

        # 2. Without --pdb-only and with --include-globals (VA -> RVA normalization)
        out_all = self.tmp_dir / "c2_all_symbols.json"
        res_all = run_cli(
            "c2scope_odl_bridge.py",
            ["from-c2build", str(in_path), "--out", str(out_all), "--include-globals", "--json"],
        )
        self.assertEqual(res_all.returncode, 0, msg=res_all.stderr)
        overlay_all = json.loads(out_all.read_text(encoding="utf-8"))
        self.assertEqual(len(overlay_all), 6)
        self.assertEqual(overlay_all["0xe5c70"], "_OpSchedInfoK8")
        self.assertEqual(overlay_all["0x200100"], "ManualProbeFn")

    def test_from_odl_pdb_real_format_and_path_redaction(self) -> None:
        # Matches exact upstream chaosen3/open-decomp-library odl/pdb_reader.py JSON output
        odl_pdb_data = {
            "path": r"C:\Users\alice\private\build\game.pdb",
            "machine": 0x8664,
            "arch": "x64",
            "default_toolchain": "x64/msvc-19.29",
            "has_ipi": True,
            "image_base": 0x140000000,
            "sections": [{"name": ".text", "rva": 0x1000, "size": 0x5000}],
            "functions": [
                {
                    "va": 0x1400011D0,
                    "size": 48,
                    "raw_name": "leaf_gamma",
                    "unit": "alpha.obj",
                    "section": ".text",
                    "is_global": True,
                    "kept_by": "",
                    "toolchain": "x64/msvc-19.29",
                    "decorated_hint": "?leaf_gamma@@YAHH@Z",
                },
                {
                    "va": 0x140001250,
                    "size": 44,
                    "raw_name": "entry_alpha",
                    "unit": "alpha.obj",
                    "section": ".text",
                    "is_global": True,
                    "kept_by": "",
                    "toolchain": "x64/msvc-19.29",
                },
            ],
            "globals": [
                {
                    "va": 0x140005000,
                    "raw_name": "g_state_singleton",
                    "section": ".data",
                    "unit": "alpha.obj",
                }
            ],
            "units": [{"unit": "alpha.obj", "function_count": 2, "toolchain": "x64/msvc-19.29"}],
            "types": [],
        }
        in_path = self.tmp_dir / "odl_pdb_export.json"
        in_path.write_text(json.dumps(odl_pdb_data, indent=2), encoding="utf-8")

        out_path = self.tmp_dir / "odl_symbols.json"
        res = run_cli(
            "c2scope_odl_bridge.py",
            ["from-odl-pdb", str(in_path), "--out", str(out_path), "--include-globals", "--json"],
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        summary = json.loads(res.stdout)
        self.assertEqual(summary["exported_count"], 3)
        self.assertEqual(summary["globals_exported"], 1)

        overlay = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(
            overlay,
            {
                "0x11d0": "leaf_gamma",
                "0x1250": "entry_alpha",
                "0x5000": "g_state_singleton",
            },
        )

        # Provenance strips local user directory path to basename only
        prov = json.loads(pathlib.Path(summary["provenance_out"]).read_text(encoding="utf-8"))
        self.assertEqual(prov["pdb_basename"], "game.pdb")
        self.assertNotIn("alice", json.dumps(prov))
        self.assertEqual(prov["default_toolchain"], "x64/msvc-19.29")
        self.assertEqual(prov["decorated_hints"]["0x11d0"], "?leaf_gamma@@YAHH@Z")

    def _assert_strictly_zero_leak(self, text: str) -> None:
        leaks = bridge.check_clean_room_leaks(text)
        self.assertEqual(leaks, [], msg=f"Unexpected clean-room leaks detected: {leaks}\nText:\n{text}")
        # Extra explicit checks: zero `0x` hex literals, zero raw bundle signature bytes
        self.assertNotIn("0x", text.lower(), msg=f"Found raw hex literal in zero-leak output:\n{text}")
        self.assertNotIn("48 89 5C 24", text, msg=f"Found raw byte signature in output:\n{text}")
        self.assertNotIn("53 56 57 48", text, msg=f"Found raw byte signature in output:\n{text}")
        self.assertNotIn("5368709120", text, msg=f"Found raw image_base integer in output:\n{text}")

    def test_suggest_tools_chained_eh_1929_zero_leak(self) -> None:
        # Both JSON and human output on hook_chained_cold (cold chunks + FH4 + non-standard ABI)
        res_json = run_cli(
            "c2scope_odl_bridge.py",
            [
                "suggest-tools",
                str(self.bundle_path),
                "--func",
                "hook_chained_cold",
                "--toolchain",
                "x64/msvc-19.29",
                "--json",
            ],
        )
        self.assertEqual(res_json.returncode, 0, msg=res_json.stderr)
        self._assert_strictly_zero_leak(res_json.stdout)

        data = json.loads(res_json.stdout)
        self.assertTrue(data["zero_leak_verified"])
        self.assertEqual(data["toolchain"]["c2_build"], "19.29")
        self.assertEqual(data["toolchain"]["isa"], "x64-msvc")

        tools = {c["tool"] for c in data["c2scope_commands"]}
        for expected in (
            "neartriage.py",
            "xdata.py",
            "ehinfo64.py",
            "calleesum.py",
            "inlinefind.py",
            "ncolsim.py",
            "ncolsim.py il-need",
        ):
            self.assertIn(expected, tools)

        # Verify ODL payload uses valid verified vocabulary IDs
        odl = data["odl_query"]
        self.assertEqual(odl["tool"], "find_fix")
        self.assertEqual(odl["toolchain"], "x64/msvc-19.29")
        self.assertEqual(odl["isa"], "x64-msvc")
        self.assertIn("eh-frame", odl["symptoms"])
        self.assertIn("branch-layout", odl["symptoms"])
        self.assertIn("register-swap", odl["symptoms"])
        self.assertIn("inlining", odl["symptoms"])

        # Human output is also strictly zero-leak
        res_txt = run_cli(
            "c2scope_odl_bridge.py",
            [
                "suggest-tools",
                str(self.bundle_path),
                "--func",
                "hook_chained_cold",
                "--toolchain",
                "x64/msvc-19.29",
            ],
        )
        self.assertEqual(res_txt.returncode, 0, msg=res_txt.stderr)
        self._assert_strictly_zero_leak(res_txt.stdout)
        self.assertIn("Clean-Room Audit: PASS", res_txt.stdout)

    def test_suggest_tools_1916_and_1700_toolchains(self) -> None:
        res_1916 = run_cli(
            "c2scope_odl_bridge.py",
            [
                "suggest-tools",
                str(self.bundle_path),
                "--func",
                "entry_alpha",
                "--toolchain",
                "x64/msvc-19.16",
                "--json",
            ],
        )
        self.assertEqual(res_1916.returncode, 0, msg=res_1916.stderr)
        self._assert_strictly_zero_leak(res_1916.stdout)
        d1916 = json.loads(res_1916.stdout)
        self.assertEqual(d1916["toolchain"]["c2_build"], "19.16")
        cmds_1916 = [c["command"] for c in d1916["c2scope_commands"]]
        self.assertTrue(any("ncolsim.py ilbench" in c and "--c2 19.16" in c for c in cmds_1916))
        self.assertTrue(any("ncolsim.py il-need" in c and "--c2 19.16" in c for c in cmds_1916))

        # 17.00 emits native `ncolsim.py why` (not il-need)
        res_1700 = run_cli(
            "c2scope_odl_bridge.py",
            [
                "suggest-tools",
                str(self.bundle_path),
                "--func",
                "entry_alpha",
                "--toolchain",
                "x64/msvc-17.00",
                "--json",
            ],
        )
        self.assertEqual(res_1700.returncode, 0, msg=res_1700.stderr)
        self._assert_strictly_zero_leak(res_1700.stdout)
        d1700 = json.loads(res_1700.stdout)
        cmds_1700 = [c["command"] for c in d1700["c2scope_commands"]]
        self.assertTrue(any("ncolsim.py why" in c for c in cmds_1700))
        self.assertFalse(any("il-need" in c for c in cmds_1700))

    def test_suggest_tools_unnamed_and_adversarial_names_zero_leak(self) -> None:
        # Query unnamed function by raw hex RVA `0x2200` -> output must NOT contain `0x2200` or `sub_2200`!
        res_unnamed = run_cli(
            "c2scope_odl_bridge.py",
            ["suggest-tools", str(self.bundle_path), "--func", "0x2200", "--json"],
        )
        self.assertEqual(res_unnamed.returncode, 0, msg=res_unnamed.stderr)
        self._assert_strictly_zero_leak(res_unnamed.stdout)
        d_un = json.loads(res_unnamed.stdout)
        self.assertEqual(d_un["diagnostic_summary"]["symbolic_name"], "[unnamed_function]")
        self.assertNotIn("2200", res_unnamed.stdout)

        # Query adversarial function name containing leak tokens -> sanitized cleanly!
        res_adv = run_cli(
            "c2scope_odl_bridge.py",
            ["suggest-tools", str(self.bundle_path), "--func", "0x2300", "--json"],
        )
        self.assertEqual(res_adv.returncode, 0, msg=res_adv.stderr)
        self._assert_strictly_zero_leak(res_adv.stdout)
        self.assertNotIn("deadbeef", res_adv.stdout.lower())
        self.assertNotIn("ghidra", res_adv.stdout.lower())

        # Virtual method lookup includes symbolic vtable slot without raw RVAs
        res_virt = run_cli(
            "c2scope_odl_bridge.py",
            ["suggest-tools", str(self.bundle_path), "--func", "Derived::render", "--json"],
        )
        self.assertEqual(res_virt.returncode, 0, msg=res_virt.stderr)
        self._assert_strictly_zero_leak(res_virt.stdout)
        d_virt = json.loads(res_virt.stdout)
        self.assertEqual(len(d_virt["diagnostic_summary"]["vtable_slots"]), 2)
        self.assertIn("vtable-store", d_virt["odl_query"]["patterns"])

    def test_leak_auditor_catches_all_forbidden_patterns(self) -> None:
        bad_samples = [
            "Crash at TargetApp.exe+0x1234AB",
            "Target offset is 0x140001230",
            "Inspect RVA: 14001230",
            "140001250",
            "0000000140001250",
            "180004560",
            "7ff612345678",
            "MyHook140001250",
            "MyFunc140001250",
            "MyHook140001250Bar",
            "MyHook_2345678",
            "MyHook2345678",
            "MyHook0x1250",
            "RenderPatch_123456",
            "hook_12a0",
            "Call into sub_14001230",
            "Symbol sub_abc1 failed",
            "Ghidra fn FUN_140001250",
            "Ghidra data DAT_140002000",
            "Ghidra label LAB_140001250",
            "Ghidra thunk THUNK_FUN_140001250",
            "Ghidra type undefined8",
            "Hook label hook_140001250",
            "Hook label MyHook_0x1250",
            "Custom label MySym_140001250",
            "Custom suffix Custom_1a2b3c",
            "Custom trailing hex Custom_12345a",
            "Prologue: mov rax, [rsp+0x20]",
            "Operand: qword ptr [rcx+18h]",
            "Pattern: 48 89 5C 24 ? 48 83 EC 20",
            "Check Ghidra decompiler output",
            "Open in IDA64 disassembler",
            r"Path: C:\Users\alice\repo\file.pdb",
            "Token: " + "ghp_" + "A" * 26 + "123456",
        ]
        for sample in bad_samples:
            hits = bridge.check_clean_room_leaks(sample)
            self.assertTrue(hits, msg=f"Leak auditor failed to catch: {sample!r}")

        for leaky_name in (
            "140001250",
            "MyHook140001250",
            "MyHook_2345678",
            "FUN_140001250",
            "DAT_140002000",
            "hook_140001250",
            "MyHook_0x1250",
            "MyHook0x1250",
        ):
            self.assertEqual(bridge.sanitize_symbolic_name(leaky_name), "[redacted]")

        for clean_name in (
            "hook_clean_frame",
            "hook_2024",
            "detour_facade",
            "Quest_00012345",
            "Nova_00012345",
            "Dispatch_00012345",
            "Derived::render",
            "Foo<Bar>",
            "build_20261226",
            "10x20",
        ):
            self.assertEqual(bridge.sanitize_symbolic_name(clean_name), clean_name)

    def test_audit_obj_leaves_and_unknown_msvc_build(self) -> None:
        nested = {"outer": [{"inner": "check mov %rax, %rsp and 140001250h"}]}
        hits = bridge._audit_obj_leaves(nested)
        self.assertTrue(hits, msg="expected _audit_obj_leaves to catch nested leak")

        tc_bundle = json.loads(json.dumps(self.bundle))
        tc_bundle["toolchain"] = "custom-compiler-99"
        tc_bundle["functions"][0]["eh_kind"] = "UnknownCustomEh"
        tc_bundle_path = self.tmp_dir / "unknown_tc.callmap.json"
        tc_bundle_path.write_text(json.dumps(tc_bundle), encoding="utf-8")
        res = run_cli(
            "c2scope_odl_bridge.py",
            [
                "suggest-tools",
                str(tc_bundle_path),
                "--func",
                "Derived::render",
                "--toolchain",
                "x64/msvc-19.38",
                "--json",
            ],
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["toolchain"]["c2_build"], "unknown")
        self.assertIn(
            "<C2_BUILD>",
            json.dumps(data["c2scope_commands"]),
            msg=f"expected <C2_BUILD> placeholder in {data['c2scope_commands']}",
        )
        self._assert_strictly_zero_leak(res.stdout)


class TestStreamingIngest(unittest.TestCase):
    """Streaming (chunked) ingest: boundary splits, key order, failure atomicity."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp_dir = pathlib.Path(self._tmpdir.name)

    def _write_bundle(self, bundle: dict[str, Any], name: str = "bundle.json", **dumps_kw: Any) -> pathlib.Path:
        path = self.tmp_dir / name
        path.write_text(json.dumps(bundle, **dumps_kw), encoding="utf-8")
        return path

    def test_stream_reader_tokens_split_across_chunks(self) -> None:
        text = (
            '{"n": 123456789, "neg": -1.5e+10, "t": true, "f": false, "z": null,'
            ' "s": "caf\\u00e9 \\"q\\" \\\\ tab\\t snow \\u2603 raw: caf\u00e9 \u2603",'
            ' "arr": [1, 22, 333], "obj": {"k": "v"}}'
        )
        expected = json.loads(text)
        for chunk_size in (1, 2, 3, 5, 7, 64):
            path = self.tmp_dir / f"reader_{chunk_size}.json"
            path.write_bytes(text.encode("utf-8"))
            with path.open("rb") as fh:
                reader = cm_sql._JsonStreamReader(fh, chunk_size=chunk_size)
                self.assertEqual(reader.parse_value(), expected, msg=f"chunk_size={chunk_size}")
                reader.expect_eof()

    def test_stream_reader_truncated_raises(self) -> None:
        path = self.tmp_dir / "trunc.json"
        path.write_text('{"a": 12', encoding="utf-8")
        with path.open("rb") as fh:
            reader = cm_sql._JsonStreamReader(fh, chunk_size=3)
            with self.assertRaises(json.JSONDecodeError):
                reader.parse_value()

    def test_ingest_tiny_chunks_reordered_keys_unicode_and_escapes(self) -> None:
        bundle = build_sample_callmap_bundle()
        tricky = 'café \u2603 "quoted" \\ tab\tend'
        bundle["functions"][0]["strings"] = [tricky]
        reordered = dict(reversed(list(bundle.items())))
        path = self._write_bundle(reordered, indent=3, ensure_ascii=False)
        db_path = self.tmp_dir / "tiny.sqlite3"
        old_chunk = cm_sql._STREAM_CHUNK_SIZE
        cm_sql._STREAM_CHUNK_SIZE = 7
        try:
            out = cm_sql.ingest_bundle(path, db_path)
        finally:
            cm_sql._STREAM_CHUNK_SIZE = old_chunk
        self.assertEqual(out["counts"]["functions"], len(bundle["functions"]))
        self.assertEqual(out["counts"]["strings"], len(bundle["functions"][0]["strings"]) + 3)
        conn = sqlite3.connect(str(db_path))
        try:
            row = conn.execute("SELECT value FROM strings WHERE func_rva = 4560").fetchone()
        finally:
            conn.close()
        self.assertEqual(row[0], tricky)

    def test_ingest_missing_optional_sections(self) -> None:
        bundle = build_sample_callmap_bundle()
        for key in ("symbols", "hook_audits", "reloc", "hook_portfolio", "unwind", "merged_trace", "addrlib_validation", "contract_report"):
            bundle.pop(key, None)
        path = self._write_bundle(bundle)
        db_path = self.tmp_dir / "minimal.sqlite3"
        out = cm_sql.ingest_bundle(path, db_path)
        self.assertEqual(out["counts"]["symbols"], 0)
        self.assertEqual(out["counts"]["hook_audits"], 0)
        self.assertEqual(out["counts"]["functions"], len(bundle["functions"]))

    def test_ingest_truncated_file_preserves_existing_db(self) -> None:
        bundle = build_sample_callmap_bundle()
        good_path = self._write_bundle(bundle, "good.json")
        db_path = self.tmp_dir / "keep.sqlite3"
        cm_sql.ingest_bundle(good_path, db_path)
        before = db_path.read_bytes()

        trunc_path = self.tmp_dir / "truncated.json"
        raw = good_path.read_bytes()
        trunc_path.write_bytes(raw[: len(raw) // 2])
        with self.assertRaises((json.JSONDecodeError, ValueError)):
            cm_sql.ingest_bundle(trunc_path, db_path)
        self.assertEqual(db_path.read_bytes(), before)
        self.assertEqual(list(self.tmp_dir.glob(f".{db_path.name}.*.tmp")), [])

    def test_ingest_vtable_fallback_from_classes_both_key_orders(self) -> None:
        full_vtables = build_sample_callmap_bundle()["vtables"]
        for label, reverse in (("canonical", False), ("reversed", True)):
            bundle = build_sample_callmap_bundle()
            bundle["vtables"] = []
            bundle["rtti_summary"]["vtable_count"] = 0
            for cls in bundle["classes"]:
                cls["vtables"] = [vt for vt in full_vtables if vt["class_name"] == cls["demangled_name"]]
            if reverse:
                bundle = dict(reversed(list(bundle.items())))
            path = self._write_bundle(bundle, f"fallback_{label}.json")
            db_path = self.tmp_dir / f"fallback_{label}.sqlite3"
            out = cm_sql.ingest_bundle(path, db_path)
            self.assertEqual(out["counts"]["vtables"], 3, msg=label)
            self.assertEqual(out["counts"]["vtable_slots"], 4, msg=label)

    def _parse_counting_decodes(self, text: str, chunk_size: int) -> tuple[Any, int]:
        class CountingDecoder:
            def __init__(self) -> None:
                self.inner = json.JSONDecoder()
                self.count = 0

            def raw_decode(self, doc: str, idx: int = 0) -> Any:
                self.count += 1
                return self.inner.raw_decode(doc, idx)

        path = self.tmp_dir / f"counting_{chunk_size}_{len(text)}.json"
        path.write_text(text, encoding="utf-8")
        counter = CountingDecoder()
        with path.open("rb") as fh:
            reader = cm_sql._JsonStreamReader(fh, chunk_size=chunk_size)
            reader._decoder = counter
            value = reader.parse_value()
        return value, counter.count

    def test_large_value_decode_attempts_grow_logarithmically(self) -> None:
        # Work must be bounded: attempts grow with log(size), not linearly,
        # when one value spans many tiny chunks (no wall-clock involved).
        counts = []
        for n in (20000, 160000):
            text = '{"items": [' + ",".join(str(i) for i in range(n)) + "]}"
            value, count = self._parse_counting_decodes(text, chunk_size=32)
            self.assertEqual(value["items"][-1], n - 1)
            self.assertEqual(len(value["items"]), n)
            counts.append(count)
        self.assertLess(counts[0], 60)
        self.assertLessEqual(counts[1], counts[0] + 6)

    def test_early_syntax_error_in_long_input_fails_in_few_attempts(self) -> None:
        text = '{"a": @' + "1" * 300000 + "}"
        path = self.tmp_dir / "early_error.json"
        path.write_text(text, encoding="utf-8")

        class CountingDecoder:
            def __init__(self) -> None:
                self.inner = json.JSONDecoder()
                self.count = 0

            def raw_decode(self, doc: str, idx: int = 0) -> Any:
                self.count += 1
                return self.inner.raw_decode(doc, idx)

        counter = CountingDecoder()
        with path.open("rb") as fh:
            reader = cm_sql._JsonStreamReader(fh, chunk_size=32)
            reader._decoder = counter
            with self.assertRaises(json.JSONDecodeError):
                reader.parse_value()
        self.assertLessEqual(counter.count, 40)

    def test_ingest_rejects_duplicate_top_level_key_preserving_db(self) -> None:
        good_path = self._write_bundle(build_sample_callmap_bundle(), "dup_good.json")
        db_path = self.tmp_dir / "dup_keep.sqlite3"
        cm_sql.ingest_bundle(good_path, db_path)
        before = db_path.read_bytes()

        raw = good_path.read_text(encoding="utf-8")
        dup_path = self.tmp_dir / "dup_key.json"
        dup_path.write_text('{"schema": "callmap.v1", ' + raw[1:], encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            cm_sql.ingest_bundle(dup_path, db_path)
        self.assertIn("duplicate top-level key", str(ctx.exception))
        self.assertEqual(db_path.read_bytes(), before)
        self.assertEqual(list(self.tmp_dir.glob(f".{db_path.name}.*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
