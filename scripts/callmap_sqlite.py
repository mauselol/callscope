#!/usr/bin/env python3
"""Indexed SQLite cache and query CLI for `callscope` `callmap.v1` JSON bundles.

100% Python 3.12 standard library (zero external dependencies).

Ingests a `callmap.v1` bundle produced by `callscope export --bundle <out.json>`
into a normalized, B-tree-indexed local SQLite database for instant repeat queries
on large Win64 PE32+ binaries.

Tables created:
  - meta
  - symbols
  - functions
  - call_edges
  - indirect_calls
  - classes
  - vtables
  - vtable_slots
  - vcall_resolutions
  - hook_audits
  - strings

Subcommands:
  ingest <bundle.json> --db <callmap.sqlite3> [--json]
  stats --db <db> [--json]
  search <query> --db <db> [--limit N] [--json]
  callers <rva_or_name> --db <db> [--json]
  callees <rva_or_name> --db <db> [--depth N] [--json]
  class <pattern> --db <db> [--json]
  hooks [--verdict Safe|Caution|Unsafe|NotApplicable] --db <db> [--json]
  sql "<SELECT ...>" --db <db> [--json]
"""

from __future__ import annotations

import argparse
import codecs
import collections
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
from typing import Any

CALLMAP_SCHEMA_V1 = "callmap.v1"
SQLITE_CACHE_SCHEMA_V1 = "callmap.sqlite.v1"

CHD_MULTINH = 0x1
CHD_VIRTINH = 0x2

VALID_VERDICTS: dict[str, str] = {
    "safe": "Safe",
    "caution": "Caution",
    "unsafe": "Unsafe",
    "notapplicable": "NotApplicable",
    "not_applicable": "NotApplicable",
}

SCHEMA_DDL = """
DROP TABLE IF EXISTS strings;
DROP TABLE IF EXISTS hook_audits;
DROP TABLE IF EXISTS vcall_resolutions;
DROP TABLE IF EXISTS vtable_slots;
DROP TABLE IF EXISTS vtables;
DROP TABLE IF EXISTS classes;
DROP TABLE IF EXISTS indirect_calls;
DROP TABLE IF EXISTS call_edges;
DROP TABLE IF EXISTS functions;
DROP TABLE IF EXISTS symbols;
DROP TABLE IF EXISTS meta;

CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE symbols (
    rva INTEGER PRIMARY KEY,
    name TEXT NOT NULL
);

CREATE TABLE functions (
    primary_rva INTEGER PRIMARY KEY,
    name TEXT,
    display_name TEXT NOT NULL,
    primary_end INTEGER NOT NULL,
    chunk_count INTEGER NOT NULL,
    chunks_json TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    insn_count INTEGER NOT NULL,
    is_leaf_inferred INTEGER NOT NULL,
    is_thunk INTEGER NOT NULL,
    has_cold_chunks INTEGER NOT NULL,
    icf_group_id INTEGER,
    prolog_size INTEGER NOT NULL,
    stack_alloc_bytes INTEGER NOT NULL,
    has_ehandler INTEGER NOT NULL,
    eh_kind TEXT NOT NULL,
    callers_count INTEGER NOT NULL,
    callees_count INTEGER NOT NULL
);

CREATE TABLE call_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_rva INTEGER NOT NULL,
    site_rva INTEGER NOT NULL,
    raw_target_rva INTEGER NOT NULL,
    callee_rva INTEGER NOT NULL,
    kind TEXT NOT NULL,
    via_thunk INTEGER NOT NULL,
    import_iat_rva INTEGER,
    import_dll TEXT,
    import_name TEXT,
    import_ordinal INTEGER,
    import_display TEXT
);

CREATE TABLE indirect_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_rva INTEGER NOT NULL,
    site_rva INTEGER NOT NULL,
    kind TEXT NOT NULL,
    base_reg TEXT,
    slot_offset INTEGER,
    rip_target INTEGER,
    is_tail INTEGER NOT NULL
);

CREATE TABLE classes (
    demangled_name TEXT NOT NULL,
    mangled_name TEXT PRIMARY KEY,
    type_descriptor_rva INTEGER NOT NULL,
    hierarchy_rva INTEGER NOT NULL,
    attributes INTEGER NOT NULL,
    has_multiple_inheritance INTEGER NOT NULL,
    has_virtual_inheritance INTEGER NOT NULL,
    direct_bases_json TEXT NOT NULL,
    derived_classes_json TEXT NOT NULL,
    bases_json TEXT NOT NULL,
    ctors_json TEXT NOT NULL,
    dtors_json TEXT NOT NULL,
    vtable_count INTEGER NOT NULL
);

CREATE TABLE vtables (
    vtable_rva INTEGER PRIMARY KEY,
    class_name TEXT NOT NULL,
    mangled_class_name TEXT NOT NULL,
    col_rva INTEGER NOT NULL,
    subobject_offset INTEGER NOT NULL,
    cd_offset INTEGER NOT NULL,
    is_primary INTEGER NOT NULL,
    base_subobject TEXT,
    slot_count INTEGER NOT NULL
);

CREATE TABLE vtable_slots (
    vtable_rva INTEGER NOT NULL,
    slot_index INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    func_rva INTEGER NOT NULL,
    is_pure_stub INTEGER NOT NULL,
    adjustor_delta INTEGER,
    resolved_target_rva INTEGER NOT NULL,
    class_name TEXT NOT NULL,
    subobject_offset INTEGER NOT NULL,
    is_primary INTEGER NOT NULL,
    base_subobject TEXT,
    PRIMARY KEY (vtable_rva, slot_index)
);

CREATE TABLE vcall_resolutions (
    site_rva INTEGER PRIMARY KEY,
    caller_rva INTEGER NOT NULL,
    slot_offset INTEGER NOT NULL,
    slot_index INTEGER NOT NULL,
    base_reg TEXT,
    is_tail INTEGER NOT NULL,
    confidence TEXT NOT NULL,
    narrowed_class TEXT,
    narrowed_classes_json TEXT NOT NULL DEFAULT '[]',
    narrowed_roots_json TEXT NOT NULL DEFAULT '[]',
    candidate_count INTEGER NOT NULL,
    candidates_truncated INTEGER NOT NULL DEFAULT 0,
    candidates_json TEXT NOT NULL
);

CREATE TABLE hook_audits (
    target_rva INTEGER PRIMARY KEY,
    target_va INTEGER NOT NULL,
    func_primary_rva INTEGER,
    is_mid_function INTEGER NOT NULL,
    overall_verdict TEXT NOT NULL,
    recommended_strategy TEXT,
    export_names_json TEXT NOT NULL,
    signature_pattern TEXT,
    signature_is_unique INTEGER,
    signature_match_count INTEGER,
    detour_5b_verdict TEXT,
    detour_14b_verdict TEXT,
    reloc_5b_count INTEGER NOT NULL,
    reloc_14b_count INTEGER NOT NULL,
    branch_hazard_5b_count INTEGER NOT NULL,
    branch_hazard_14b_count INTEGER NOT NULL,
    splits_prolog INTEGER NOT NULL,
    has_non_standard_abi INTEGER NOT NULL,
    report_json TEXT NOT NULL
);

CREATE TABLE strings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    func_rva INTEGER NOT NULL,
    value TEXT NOT NULL,
    value_lower TEXT NOT NULL
);
"""

INDEX_DDL = """
CREATE INDEX idx_symbols_name ON symbols(name COLLATE NOCASE);
CREATE INDEX idx_functions_name ON functions(name COLLATE NOCASE);
CREATE INDEX idx_functions_display_name ON functions(display_name COLLATE NOCASE);
CREATE INDEX idx_functions_icf ON functions(icf_group_id);
CREATE INDEX idx_functions_eh ON functions(eh_kind);
CREATE INDEX idx_call_edges_caller ON call_edges(caller_rva);
CREATE INDEX idx_call_edges_callee ON call_edges(callee_rva);
CREATE INDEX idx_call_edges_raw_target ON call_edges(raw_target_rva);
CREATE INDEX idx_call_edges_site ON call_edges(site_rva);
CREATE INDEX idx_call_edges_import ON call_edges(import_display COLLATE NOCASE);
CREATE INDEX idx_indirect_calls_caller ON indirect_calls(caller_rva);
CREATE INDEX idx_indirect_calls_slot ON indirect_calls(slot_offset);
CREATE INDEX idx_classes_demangled ON classes(demangled_name COLLATE NOCASE);
CREATE INDEX idx_vtables_class ON vtables(class_name COLLATE NOCASE);
CREATE INDEX idx_vtable_slots_func ON vtable_slots(func_rva);
CREATE INDEX idx_vtable_slots_target ON vtable_slots(resolved_target_rva);
CREATE INDEX idx_vtable_slots_class_idx ON vtable_slots(class_name COLLATE NOCASE, slot_index);
CREATE INDEX idx_vcall_caller ON vcall_resolutions(caller_rva);
CREATE INDEX idx_vcall_slot ON vcall_resolutions(slot_offset);
CREATE INDEX idx_vcall_narrowed ON vcall_resolutions(narrowed_class COLLATE NOCASE);
CREATE INDEX idx_hook_audits_verdict ON hook_audits(overall_verdict);
CREATE INDEX idx_hook_audits_func ON hook_audits(func_primary_rva);
CREATE INDEX idx_strings_func ON strings(func_rva);
CREATE INDEX idx_strings_value_lower ON strings(value_lower);
"""

_READONLY_ALLOWED_ACTIONS = frozenset({
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
    sqlite3.SQLITE_RECURSIVE,
})


def _fmt_rva(rva: int) -> str:
    return f"0x{rva:x}"


def _parse_int_key(raw: Any) -> int:
    if isinstance(raw, int):
        return raw
    s = str(raw).strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    return int(s, 10)


def _format_import_display(imp: dict[str, Any] | None) -> str | None:
    if not imp:
        return None
    dll = str(imp.get("dll", ""))
    name = imp.get("name")
    ordinal = imp.get("ordinal")
    if name:
        return f"{dll}!{name}"
    if ordinal is not None:
        return f"{dll}!#{ordinal}"
    return f"{dll}!?"


def _sqlite_ro_uri(db_path: pathlib.Path) -> str:
    return f"{db_path.resolve().as_uri()}?mode=ro"


def _readonly_authorizer(
    action: int,
    arg1: str | None,
    arg2: str | None,
    dbname: str | None,
    source: str | None,
) -> int:
    if action in _READONLY_ALLOWED_ACTIONS:
        return sqlite3.SQLITE_OK
    # Allow read-only inspection pragmas (`table_info(t)` passes `t` in `arg2`).
    if action == sqlite3.SQLITE_PRAGMA and arg1:
        pragma = arg1.lower()
        if pragma in {"table_info", "table_xinfo", "index_list", "index_info"}:
            return sqlite3.SQLITE_OK
        if arg2 is None and pragma in {"table_list", "database_list", "query_only"}:
            return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def open_readonly(db_path: pathlib.Path, *, enforce_authorizer: bool = False) -> sqlite3.Connection:
    if not db_path.exists():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    conn = sqlite3.connect(_sqlite_ro_uri(db_path), uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON")
    if enforce_authorizer:
        conn.set_authorizer(_readonly_authorizer)
    return conn


def _get_meta(conn: sqlite3.Connection) -> dict[str, str]:
    rows = conn.execute("SELECT key, value FROM meta").fetchall()
    return {str(r["key"]): str(r["value"]) for r in rows}


def _display_name_for_rva(conn: sqlite3.Connection, rva: int) -> str:
    row = conn.execute(
        "SELECT display_name FROM functions WHERE primary_rva = ?",
        (rva,),
    ).fetchone()
    if row is not None:
        return str(row["display_name"])
    row = conn.execute("SELECT name FROM symbols WHERE rva = ?", (rva,)).fetchone()
    if row is not None:
        return str(row["name"])
    row = conn.execute(
        "SELECT import_display FROM call_edges WHERE callee_rva = ? AND import_display IS NOT NULL LIMIT 1",
        (rva,),
    ).fetchone()
    if row is not None:
        return str(row["import_display"])
    row = conn.execute(
        "SELECT class_name, base_subobject FROM vtables WHERE vtable_rva = ?",
        (rva,),
    ).fetchone()
    if row is not None:
        if row["base_subobject"]:
            return f"{row['class_name']}::`vftable'{{for `{row['base_subobject']}`}}"
        return f"{row['class_name']}::`vftable'"
    row = conn.execute(
        "SELECT class_name, base_subobject, slot_index FROM vtable_slots "
        "WHERE resolved_target_rva = ? OR func_rva = ? ORDER BY is_primary DESC, slot_index ASC LIMIT 1",
        (rva, rva),
    ).fetchone()
    if row is not None:
        if row["base_subobject"]:
            return f"{row['class_name']}[{row['base_subobject']}]::slot_{row['slot_index']}"
        return f"{row['class_name']}::slot_{row['slot_index']}"
    return f"sub_{rva:x}"


def resolve_target(conn: sqlite3.Connection, spec: str) -> tuple[int, str]:
    """Resolve a hex RVA, hex VA, decimal RVA, `sub_<hex>`, symbol name, or import label."""
    raw = spec.strip()
    if not raw:
        raise ValueError("target specification cannot be empty")

    meta = _get_meta(conn)
    image_base = int(meta.get("image_base", "0"))

    def _normalize_numeric(val: int) -> int:
        if image_base > 0 and val >= image_base:
            rva = val - image_base
        else:
            rva = val
        if rva < 0 or rva > 0xFFFFFFFF:
            raise ValueError(f"address 0x{val:x} out of 32-bit RVA range (image_base=0x{image_base:x})")
        return rva

    # 1. Explicit hex 0x... or sub_<hex>
    low = raw.lower()
    if low.startswith("0x"):
        rva = _normalize_numeric(int(low[2:], 16))
        return rva, _display_name_for_rva(conn, rva)
    if low.startswith("sub_") and len(low) > 4 and all(c in "0123456789abcdef" for c in low[4:]):
        rva = _normalize_numeric(int(low[4:], 16))
        return rva, _display_name_for_rva(conn, rva)

    # 2. Exact case-sensitive match in functions.name, functions.display_name, symbols.name, or import_display
    row = conn.execute(
        "SELECT primary_rva, display_name FROM functions WHERE name = ? OR display_name = ? LIMIT 1",
        (raw, raw),
    ).fetchone()
    if row is not None:
        return int(row["primary_rva"]), str(row["display_name"])

    row = conn.execute("SELECT rva, name FROM symbols WHERE name = ? LIMIT 1", (raw,)).fetchone()
    if row is not None:
        return int(row["rva"]), str(row["name"])

    row = conn.execute(
        "SELECT callee_rva, import_display FROM call_edges WHERE import_display = ? LIMIT 1",
        (raw,),
    ).fetchone()
    if row is not None:
        return int(row["callee_rva"]), str(row["import_display"])

    # 3. Exact case-insensitive match
    row = conn.execute(
        "SELECT primary_rva, display_name FROM functions "
        "WHERE name = ? COLLATE NOCASE OR display_name = ? COLLATE NOCASE LIMIT 1",
        (raw, raw),
    ).fetchone()
    if row is not None:
        return int(row["primary_rva"]), str(row["display_name"])

    row = conn.execute(
        "SELECT rva, name FROM symbols WHERE name = ? COLLATE NOCASE LIMIT 1",
        (raw,),
    ).fetchone()
    if row is not None:
        return int(row["rva"]), str(row["name"])

    row = conn.execute(
        "SELECT callee_rva, import_display FROM call_edges WHERE import_display = ? COLLATE NOCASE LIMIT 1",
        (raw,),
    ).fetchone()
    if row is not None:
        return int(row["callee_rva"]), str(row["import_display"])

    # 4. Bare hex or decimal number (e.g., "11d0" or "4560")
    if all(c in "0123456789abcdefABCDEF" for c in raw):
        if any(c in "abcdefABCDEF" for c in raw):
            rva = _normalize_numeric(int(raw, 16))
            return rva, _display_name_for_rva(conn, rva)
        dec_val = _normalize_numeric(int(raw, 10))
        # Prefer decimal if it matches a known function/symbol/import; otherwise check hex
        known_dec = conn.execute(
            "SELECT 1 FROM functions WHERE primary_rva = ? UNION SELECT 1 FROM symbols WHERE rva = ? LIMIT 1",
            (dec_val, dec_val),
        ).fetchone()
        if known_dec is not None:
            return dec_val, _display_name_for_rva(conn, dec_val)
        hex_val = _normalize_numeric(int(raw, 16))
        known_hex = conn.execute(
            "SELECT 1 FROM functions WHERE primary_rva = ? UNION SELECT 1 FROM symbols WHERE rva = ? LIMIT 1",
            (hex_val, hex_val),
        ).fetchone()
        if known_hex is not None:
            return hex_val, _display_name_for_rva(conn, hex_val)
        return dec_val, _display_name_for_rva(conn, dec_val)

    # 5. Unambiguous case-insensitive substring fallback across functions & symbols
    like_pat = f"%{raw}%"
    matches = conn.execute(
        "SELECT primary_rva AS rva, display_name AS label FROM functions "
        "WHERE name LIKE ? COLLATE NOCASE OR display_name LIKE ? COLLATE NOCASE "
        "UNION "
        "SELECT rva, name AS label FROM symbols WHERE name LIKE ? COLLATE NOCASE "
        "ORDER BY rva LIMIT 10",
        (like_pat, like_pat, like_pat),
    ).fetchall()
    unique_by_rva: dict[int, str] = {}
    for m in matches:
        unique_by_rva.setdefault(int(m["rva"]), str(m["label"]))
    if len(unique_by_rva) == 1:
        rva, label = next(iter(unique_by_rva.items()))
        return rva, label
    if len(unique_by_rva) > 1:
        choices = ", ".join(f"{lbl} ({_fmt_rva(r)})" for r, lbl in list(unique_by_rva.items())[:5])
        raise ValueError(f"ambiguous target {spec!r}; candidates: {choices}")

    raise ValueError(f"target not found in database: {spec!r}")


_STREAM_CHUNK_SIZE = 65536
_BATCH_SIZE = 1000
_OPTIONAL_META_KEYS = (
    "reloc",
    "hook_portfolio",
    "unwind",
    "merged_trace",
    "addrlib_validation",
    "contract_report",
)


class _JsonStreamReader:
    """One-value-at-a-time JSON reader over a bounded text buffer.

    A single value (one array element, one summary object) is
    materialised via `json.JSONDecoder.raw_decode`; only top-level
    arrays/objects are streamed element-by-element, so peak memory is
    one element plus one read chunk instead of the whole bundle.
    """

    def __init__(self, fh: Any, chunk_size: int = _STREAM_CHUNK_SIZE) -> None:
        self._fh = fh
        self._chunk_size = max(1, int(chunk_size))
        self._decoder = json.JSONDecoder()
        self._utf8 = codecs.getincrementaldecoder("utf-8")()
        self._buf = ""
        self._parts: list[str] = []
        self._pos = 0
        self._eof = False

    def _fill(self, size: int | None = None) -> bool:
        """Read up to `size` bytes into pending fragments (joined once)."""
        if self._eof:
            return False
        remaining = self._chunk_size if size is None else max(1, int(size))
        got = False
        while remaining > 0:
            data = self._fh.read(remaining)
            if not data:
                break
            self._parts.append(self._utf8.decode(data))
            got = True
            remaining -= len(data)
        if got:
            return True
        tail = self._utf8.decode(b"", final=True)
        if tail:
            self._parts.append(tail)
        self._eof = True
        return False

    def _materialize(self) -> None:
        if self._parts:
            self._buf = self._buf[self._pos :] + "".join(self._parts)
            self._pos = 0
            self._parts = []
        elif self._pos:
            self._buf = self._buf[self._pos :]
            self._pos = 0

    def _error(self, msg: str) -> json.JSONDecodeError:
        return json.JSONDecodeError(msg, self._buf, self._pos)

    def peek(self) -> str | None:
        """Next non-whitespace char (whitespace consumed), or None at EOF."""
        while True:
            while self._pos < len(self._buf):
                c = self._buf[self._pos]
                if c not in " \t\n\r":
                    return c
                self._pos += 1
            if self._parts:
                self._materialize()
                continue
            if self._eof:
                return None
            self._fill()

    def expect(self, char: str) -> None:
        if self.peek() != char:
            raise self._error(f"Expecting {char!r} delimiter")
        self._pos += 1

    def consume_if(self, char: str) -> bool:
        if self.peek() == char:
            self._pos += 1
            return True
        return False

    def parse_value(self) -> Any:
        self.peek()
        if self._pos >= _STREAM_CHUNK_SIZE:
            self._materialize()
        # Read size doubles after each incomplete attempt (reset per value),
        # so re-decode attempts and buffer joins form a geometric series:
        # total work stays linear in the size of this one value, and an early
        # syntax error reaches EOF in O(log n) attempts instead of O(n).
        want = self._chunk_size
        while True:
            if self._pos >= len(self._buf) and not self._parts:
                if self._eof:
                    # Raises the proper JSONDecodeError for truncated input.
                    self._decoder.raw_decode(self._buf, self._pos)
                self._fill(want)
                want *= 2
                continue
            if self._parts:
                self._materialize()
            try:
                obj, end = self._decoder.raw_decode(self._buf, self._pos)
            except json.JSONDecodeError:
                if self._eof:
                    raise
                self._fill(want)
                want *= 2
                continue
            if end == len(self._buf) and not self._parts and not self._eof and self._buf[end - 1] not in '"]}':
                # A number/true/false/null ending exactly at the buffer end
                # may continue in the next chunk; re-read with lookahead.
                self._fill(want)
                want *= 2
                continue
            self._pos = end
            return obj

    def parse_key(self) -> str:
        if self.peek() != '"':
            raise self._error("Expecting property name enclosed in double quotes")
        val = self.parse_value()
        return str(val)

    def sep_or_end(self, end_char: str) -> bool:
        """After an element: consume ',' (return False) or `end_char` (True)."""
        c = self.peek()
        if c == ",":
            self._pos += 1
            return False
        if c == end_char:
            self._pos += 1
            return True
        raise self._error(f"Expecting ',' or {end_char!r} delimiter")

    def skip_value(self) -> None:
        c = self.peek()
        if c == "[":
            self._pos += 1
            if self.consume_if("]"):
                return
            while True:
                self.skip_value()
                if self.sep_or_end("]"):
                    return
        elif c == "{":
            self._pos += 1
            if self.consume_if("}"):
                return
            while True:
                self.parse_key()
                self.expect(":")
                self.skip_value()
                if self.sep_or_end("}"):
                    return
        else:
            self.parse_value()

    def expect_eof(self) -> None:
        if self.peek() is not None:
            raise self._error("Extra data")


def ingest_bundle(bundle_path: pathlib.Path, db_path: pathlib.Path) -> dict[str, Any]:
    """Ingest a `callmap.v1` JSON bundle into a freshly indexed SQLite database.

    Streams the bundle element-by-element (see `_JsonStreamReader`) and inserts
    in bounded batches, so peak memory is one top-level element plus one batch
    rather than the whole file as text + objects + per-section row lists.
    Everything is written to a temp database first and atomically replaced
    only after the whole bundle (including summary counts) validates, so a
    malformed/truncated bundle never leaves a half-written database.
    """
    # Open first: a missing bundle must fail before touching the destination.
    fh = bundle_path.open("rb")
    tmp_path: pathlib.Path | None = None
    conn: sqlite3.Connection | None = None
    spill_vtables: Any = None
    spill_hooks: Any = None
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{db_path.name}.",
            suffix=".tmp",
            dir=str(db_path.parent),
        )
        os.close(fd)
        tmp_path = pathlib.Path(tmp_name)
        conn = sqlite3.connect(str(tmp_path))
        reader = _JsonStreamReader(fh, _STREAM_CHUNK_SIZE)

        counters: dict[str, int] = {
            "symbols": 0, "functions": 0, "call_edges": 0, "indirect_calls": 0,
            "classes": 0, "vtables": 0, "vtable_slots": 0, "vcall_resolutions": 0,
            "hook_audits": 0, "strings": 0,
        }
        seen: set[str] = set()
        state: dict[str, bool] = {
            "vtables_nonempty": False, "classes_seen": False, "fallback_pending": False,
        }
        top_vtable_count = 0
        schema_val: Any = None
        binary_name: str | None = None
        image_base_val: int | None = None
        pe_summary_json: str | None = None
        graph_summary_json: str | None = None
        rtti_summary_json: str | None = None
        graph_summary_obj: dict[str, Any] = {}
        rtti_summary_obj: dict[str, Any] = {}
        optional_json: dict[str, str] = {}

        def _flush(sql: str, rows: list[tuple[Any, ...]]) -> None:
            if rows:
                conn.executemany(sql, rows)  # type: ignore[union-attr]
                rows.clear()

        def _begin_array(field: str, *, allow_null: bool = False) -> bool:
            """Consume '['; return True if the array is empty (']' consumed)."""
            if reader.peek() == "[":
                reader.expect("[")
                return reader.consume_if("]")
            val = reader.parse_value()
            if val is None and allow_null:
                return True
            raise ValueError(f"invalid callmap.v1 bundle: field '{field}' must be a list")

        def _begin_object(field: str) -> bool:
            """Consume '{'; return True if empty. `null` also counts (symbols)."""
            if reader.peek() == "{":
                reader.expect("{")
                return reader.consume_if("}")
            val = reader.parse_value()
            if val is None:
                return True
            raise ValueError(f"invalid callmap.v1 bundle: field '{field}' must be an object")

        def _insert_vtable(vt: dict[str, Any], vt_rows: list[tuple[Any, ...]], slot_rows: list[tuple[Any, ...]]) -> None:
            vtable_rva = int(vt["vtable_rva"])
            class_name = str(vt["class_name"])
            suboff = int(vt.get("subobject_offset", 0))
            is_primary = 1 if vt.get("is_primary", suboff == 0) else 0
            base_subobject = str(vt["base_subobject"]) if vt.get("base_subobject") is not None else None
            slots = vt.get("slots") or []
            vt_rows.append((
                vtable_rva, class_name, str(vt.get("mangled_class_name", "")),
                int(vt.get("col_rva", 0)), suboff, int(vt.get("cd_offset", 0)),
                is_primary, base_subobject, len(slots),
            ))
            counters["vtables"] += 1
            for sl in slots:
                slot_rows.append((
                    vtable_rva, int(sl["index"]),
                    int(sl.get("byte_offset", int(sl["index"]) * 8)),
                    int(sl["func_rva"]), 1 if sl.get("is_pure_stub") else 0,
                    int(sl["adjustor_delta"]) if sl.get("adjustor_delta") is not None else None,
                    int(sl.get("resolved_target_rva", sl["func_rva"])),
                    class_name, suboff, is_primary, base_subobject,
                ))
                counters["vtable_slots"] += 1

        _FUNC_SQL = """
            INSERT INTO functions(
                primary_rva, name, display_name, primary_end, chunk_count, chunks_json,
                size_bytes, insn_count, is_leaf_inferred, is_thunk, has_cold_chunks,
                icf_group_id, prolog_size, stack_alloc_bytes, has_ehandler, eh_kind,
                callers_count, callees_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        _EDGE_SQL = """
            INSERT INTO call_edges(
                caller_rva, site_rva, raw_target_rva, callee_rva, kind, via_thunk,
                import_iat_rva, import_dll, import_name, import_ordinal, import_display
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        _IND_SQL = """
            INSERT INTO indirect_calls(
                caller_rva, site_rva, kind, base_reg, slot_offset, rip_target, is_tail
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """
        _CLASS_SQL = """
            INSERT OR REPLACE INTO classes(
                demangled_name, mangled_name, type_descriptor_rva, hierarchy_rva,
                attributes, has_multiple_inheritance, has_virtual_inheritance,
                direct_bases_json, derived_classes_json, bases_json,
                ctors_json, dtors_json, vtable_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        _VCALL_SQL = """
            INSERT OR REPLACE INTO vcall_resolutions(
                site_rva, caller_rva, slot_offset, slot_index, base_reg,
                is_tail, confidence, narrowed_class, narrowed_classes_json,
                narrowed_roots_json, candidate_count, candidates_truncated, candidates_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        _VT_SQL = """
            INSERT OR REPLACE INTO vtables(
                vtable_rva, class_name, mangled_class_name, col_rva,
                subobject_offset, cd_offset, is_primary, base_subobject, slot_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        _SLOT_SQL = """
            INSERT OR REPLACE INTO vtable_slots(
                vtable_rva, slot_index, byte_offset, func_rva, is_pure_stub,
                adjustor_delta, resolved_target_rva, class_name,
                subobject_offset, is_primary, base_subobject
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        def _replay_fallback_vtables() -> None:
            # Top-level vtables was empty: fall back to classes[*].vtables,
            # spilled to disk while streaming classes (the spill file is
            # only replayed when needed, discarded otherwise).
            nonlocal spill_vtables
            if spill_vtables is None:
                return
            vt_rows: list[tuple[Any, ...]] = []
            slot_rows: list[tuple[Any, ...]] = []
            spill_vtables.flush()
            spill_vtables.seek(0)
            for line in spill_vtables:
                if line.strip():
                    _insert_vtable(json.loads(line), vt_rows, slot_rows)
                    if len(slot_rows) >= _BATCH_SIZE:
                        _flush(_VT_SQL, vt_rows)
                        _flush(_SLOT_SQL, slot_rows)
            _flush(_VT_SQL, vt_rows)
            _flush(_SLOT_SQL, slot_rows)

        _HOOK_SQL = """
            INSERT OR REPLACE INTO hook_audits(
                target_rva, target_va, func_primary_rva, is_mid_function,
                overall_verdict, recommended_strategy, export_names_json,
                signature_pattern, signature_is_unique, signature_match_count,
                detour_5b_verdict, detour_14b_verdict,
                reloc_5b_count, reloc_14b_count,
                branch_hazard_5b_count, branch_hazard_14b_count,
                splits_prolog, has_non_standard_abi, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        def _insert_hook(ha: dict[str, Any], hook_rows: list[tuple[Any, ...]]) -> None:
            d5 = ha.get("detour_5b")
            d14 = ha.get("detour_14b")
            sig = ha.get("signature")
            splits_prolog = bool(
                (d5 and (d5.get("unwind") or {}).get("splits_prolog"))
                or (d14 and (d14.get("unwind") or {}).get("splits_prolog"))
            )
            non_std_abi = bool(
                (d5 and (d5.get("liveness") or {}).get("has_non_standard_abi"))
                or (d14 and (d14.get("liveness") or {}).get("has_non_standard_abi"))
            )
            if "target_va" in ha:
                target_va = int(ha["target_va"])
            else:
                target_va = int(image_base_val or 0) + int(ha["target_rva"])
            hook_rows.append((
                int(ha["target_rva"]), target_va,
                int(ha["func_primary_rva"]) if ha.get("func_primary_rva") is not None else None,
                1 if ha.get("is_mid_function") else 0,
                str(ha.get("overall_verdict", "NotApplicable")),
                str(ha["recommended_strategy"]) if ha.get("recommended_strategy") is not None else None,
                json.dumps(ha.get("export_names") or [], separators=(",", ":")),
                str(sig["pattern"]) if sig and sig.get("pattern") is not None else None,
                (1 if sig.get("is_unique") else 0) if sig is not None else None,
                int(sig["match_count"]) if sig and sig.get("match_count") is not None else None,
                str(d5["verdict"]) if d5 and d5.get("verdict") is not None else None,
                str(d14["verdict"]) if d14 and d14.get("verdict") is not None else None,
                len(d5.get("reloc_patches") or []) if d5 else 0,
                len(d14.get("reloc_patches") or []) if d14 else 0,
                len(d5.get("branch_hazards") or []) if d5 else 0,
                len(d14.get("branch_hazards") or []) if d14 else 0,
                1 if splits_prolog else 0,
                1 if non_std_abi else 0,
                json.dumps(ha, separators=(",", ":")),
            ))
            counters["hook_audits"] += 1

        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("PRAGMA journal_mode = MEMORY")
        conn.executescript(SCHEMA_DDL)

        with conn:
            if reader.peek() != "{":
                if reader.peek() is None:
                    reader.parse_value()  # truncated/empty: raises JSONDecodeError
                raise ValueError("bundle JSON root must be an object")
            reader.expect("{")
            if not reader.consume_if("}"):
                while True:
                    key = reader.parse_key()
                    reader.expect(":")
                    if key in seen:
                        raise ValueError(f"duplicate top-level key in callmap.v1 bundle: {key!r}")
                    seen.add(key)

                    if key == "schema":
                        schema_val = reader.parse_value()
                    elif key == "binary_name":
                        val = reader.parse_value()
                        if not isinstance(val, str):
                            raise ValueError("invalid callmap.v1 bundle: field 'binary_name' must be a str")
                        binary_name = val
                    elif key == "pe_summary":
                        val = reader.parse_value()
                        if not isinstance(val, dict):
                            raise ValueError("invalid callmap.v1 bundle: field 'pe_summary' must be a dict")
                        pe_summary_json = json.dumps(val or {}, sort_keys=True)
                    elif key == "image_base":
                        val = reader.parse_value()
                        if not isinstance(val, int) or isinstance(val, bool):
                            raise ValueError("invalid callmap.v1 bundle: field 'image_base' must be an integer")
                        image_base_val = int(val)
                    elif key == "graph_summary":
                        val = reader.parse_value()
                        if not isinstance(val, dict):
                            raise ValueError("invalid callmap.v1 bundle: field 'graph_summary' must be a dict")
                        graph_summary_obj = val
                        graph_summary_json = json.dumps(val or {}, sort_keys=True)
                    elif key == "rtti_summary":
                        val = reader.parse_value()
                        if not isinstance(val, dict):
                            raise ValueError("invalid callmap.v1 bundle: field 'rtti_summary' must be a dict")
                        rtti_summary_obj = val
                        rtti_summary_json = json.dumps(val or {}, sort_keys=True)
                    elif key in _OPTIONAL_META_KEYS:
                        val = reader.parse_value()
                        if val is not None:
                            optional_json[key] = json.dumps(val, sort_keys=True)
                    elif key == "symbols":
                        sym_rows: list[tuple[Any, ...]] = []
                        if not _begin_object("symbols"):
                            while True:
                                sym_key = reader.parse_key()
                                reader.expect(":")
                                sym_val = reader.parse_value()
                                if sym_val is not None:
                                    sym_rows.append((_parse_int_key(sym_key), str(sym_val)))
                                    counters["symbols"] += 1
                                    if len(sym_rows) >= _BATCH_SIZE:
                                        _flush("INSERT OR REPLACE INTO symbols(rva, name) VALUES (?, ?)", sym_rows)
                                if reader.sep_or_end("}"):
                                    break
                        _flush("INSERT OR REPLACE INTO symbols(rva, name) VALUES (?, ?)", sym_rows)
                    elif key == "functions":
                        func_rows: list[tuple[Any, ...]] = []
                        string_rows: list[tuple[int, str, str]] = []
                        if not _begin_array("functions"):
                            while True:
                                fn = reader.parse_value()
                                primary_rva = int(fn["primary_rva"])
                                name = fn.get("name")
                                chunks = fn.get("chunks") or []
                                func_rows.append((
                                    primary_rva,
                                    str(name) if name is not None else None,
                                    str(name) if name else f"sub_{primary_rva:x}",
                                    int(chunks[0]["end"]) if chunks else primary_rva,
                                    len(chunks),
                                    json.dumps(chunks, separators=(",", ":")),
                                    int(fn.get("size_bytes", 0)), int(fn.get("insn_count", 0)),
                                    1 if fn.get("is_leaf_inferred") else 0,
                                    1 if fn.get("is_thunk") else 0,
                                    1 if fn.get("has_cold_chunks") else 0,
                                    int(fn["icf_group_id"]) if fn.get("icf_group_id") is not None else None,
                                    int(fn.get("prolog_size", 0)),
                                    int(fn.get("stack_alloc_bytes", 0)),
                                    1 if fn.get("has_ehandler") else 0,
                                    str(fn.get("eh_kind", "None")),
                                    int(fn.get("callers_count", 0)), int(fn.get("callees_count", 0)),
                                ))
                                counters["functions"] += 1
                                for s_val in fn.get("strings") or []:
                                    s_str = str(s_val)
                                    string_rows.append((primary_rva, s_str, s_str.lower()))
                                    counters["strings"] += 1
                                if len(func_rows) >= _BATCH_SIZE:
                                    _flush(_FUNC_SQL, func_rows)
                                if len(string_rows) >= _BATCH_SIZE:
                                    _flush("INSERT INTO strings(func_rva, value, value_lower) VALUES (?, ?, ?)", string_rows)
                                if reader.sep_or_end("]"):
                                    break
                        _flush(_FUNC_SQL, func_rows)
                        _flush("INSERT INTO strings(func_rva, value, value_lower) VALUES (?, ?, ?)", string_rows)
                    elif key == "call_edges":
                        edge_rows: list[tuple[Any, ...]] = []
                        if not _begin_array("call_edges"):
                            while True:
                                edge = reader.parse_value()
                                imp = edge.get("import")
                                edge_rows.append((
                                    int(edge["caller_rva"]), int(edge["site_rva"]),
                                    int(edge.get("raw_target_rva", edge["callee_rva"])),
                                    int(edge["callee_rva"]), str(edge.get("kind", "DirectCall")),
                                    1 if edge.get("via_thunk") else 0,
                                    int(imp["iat_rva"]) if imp and imp.get("iat_rva") is not None else None,
                                    str(imp["dll"]) if imp and imp.get("dll") is not None else None,
                                    str(imp["name"]) if imp and imp.get("name") is not None else None,
                                    int(imp["ordinal"]) if imp and imp.get("ordinal") is not None else None,
                                    _format_import_display(imp),
                                ))
                                counters["call_edges"] += 1
                                if len(edge_rows) >= _BATCH_SIZE:
                                    _flush(_EDGE_SQL, edge_rows)
                                if reader.sep_or_end("]"):
                                    break
                        _flush(_EDGE_SQL, edge_rows)
                    elif key == "indirect_calls":
                        ind_rows: list[tuple[Any, ...]] = []
                        if not _begin_array("indirect_calls"):
                            while True:
                                ic = reader.parse_value()
                                ind_rows.append((
                                    int(ic["caller_rva"]), int(ic["site_rva"]),
                                    str(ic.get("kind", "OtherMem")),
                                    str(ic["base_reg"]) if ic.get("base_reg") is not None else None,
                                    int(ic["slot_offset"]) if ic.get("slot_offset") is not None else None,
                                    int(ic["rip_target"]) if ic.get("rip_target") is not None else None,
                                    1 if ic.get("is_tail") else 0,
                                ))
                                counters["indirect_calls"] += 1
                                if len(ind_rows) >= _BATCH_SIZE:
                                    _flush(_IND_SQL, ind_rows)
                                if reader.sep_or_end("]"):
                                    break
                        _flush(_IND_SQL, ind_rows)
                    elif key == "classes":
                        state["classes_seen"] = True
                        spill_needed = not state["vtables_nonempty"]
                        class_rows: list[tuple[Any, ...]] = []
                        if not _begin_array("classes"):
                            while True:
                                cls = reader.parse_value()
                                attrs = int(cls.get("attributes", 0))
                                class_rows.append((
                                    str(cls["demangled_name"]), str(cls.get("mangled_name", "")),
                                    int(cls.get("type_descriptor_rva", 0)), int(cls.get("hierarchy_rva", 0)),
                                    attrs, 1 if (attrs & CHD_MULTINH) else 0,
                                    1 if (attrs & CHD_VIRTINH) else 0,
                                    json.dumps(cls.get("direct_bases") or [], separators=(",", ":")),
                                    json.dumps(cls.get("derived_classes") or [], separators=(",", ":")),
                                    json.dumps(cls.get("bases") or [], separators=(",", ":")),
                                    json.dumps(cls.get("ctors") or [], separators=(",", ":")),
                                    json.dumps(cls.get("dtors") or [], separators=(",", ":")),
                                    len(cls.get("vtables") or []),
                                ))
                                counters["classes"] += 1
                                if spill_needed and cls.get("vtables"):
                                    if spill_vtables is None:
                                        spill_vtables = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
                                    for vt_item in cls.get("vtables") or []:
                                        spill_vtables.write(json.dumps(vt_item) + "\n")
                                if len(class_rows) >= _BATCH_SIZE:
                                    _flush(_CLASS_SQL, class_rows)
                                if reader.sep_or_end("]"):
                                    break
                        _flush(_CLASS_SQL, class_rows)
                        # Fallback replay is deferred until after count validation
                        # below, matching the old validate-then-convert order.
                    elif key == "vtables":
                        vt_rows: list[tuple[Any, ...]] = []
                        slot_rows: list[tuple[Any, ...]] = []
                        if _begin_array("vtables"):
                            state["fallback_pending"] = True
                        else:
                            state["vtables_nonempty"] = True
                            while True:
                                vt = reader.parse_value()
                                top_vtable_count += 1
                                _insert_vtable(vt, vt_rows, slot_rows)
                                if len(slot_rows) >= _BATCH_SIZE:
                                    _flush(_VT_SQL, vt_rows)
                                    _flush(_SLOT_SQL, slot_rows)
                                if reader.sep_or_end("]"):
                                    break
                            _flush(_VT_SQL, vt_rows)
                            _flush(_SLOT_SQL, slot_rows)
                    elif key == "vcall_resolutions":
                        vcall_rows: list[tuple[Any, ...]] = []
                        if not _begin_array("vcall_resolutions"):
                            while True:
                                vc = reader.parse_value()
                                cands = vc.get("candidates") or []
                                raw_roots_in = vc.get("narrowed_classes") or []
                                if not raw_roots_in and vc.get("narrowed_class") is not None:
                                    raw_roots = [str(vc["narrowed_class"])]
                                else:
                                    raw_roots = [str(r) for r in raw_roots_in]
                                raw_scopes_in = vc.get("narrowed_roots") or []
                                if raw_scopes_in:
                                    raw_scopes = [{
                                        "class_name": str(s["class_name"]),
                                        "subobject_offset": (
                                            int(s["subobject_offset"])
                                            if s.get("subobject_offset") is not None else None
                                        ),
                                    } for s in raw_scopes_in]
                                else:
                                    raw_scopes = [
                                        {"class_name": name, "subobject_offset": None}
                                        for name in raw_roots
                                    ]
                                vcall_rows.append((
                                    int(vc["site_rva"]), int(vc["caller_rva"]),
                                    int(vc.get("slot_offset", 0)), int(vc.get("slot_index", 0)),
                                    str(vc["base_reg"]) if vc.get("base_reg") is not None else None,
                                    1 if vc.get("is_tail") else 0,
                                    str(vc.get("confidence", "SlotWide")),
                                    str(vc["narrowed_class"]) if vc.get("narrowed_class") is not None else None,
                                    json.dumps(raw_roots, separators=(",", ":")),
                                    json.dumps(raw_scopes, separators=(",", ":")),
                                    max(int(vc.get("total_candidate_count") or 0), len(cands)),
                                    1 if vc.get("candidates_truncated") else 0,
                                    json.dumps(cands, separators=(",", ":")),
                                ))
                                counters["vcall_resolutions"] += 1
                                if len(vcall_rows) >= _BATCH_SIZE:
                                    _flush(_VCALL_SQL, vcall_rows)
                                if reader.sep_or_end("]"):
                                    break
                        _flush(_VCALL_SQL, vcall_rows)
                    elif key == "hook_audits":
                        hook_rows: list[tuple[Any, ...]] = []
                        if not _begin_array("hook_audits", allow_null=True):
                            while True:
                                ha = reader.parse_value()
                                if "target_va" not in ha and "image_base" not in seen:
                                    # Key order: image_base not parsed yet, and the
                                    # default target VA needs it; spill and convert
                                    # after the whole bundle has been read.
                                    if spill_hooks is None:
                                        spill_hooks = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
                                    spill_hooks.write(json.dumps(ha) + "\n")
                                else:
                                    _insert_hook(ha, hook_rows)
                                    if len(hook_rows) >= _BATCH_SIZE:
                                        _flush(_HOOK_SQL, hook_rows)
                                if reader.sep_or_end("]"):
                                    break
                        _flush(_HOOK_SQL, hook_rows)
                    else:
                        reader.skip_value()

                    if reader.sep_or_end("}"):
                        break
            reader.expect_eof()

            # Whole bundle parsed: validate schema/required/counts exactly as
            # before (inside the transaction, temp DB discarded on failure).
            if schema_val != CALLMAP_SCHEMA_V1:
                raise ValueError(f"unsupported bundle schema {schema_val!r} (expected {CALLMAP_SCHEMA_V1!r})")
            for field_name in (
                "binary_name", "pe_summary", "image_base", "graph_summary", "rtti_summary",
                "functions", "call_edges", "indirect_calls", "classes", "vtables", "vcall_resolutions",
            ):
                if field_name not in seen:
                    raise ValueError(f"incomplete callmap.v1 bundle: missing required field {field_name!r}")
            for summary_name, summary_obj, count_key, actual in (
                ("graph_summary", graph_summary_obj, "function_count", counters["functions"]),
                ("graph_summary", graph_summary_obj, "call_edge_count", counters["call_edges"]),
                ("graph_summary", graph_summary_obj, "indirect_call_count", counters["indirect_calls"]),
                ("rtti_summary", rtti_summary_obj, "class_count", counters["classes"]),
                ("rtti_summary", rtti_summary_obj, "vtable_count", top_vtable_count),
                ("rtti_summary", rtti_summary_obj, "vcall_count", counters["vcall_resolutions"]),
            ):
                if count_key not in summary_obj or summary_obj[count_key] is None:
                    raise ValueError(
                        f"invalid callmap.v1 bundle: missing required summary count `{summary_name}.{count_key}`"
                    )
                declared = summary_obj[count_key]
                if not isinstance(declared, int) or isinstance(declared, bool) or declared < 0:
                    raise ValueError(
                        f"invalid callmap.v1 bundle: {summary_name}.{count_key} must be a non-negative integer"
                    )
                if actual != declared:
                    raise ValueError(
                        f"inconsistent callmap.v1 bundle: {summary_name}.{count_key}={declared} "
                        f"but list contains {actual} item(s)"
                    )

            if state["fallback_pending"] and state["classes_seen"]:
                _replay_fallback_vtables()

            if spill_hooks is not None:
                hook_rows = []
                spill_hooks.flush()
                spill_hooks.seek(0)
                for line in spill_hooks:
                    if line.strip():
                        _insert_hook(json.loads(line), hook_rows)
                        if len(hook_rows) >= _BATCH_SIZE:
                            _flush(_HOOK_SQL, hook_rows)
                _flush(_HOOK_SQL, hook_rows)

            meta_rows: list[tuple[str, str]] = [
                ("cache_schema", SQLITE_CACHE_SCHEMA_V1),
                ("schema", str(schema_val)),
                ("binary_name", binary_name or ""),
                ("image_base", str(image_base_val)),
                ("image_base_hex", f"0x{image_base_val:x}"),
                ("source_bundle", bundle_path.name),
                ("pe_summary_json", pe_summary_json or "{}"),
                ("graph_summary_json", graph_summary_json or "{}"),
                ("rtti_summary_json", rtti_summary_json or "{}"),
            ]
            for opt_key in _OPTIONAL_META_KEYS:
                if opt_key in optional_json:
                    meta_rows.append((f"{opt_key}_json", optional_json[opt_key]))
            conn.executemany("INSERT INTO meta(key, value) VALUES (?, ?)", meta_rows)

        conn.executescript(INDEX_DDL)
        conn.execute("ANALYZE")
        conn.commit()
    except Exception:
        if conn is not None:
            conn.close()
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    else:
        assert conn is not None and tmp_path is not None
        conn.close()
        try:
            os.replace(tmp_path, db_path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    finally:
        fh.close()
        if spill_vtables is not None:
            spill_vtables.close()
        if spill_hooks is not None:
            spill_hooks.close()

    return {
        "schema": schema_val,
        "binary_name": binary_name,
        "image_base": image_base_val,
        "image_base_hex": f"0x{image_base_val:x}",
        "db_path": str(db_path),
        "counts": {
            "symbols": counters["symbols"],
            "functions": counters["functions"],
            "call_edges": counters["call_edges"],
            "indirect_calls": counters["indirect_calls"],
            "classes": counters["classes"],
            "vtables": counters["vtables"],
            "vtable_slots": counters["vtable_slots"],
            "vcall_resolutions": counters["vcall_resolutions"],
            "hook_audits": counters["hook_audits"],
            "strings": counters["strings"],
        },
    }


def query_stats(conn: sqlite3.Connection) -> dict[str, Any]:
    meta = _get_meta(conn)
    tables = [
        "functions",
        "call_edges",
        "indirect_calls",
        "classes",
        "vtables",
        "vtable_slots",
        "vcall_resolutions",
        "hook_audits",
        "strings",
        "symbols",
    ]
    counts: dict[str, int] = {}
    for tbl in tables:
        counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])

    eh_rows = conn.execute(
        "SELECT eh_kind, COUNT(*) AS cnt FROM functions WHERE eh_kind != 'None' GROUP BY eh_kind ORDER BY eh_kind"
    ).fetchall()
    eh_kinds = {str(r["eh_kind"]): int(r["cnt"]) for r in eh_rows}

    verdict_rows = conn.execute(
        "SELECT overall_verdict, COUNT(*) AS cnt FROM hook_audits GROUP BY overall_verdict ORDER BY overall_verdict"
    ).fetchall()
    hook_verdicts = {str(r["overall_verdict"]): int(r["cnt"]) for r in verdict_rows}

    optional_sections = [
        sec
        for sec in ("reloc", "hook_portfolio", "unwind", "merged_trace", "addrlib_validation", "contract_report")
        if f"{sec}_json" in meta
    ]

    return {
        "schema": meta.get("schema", ""),
        "cache_schema": meta.get("cache_schema", ""),
        "binary_name": meta.get("binary_name", ""),
        "image_base": int(meta.get("image_base", "0")),
        "image_base_hex": meta.get("image_base_hex", "0x0"),
        "source_bundle": meta.get("source_bundle", ""),
        "counts": counts,
        "eh_kinds": eh_kinds,
        "hook_verdicts": hook_verdicts,
        "optional_sections": optional_sections,
        "pe_summary": json.loads(meta.get("pe_summary_json", "{}")),
        "graph_summary": json.loads(meta.get("graph_summary_json", "{}")),
        "rtti_summary": json.loads(meta.get("rtti_summary_json", "{}")),
    }


def query_search(conn: sqlite3.Connection, query: str, limit: int = 25) -> dict[str, Any]:
    q = query.strip()
    like = f"%{q}%"
    like_lower = f"%{q.lower()}%"

    fn_rows = conn.execute(
        """
        SELECT primary_rva, name, display_name, size_bytes, insn_count,
               callers_count, callees_count, has_cold_chunks, is_leaf_inferred, eh_kind
        FROM functions
        WHERE name LIKE ? COLLATE NOCASE
           OR display_name LIKE ? COLLATE NOCASE
           OR printf('0x%x', primary_rva) LIKE ? COLLATE NOCASE
        ORDER BY primary_rva
        LIMIT ?
        """,
        (like, like, like, limit),
    ).fetchall()
    functions = [
        {
            "primary_rva": int(r["primary_rva"]),
            "rva_hex": _fmt_rva(int(r["primary_rva"])),
            "name": r["name"],
            "display_name": str(r["display_name"]),
            "size_bytes": int(r["size_bytes"]),
            "insn_count": int(r["insn_count"]),
            "callers_count": int(r["callers_count"]),
            "callees_count": int(r["callees_count"]),
            "has_cold_chunks": bool(r["has_cold_chunks"]),
            "is_leaf_inferred": bool(r["is_leaf_inferred"]),
            "eh_kind": str(r["eh_kind"]),
        }
        for r in fn_rows
    ]

    cls_rows = conn.execute(
        """
        SELECT demangled_name, mangled_name, has_multiple_inheritance,
               has_virtual_inheritance, direct_bases_json, derived_classes_json, vtable_count
        FROM classes
        WHERE demangled_name LIKE ? COLLATE NOCASE
           OR mangled_name LIKE ? COLLATE NOCASE
           OR direct_bases_json LIKE ? COLLATE NOCASE
           OR derived_classes_json LIKE ? COLLATE NOCASE
        ORDER BY demangled_name
        LIMIT ?
        """,
        (like, like, like, like, limit),
    ).fetchall()
    classes = [
        {
            "demangled_name": str(r["demangled_name"]),
            "mangled_name": str(r["mangled_name"]),
            "has_multiple_inheritance": bool(r["has_multiple_inheritance"]),
            "has_virtual_inheritance": bool(r["has_virtual_inheritance"]),
            "direct_bases": json.loads(r["direct_bases_json"]),
            "derived_classes": json.loads(r["derived_classes_json"]),
            "vtable_count": int(r["vtable_count"]),
        }
        for r in cls_rows
    ]

    str_rows = conn.execute(
        """
        SELECT s.func_rva, COALESCE(f.display_name, printf('sub_%x', s.func_rva)) AS func_name, s.value
        FROM strings s
        LEFT JOIN functions f ON f.primary_rva = s.func_rva
        WHERE s.value_lower LIKE ?
        ORDER BY s.func_rva, s.value
        LIMIT ?
        """,
        (like_lower, limit),
    ).fetchall()
    strings = [
        {
            "func_rva": int(r["func_rva"]),
            "func_rva_hex": _fmt_rva(int(r["func_rva"])),
            "func_name": str(r["func_name"]),
            "value": str(r["value"]),
        }
        for r in str_rows
    ]

    return {
        "query": q,
        "limit": limit,
        "functions": functions,
        "classes": classes,
        "strings": strings,
    }


def query_callers(conn: sqlite3.Connection, target_spec: str) -> dict[str, Any]:
    target_rva, target_name = resolve_target(conn, target_spec)

    edge_rows = conn.execute(
        """
        SELECT e.caller_rva, e.site_rva, e.raw_target_rva, e.callee_rva, e.kind, e.via_thunk,
               e.import_display, COALESCE(f.display_name, printf('sub_%x', e.caller_rva)) AS caller_name
        FROM call_edges e
        LEFT JOIN functions f ON f.primary_rva = e.caller_rva
        WHERE e.callee_rva = ? OR e.raw_target_rva = ?
        ORDER BY e.caller_rva, e.site_rva
        """,
        (target_rva, target_rva),
    ).fetchall()
    direct_callers = [
        {
            "caller_rva": int(r["caller_rva"]),
            "caller_rva_hex": _fmt_rva(int(r["caller_rva"])),
            "caller_name": str(r["caller_name"]),
            "site_rva": int(r["site_rva"]),
            "site_rva_hex": _fmt_rva(int(r["site_rva"])),
            "kind": str(r["kind"]),
            "via_thunk": bool(r["via_thunk"]),
            "import_display": r["import_display"],
        }
        for r in edge_rows
    ]

    slot_rows = conn.execute(
        """
        SELECT vtable_rva, slot_index, byte_offset, func_rva, resolved_target_rva,
               adjustor_delta, is_pure_stub, class_name, subobject_offset, is_primary, base_subobject
        FROM vtable_slots
        WHERE resolved_target_rva = ? OR func_rva = ?
        ORDER BY class_name, subobject_offset, slot_index
        """,
        (target_rva, target_rva),
    ).fetchall()
    vtable_slots = [
        {
            "class_name": str(r["class_name"]),
            "vtable_rva": int(r["vtable_rva"]),
            "vtable_rva_hex": _fmt_rva(int(r["vtable_rva"])),
            "subobject_offset": int(r["subobject_offset"]),
            "is_primary": bool(r["is_primary"]),
            "base_subobject": r["base_subobject"],
            "slot_index": int(r["slot_index"]),
            "byte_offset": int(r["byte_offset"]),
            "func_rva": int(r["func_rva"]),
            "func_rva_hex": _fmt_rva(int(r["func_rva"])),
            "resolved_target_rva": int(r["resolved_target_rva"]),
            "resolved_target_rva_hex": _fmt_rva(int(r["resolved_target_rva"])),
            "adjustor_delta": r["adjustor_delta"],
            "is_pure_stub": bool(r["is_pure_stub"]),
        }
        for r in slot_rows
    ]

    if vtable_slots:
        vcall_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(vcall_resolutions)").fetchall()
        }
        trunc_expr = "v.candidates_truncated" if "candidates_truncated" in vcall_cols else "0"
        roots_expr = "v.narrowed_classes_json" if "narrowed_classes_json" in vcall_cols else "'[]'"
        scopes_expr = "v.narrowed_roots_json" if "narrowed_roots_json" in vcall_cols else "'[]'"
        vcall_rows = conn.execute(
            f"""
            SELECT v.site_rva, v.caller_rva, v.slot_offset, v.slot_index, v.confidence,
                   v.narrowed_class, {roots_expr} AS narrowed_classes_json,
                   {scopes_expr} AS narrowed_roots_json,
                   v.candidate_count, {trunc_expr} AS candidates_truncated,
                   v.candidates_json,
                   COALESCE(f.display_name, printf('sub_%x', v.caller_rva)) AS caller_name
            FROM vcall_resolutions v
            LEFT JOIN functions f ON f.primary_rva = v.caller_rva
            ORDER BY v.caller_rva, v.site_rva
            """
        ).fetchall()
    else:
        vcall_rows = []
    non_pure_slot_entries: dict[int, list[dict[str, Any]]] = {}
    pure_slots_by_index: dict[int, set[str]] = {}
    for vs in vtable_slots:
        if vs["is_pure_stub"]:
            pure_slots_by_index.setdefault(vs["slot_index"], set()).add(vs["class_name"])
        else:
            non_pure_slot_entries.setdefault(vs["slot_index"], []).append(vs)
    hierarchy_cache: dict[str, set[str]] = {}
    class_meta_cache: dict[str, dict[str, Any] | None] = {}
    class_vtables_cache: dict[str, list[dict[str, Any]]] = {}
    slot_has_non_pure_cache: dict[int, bool] = {}

    def _slot_has_any_non_pure(slot_idx: int) -> bool:
        cached = slot_has_non_pure_cache.get(slot_idx)
        if cached is None:
            row_np = conn.execute(
                "SELECT 1 FROM vtable_slots WHERE slot_index = ? AND is_pure_stub = 0 LIMIT 1",
                (slot_idx,),
            ).fetchone()
            cached = row_np is not None
            slot_has_non_pure_cache[slot_idx] = cached
        return cached

    def _class_meta(cls_name: str) -> dict[str, Any] | None:
        if cls_name not in class_meta_cache:
            row_c = conn.execute(
                "SELECT mangled_name, bases_json, derived_classes_json FROM classes WHERE demangled_name = ?",
                (cls_name,),
            ).fetchone()
            if row_c is None:
                class_meta_cache[cls_name] = None
            else:
                class_meta_cache[cls_name] = {
                    "mangled_name": str(row_c["mangled_name"]),
                    "bases": json.loads(row_c["bases_json"]),
                    "derived": {str(d) for d in json.loads(row_c["derived_classes_json"])},
                }
        return class_meta_cache[cls_name]

    def _class_vtables(cls_name: str) -> list[dict[str, Any]]:
        if cls_name not in class_vtables_cache:
            vt_rows = conn.execute(
                "SELECT vtable_rva, subobject_offset, base_subobject FROM vtables WHERE class_name = ?",
                (cls_name,),
            ).fetchall()
            class_vtables_cache[cls_name] = [
                {
                    "vtable_rva": int(vr["vtable_rva"]),
                    "subobject_offset": int(vr["subobject_offset"]),
                    "base_subobject": vr["base_subobject"],
                }
                for vr in vt_rows
            ]
        return class_vtables_cache[cls_name]

    def _members_for_root(root_cls: str) -> set[str]:
        members = hierarchy_cache.get(root_cls)
        if members is None:
            meta = _class_meta(root_cls)
            members = {root_cls}
            if meta is not None:
                members.update(meta["derived"])
            hierarchy_cache[root_cls] = members
        return members

    def _has_fixed_position(meta: dict[str, Any], offset: int) -> bool:
        """True unless the vtable at `offset` belongs to a virtual base, which moves in derived classes."""
        return offset == 0 or any(
            int((b.get("pmd") or {}).get("pdisp", -1)) < 0
            and int((b.get("pmd") or {}).get("mdisp", 0)) == offset
            for b in meta["bases"][1:]
        )

    def _corresponding_vtable_rvas(cls_name: str, root_cls: str, root_subobj_off: int) -> set[int]:
        """Vtables of `cls_name` that a `root_cls` pointer can refer to (mirrors `corresponding_vtables`)."""
        vts = _class_vtables(cls_name)
        if cls_name == root_cls:
            return {vt["vtable_rva"] for vt in vts if vt["subobject_offset"] == root_subobj_off}
        cls_meta = _class_meta(cls_name)
        root_meta = _class_meta(root_cls)
        if cls_meta is None or root_meta is None:
            return set()
        out: set[int] = set()
        for base in cls_meta["bases"][1:]:
            if base.get("mangled_name") != root_meta["mangled_name"]:
                continue
            pmd = base.get("pmd") or {}
            if int(pmd.get("pdisp", -1)) < 0 and _has_fixed_position(root_meta, root_subobj_off):
                target_off = int(pmd.get("mdisp", 0)) + root_subobj_off
                out.update(vt["vtable_rva"] for vt in vts if vt["subobject_offset"] == target_off)
            else:
                out.update(
                    vt["vtable_rva"]
                    for vt in vts
                    if not _has_fixed_position(cls_meta, vt["subobject_offset"])
                )
        return out

    def _vslot_matches_scopes(vs: dict[str, Any], scopes: list[dict[str, Any]]) -> bool:
        cls_name = vs["class_name"]
        vt_rva = vs["vtable_rva"]
        for scope in scopes:
            root_cls = str(scope["class_name"])
            if cls_name not in _members_for_root(root_cls):
                continue
            off = scope.get("subobject_offset")
            if off is None:
                return True
            if vt_rva in _corresponding_vtable_rvas(cls_name, root_cls, int(off)):
                return True
        return False

    vcall_callers: list[dict[str, Any]] = []
    for r in vcall_rows:
        cands = json.loads(r["candidates_json"])
        matched_classes = sorted({
            str(c.get("class_name", ""))
            for c in cands
            if int(c.get("resolved_target_rva", -1)) == target_rva or int(c.get("func_rva", -1)) == target_rva
        })
        roots = [str(x) for x in json.loads(r["narrowed_classes_json"])]
        if not roots and r["narrowed_class"]:
            roots = [str(r["narrowed_class"])]
        scopes_raw = json.loads(r["narrowed_roots_json"])
        if scopes_raw:
            scopes = [
                {
                    "class_name": str(s["class_name"]),
                    "subobject_offset": (
                        int(s["subobject_offset"]) if s.get("subobject_offset") is not None else None
                    ),
                }
                for s in scopes_raw
            ]
        else:
            scopes = [{"class_name": rc, "subobject_offset": None} for rc in roots]
        if not matched_classes and bool(r["candidates_truncated"]):
            slot_idx = int(r["slot_index"])
            conf = str(r["confidence"])
            if conf == "SlotWide":
                non_pure = non_pure_slot_entries.get(slot_idx)
                if non_pure:
                    matched_classes = sorted({vs["class_name"] for vs in non_pure})
                else:
                    pure = pure_slots_by_index.get(slot_idx)
                    if pure and not _slot_has_any_non_pure(slot_idx):
                        matched_classes = sorted(pure)
            elif conf == "HierarchyNarrowed" and scopes:
                non_pure = non_pure_slot_entries.get(slot_idx)
                if non_pure:
                    matched_classes = sorted({
                        vs["class_name"]
                        for vs in non_pure
                        if _vslot_matches_scopes(vs, scopes)
                    })
        if matched_classes:
            vcall_callers.append({
                "caller_rva": int(r["caller_rva"]),
                "caller_rva_hex": _fmt_rva(int(r["caller_rva"])),
                "caller_name": str(r["caller_name"]),
                "site_rva": int(r["site_rva"]),
                "site_rva_hex": _fmt_rva(int(r["site_rva"])),
                "slot_offset": int(r["slot_offset"]),
                "slot_index": int(r["slot_index"]),
                "confidence": str(r["confidence"]),
                "narrowed_class": r["narrowed_class"],
                "narrowed_classes": roots,
                "narrowed_roots": scopes,
                "candidate_count": int(r["candidate_count"]),
                "candidates_truncated": bool(r["candidates_truncated"]),
                "matched_classes": matched_classes,
            })

    return {
        "target_rva": target_rva,
        "target_rva_hex": _fmt_rva(target_rva),
        "target_name": target_name,
        "direct_callers": direct_callers,
        "vtable_slots": vtable_slots,
        "vcall_callers": vcall_callers,
    }


def query_callees(conn: sqlite3.Connection, target_spec: str, depth: int = 1) -> dict[str, Any]:
    if depth < 1:
        raise ValueError("--depth must be >= 1")
    target_rva, target_name = resolve_target(conn, target_spec)

    direct_callees: list[dict[str, Any]] = []
    visited: set[int] = {target_rva}
    queue: collections.deque[tuple[int, int]] = collections.deque([(target_rva, 1)])

    while queue:
        cur_rva, cur_depth = queue.popleft()
        rows = conn.execute(
            """
            SELECT e.caller_rva, e.site_rva, e.callee_rva, e.kind, e.via_thunk, e.import_display
            FROM call_edges e
            WHERE e.caller_rva = ?
            ORDER BY e.site_rva, e.callee_rva
            """,
            (cur_rva,),
        ).fetchall()
        for r in rows:
            callee_rva = int(r["callee_rva"])
            callee_name = str(r["import_display"]) if r["import_display"] else _display_name_for_rva(conn, callee_rva)
            direct_callees.append({
                "depth": cur_depth,
                "caller_rva": int(r["caller_rva"]),
                "caller_rva_hex": _fmt_rva(int(r["caller_rva"])),
                "site_rva": int(r["site_rva"]),
                "site_rva_hex": _fmt_rva(int(r["site_rva"])),
                "callee_rva": callee_rva,
                "callee_rva_hex": _fmt_rva(callee_rva),
                "callee_name": callee_name,
                "kind": str(r["kind"]),
                "via_thunk": bool(r["via_thunk"]),
                "import_display": r["import_display"],
            })
            if cur_depth < depth and not r["import_display"] and callee_rva not in visited:
                visited.add(callee_rva)
                queue.append((callee_rva, cur_depth + 1))

    ind_rows = conn.execute(
        """
        SELECT site_rva, kind, base_reg, slot_offset, rip_target, is_tail
        FROM indirect_calls
        WHERE caller_rva = ?
        ORDER BY site_rva
        """,
        (target_rva,),
    ).fetchall()
    indirect_calls = [
        {
            "site_rva": int(r["site_rva"]),
            "site_rva_hex": _fmt_rva(int(r["site_rva"])),
            "kind": str(r["kind"]),
            "base_reg": r["base_reg"],
            "slot_offset": r["slot_offset"],
            "rip_target": r["rip_target"],
            "rip_target_hex": _fmt_rva(int(r["rip_target"])) if r["rip_target"] is not None else None,
            "is_tail": bool(r["is_tail"]),
        }
        for r in ind_rows
    ]

    vcall_cols = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(vcall_resolutions)").fetchall()
    }
    trunc_expr = "candidates_truncated" if "candidates_truncated" in vcall_cols else "0"
    roots_expr = "narrowed_classes_json" if "narrowed_classes_json" in vcall_cols else "'[]'"
    scopes_expr = "narrowed_roots_json" if "narrowed_roots_json" in vcall_cols else "'[]'"
    vcall_rows = conn.execute(
        f"""
        SELECT site_rva, slot_offset, slot_index, base_reg, is_tail,
               confidence, narrowed_class, {roots_expr} AS narrowed_classes_json,
               {scopes_expr} AS narrowed_roots_json,
               candidate_count, {trunc_expr} AS candidates_truncated, candidates_json
        FROM vcall_resolutions
        WHERE caller_rva = ?
        ORDER BY site_rva
        """,
        (target_rva,),
    ).fetchall()
    vcalls = []
    for r in vcall_rows:
        roots = [str(x) for x in json.loads(r["narrowed_classes_json"])]
        if not roots and r["narrowed_class"]:
            roots = [str(r["narrowed_class"])]
        scopes_raw = json.loads(r["narrowed_roots_json"])
        if scopes_raw:
            scopes = [
                {
                    "class_name": str(s["class_name"]),
                    "subobject_offset": (
                        int(s["subobject_offset"]) if s.get("subobject_offset") is not None else None
                    ),
                }
                for s in scopes_raw
            ]
        else:
            scopes = [{"class_name": rc, "subobject_offset": None} for rc in roots]
        vcalls.append({
            "site_rva": int(r["site_rva"]),
            "site_rva_hex": _fmt_rva(int(r["site_rva"])),
            "slot_offset": int(r["slot_offset"]),
            "slot_index": int(r["slot_index"]),
            "base_reg": r["base_reg"],
            "is_tail": bool(r["is_tail"]),
            "confidence": str(r["confidence"]),
            "narrowed_class": r["narrowed_class"],
            "narrowed_classes": roots,
            "narrowed_roots": scopes,
            "candidate_count": int(r["candidate_count"]),
            "candidates_truncated": bool(r["candidates_truncated"]),
            "candidates": [
                {
                    "class_name": str(c.get("class_name", "")),
                    "subobject_offset": int(c.get("subobject_offset", 0)),
                    "resolved_target_rva": int(c.get("resolved_target_rva", 0)),
                    "resolved_target_rva_hex": _fmt_rva(int(c.get("resolved_target_rva", 0))),
                    "target_name": _display_name_for_rva(conn, int(c.get("resolved_target_rva", 0))),
                    "adjustor_delta": c.get("adjustor_delta"),
                }
                for c in json.loads(r["candidates_json"])
            ],
        })

    return {
        "target_rva": target_rva,
        "target_rva_hex": _fmt_rva(target_rva),
        "target_name": target_name,
        "depth": depth,
        "direct_callees": direct_callees,
        "indirect_calls": indirect_calls,
        "vcall_resolutions": vcalls,
    }


def query_class(conn: sqlite3.Connection, pattern: str) -> dict[str, Any]:
    pat = pattern.strip()
    like = f"%{pat}%"
    cls_rows = conn.execute(
        """
        SELECT demangled_name, mangled_name, type_descriptor_rva, hierarchy_rva,
               attributes, has_multiple_inheritance, has_virtual_inheritance,
               direct_bases_json, derived_classes_json, ctors_json, dtors_json
        FROM classes
        WHERE demangled_name LIKE ? COLLATE NOCASE OR mangled_name LIKE ? COLLATE NOCASE
        ORDER BY demangled_name
        """,
        (like, like),
    ).fetchall()

    results: list[dict[str, Any]] = []
    for r in cls_rows:
        cls_name = str(r["demangled_name"])
        cls_mangled = str(r["mangled_name"])
        ctors = [
            {"rva": int(c), "rva_hex": _fmt_rva(int(c)), "name": _display_name_for_rva(conn, int(c))}
            for c in json.loads(r["ctors_json"])
        ]
        dtors = [
            {"rva": int(d), "rva_hex": _fmt_rva(int(d)), "name": _display_name_for_rva(conn, int(d))}
            for d in json.loads(r["dtors_json"])
        ]
        vt_rows = conn.execute(
            """
            SELECT vtable_rva, col_rva, subobject_offset, cd_offset, is_primary, base_subobject, slot_count
            FROM vtables
            WHERE mangled_class_name = ?
            ORDER BY subobject_offset, vtable_rva
            """,
            (cls_mangled,),
        ).fetchall()
        vtables: list[dict[str, Any]] = []
        for vt in vt_rows:
            vt_rva = int(vt["vtable_rva"])
            sl_rows = conn.execute(
                """
                SELECT slot_index, byte_offset, func_rva, is_pure_stub, adjustor_delta, resolved_target_rva
                FROM vtable_slots
                WHERE vtable_rva = ?
                ORDER BY slot_index
                """,
                (vt_rva,),
            ).fetchall()
            slots = [
                {
                    "slot_index": int(s["slot_index"]),
                    "byte_offset": int(s["byte_offset"]),
                    "func_rva": int(s["func_rva"]),
                    "func_rva_hex": _fmt_rva(int(s["func_rva"])),
                    "resolved_target_rva": int(s["resolved_target_rva"]),
                    "resolved_target_rva_hex": _fmt_rva(int(s["resolved_target_rva"])),
                    "target_name": _display_name_for_rva(conn, int(s["resolved_target_rva"])),
                    "is_pure_stub": bool(s["is_pure_stub"]),
                    "adjustor_delta": s["adjustor_delta"],
                }
                for s in sl_rows
            ]
            vtables.append({
                "vtable_rva": vt_rva,
                "vtable_rva_hex": _fmt_rva(vt_rva),
                "col_rva": int(vt["col_rva"]),
                "col_rva_hex": _fmt_rva(int(vt["col_rva"])),
                "subobject_offset": int(vt["subobject_offset"]),
                "cd_offset": int(vt["cd_offset"]),
                "is_primary": bool(vt["is_primary"]),
                "base_subobject": vt["base_subobject"],
                "slot_count": int(vt["slot_count"]),
                "slots": slots,
            })

        results.append({
            "demangled_name": cls_name,
            "mangled_name": str(r["mangled_name"]),
            "type_descriptor_rva": int(r["type_descriptor_rva"]),
            "type_descriptor_rva_hex": _fmt_rva(int(r["type_descriptor_rva"])),
            "hierarchy_rva": int(r["hierarchy_rva"]),
            "hierarchy_rva_hex": _fmt_rva(int(r["hierarchy_rva"])),
            "attributes": int(r["attributes"]),
            "has_multiple_inheritance": bool(r["has_multiple_inheritance"]),
            "has_virtual_inheritance": bool(r["has_virtual_inheritance"]),
            "direct_bases": json.loads(r["direct_bases_json"]),
            "derived_classes": json.loads(r["derived_classes_json"]),
            "ctors": ctors,
            "dtors": dtors,
            "vtables": vtables,
        })

    return {"pattern": pat, "match_count": len(results), "classes": results}


def query_hooks(conn: sqlite3.Connection, verdict: str | None = None) -> dict[str, Any]:
    norm_verdict: str | None = None
    if verdict is not None:
        key = verdict.strip().lower().replace("-", "").replace(" ", "")
        if key not in VALID_VERDICTS:
            raise ValueError(
                f"invalid --verdict {verdict!r} (expected one of: Safe, Caution, Unsafe, NotApplicable)"
            )
        norm_verdict = VALID_VERDICTS[key]

    if norm_verdict is not None:
        rows = conn.execute(
            """
            SELECT target_rva, target_va, func_primary_rva, is_mid_function,
                   overall_verdict, recommended_strategy, export_names_json,
                   signature_pattern, signature_is_unique, signature_match_count,
                   detour_5b_verdict, detour_14b_verdict,
                   reloc_5b_count, reloc_14b_count,
                   branch_hazard_5b_count, branch_hazard_14b_count,
                   splits_prolog, has_non_standard_abi
            FROM hook_audits
            WHERE overall_verdict = ?
            ORDER BY target_rva
            """,
            (norm_verdict,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT target_rva, target_va, func_primary_rva, is_mid_function,
                   overall_verdict, recommended_strategy, export_names_json,
                   signature_pattern, signature_is_unique, signature_match_count,
                   detour_5b_verdict, detour_14b_verdict,
                   reloc_5b_count, reloc_14b_count,
                   branch_hazard_5b_count, branch_hazard_14b_count,
                   splits_prolog, has_non_standard_abi
            FROM hook_audits
            ORDER BY target_rva
            """
        ).fetchall()

    audits = []
    for r in rows:
        t_rva = int(r["target_rva"])
        audits.append({
            "target_rva": t_rva,
            "target_rva_hex": _fmt_rva(t_rva),
            "target_va": int(r["target_va"]),
            "target_va_hex": f"0x{int(r['target_va']):x}",
            "target_name": _display_name_for_rva(conn, t_rva),
            "func_primary_rva": r["func_primary_rva"],
            "is_mid_function": bool(r["is_mid_function"]),
            "overall_verdict": str(r["overall_verdict"]),
            "recommended_strategy": r["recommended_strategy"],
            "export_names": json.loads(r["export_names_json"]),
            "detour_5b_verdict": r["detour_5b_verdict"],
            "detour_14b_verdict": r["detour_14b_verdict"],
            "reloc_5b_count": int(r["reloc_5b_count"]),
            "reloc_14b_count": int(r["reloc_14b_count"]),
            "branch_hazard_5b_count": int(r["branch_hazard_5b_count"]),
            "branch_hazard_14b_count": int(r["branch_hazard_14b_count"]),
            "splits_prolog": bool(r["splits_prolog"]),
            "has_non_standard_abi": bool(r["has_non_standard_abi"]),
            "signature_is_unique": (
                bool(r["signature_is_unique"]) if r["signature_is_unique"] is not None else None
            ),
            "signature_match_count": r["signature_match_count"],
            "signature_pattern": r["signature_pattern"],
        })

    return {"verdict_filter": norm_verdict, "count": len(audits), "hook_audits": audits}


def query_sql(db_path: pathlib.Path, sql_text: str) -> dict[str, Any]:
    stmt = sql_text.strip()
    if not stmt:
        raise ValueError("SQL query cannot be empty")
    conn = open_readonly(db_path, enforce_authorizer=True)
    try:
        cur = conn.execute(stmt)
        columns = [desc[0] for desc in cur.description] if cur.description else []
        raw_rows = cur.fetchall()
        rows = [dict(zip(columns, tuple(r))) for r in raw_rows]
    finally:
        conn.close()
    return {"query": stmt, "columns": columns, "row_count": len(rows), "rows": rows}


def _print_table(headers: list[str], rows: list[list[str]]) -> None:
    if not headers:
        return
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(cell))
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*headers))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        padded = row + [""] * (len(headers) - len(row))
        print(fmt.format(*padded[: len(headers)]))


def _cmd_ingest(args: argparse.Namespace) -> int:
    summary = ingest_bundle(pathlib.Path(args.bundle), pathlib.Path(args.db))
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    print(f"Ingested {summary['binary_name']} ({summary['schema']}, base={summary['image_base_hex']}) -> {summary['db_path']}")
    for k, v in summary["counts"].items():
        print(f"  {k:<18} {v}")
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    conn = open_readonly(pathlib.Path(args.db))
    try:
        data = query_stats(conn)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print(f"Binary: {data['binary_name']}  Schema: {data['schema']}  ImageBase: {data['image_base_hex']}")
    print("Table Counts:")
    for k, v in data["counts"].items():
        print(f"  {k:<18} {v}")
    if data["eh_kinds"]:
        print("EH Kinds: " + ", ".join(f"{k}={v}" for k, v in data["eh_kinds"].items()))
    if data["hook_verdicts"]:
        print("Hook Verdicts: " + ", ".join(f"{k}={v}" for k, v in data["hook_verdicts"].items()))
    if data["optional_sections"]:
        print("Optional Sections: " + ", ".join(data["optional_sections"]))
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    conn = open_readonly(pathlib.Path(args.db))
    try:
        data = query_search(conn, args.query, limit=args.limit)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print(f"Search {data['query']!r} (limit={data['limit']}):")
    print(f"\nFunctions ({len(data['functions'])}):")
    if data["functions"]:
        _print_table(
            ["RVA", "Name", "Size", "Insns", "Callers", "Callees", "EH"],
            [
                [
                    f["rva_hex"],
                    f["display_name"],
                    str(f["size_bytes"]),
                    str(f["insn_count"]),
                    str(f["callers_count"]),
                    str(f["callees_count"]),
                    f["eh_kind"],
                ]
                for f in data["functions"]
            ],
        )
    print(f"\nClasses ({len(data['classes'])}):")
    if data["classes"]:
        _print_table(
            ["Class", "Bases", "Derived", "Vtables", "MI"],
            [
                [
                    c["demangled_name"],
                    ", ".join(c["direct_bases"]) or "-",
                    ", ".join(c["derived_classes"]) or "-",
                    str(c["vtable_count"]),
                    "yes" if c["has_multiple_inheritance"] else "no",
                ]
                for c in data["classes"]
            ],
        )
    print(f"\nString Xrefs ({len(data['strings'])}):")
    if data["strings"]:
        _print_table(
            ["Func RVA", "Function", "String"],
            [[s["func_rva_hex"], s["func_name"], s["value"]] for s in data["strings"]],
        )
    return 0


def _cmd_callers(args: argparse.Namespace) -> int:
    conn = open_readonly(pathlib.Path(args.db))
    try:
        data = query_callers(conn, args.target)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print(f"Callers of {data['target_name']} ({data['target_rva_hex']}):")
    print(f"\nDirect / Tail / Import Edges ({len(data['direct_callers'])}):")
    if data["direct_callers"]:
        _print_table(
            ["Caller RVA", "Caller", "Site RVA", "Kind", "Via Thunk"],
            [
                [
                    c["caller_rva_hex"],
                    c["caller_name"],
                    c["site_rva_hex"],
                    c["kind"],
                    "yes" if c["via_thunk"] else "no",
                ]
                for c in data["direct_callers"]
            ],
        )
    if data["vtable_slots"]:
        print(f"\nVtable Slots ({len(data['vtable_slots'])}):")
        _print_table(
            ["Class", "Table", "Slot", "Vtable RVA", "Adjustor"],
            [
                [
                    s["class_name"],
                    "primary" if s["is_primary"] else f"secondary({s['base_subobject'] or s['subobject_offset']})",
                    f"{s['slot_index']} (+0x{s['byte_offset']:x})",
                    s["vtable_rva_hex"],
                    str(s["adjustor_delta"]) if s["adjustor_delta"] is not None else "-",
                ]
                for s in data["vtable_slots"]
            ],
        )
    if data["vcall_callers"]:
        print(f"\nResolved Vcall Sites ({len(data['vcall_callers'])}):")
        _print_table(
            ["Caller RVA", "Caller", "Site RVA", "Slot", "Confidence", "Matched Classes"],
            [
                [
                    v["caller_rva_hex"],
                    v["caller_name"],
                    v["site_rva_hex"],
                    f"{v['slot_index']} (+0x{v['slot_offset']:x})",
                    v["confidence"],
                    ", ".join(v["matched_classes"]),
                ]
                for v in data["vcall_callers"]
            ],
        )
    return 0


def _cmd_callees(args: argparse.Namespace) -> int:
    conn = open_readonly(pathlib.Path(args.db))
    try:
        data = query_callees(conn, args.target, depth=args.depth)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print(f"Callees of {data['target_name']} ({data['target_rva_hex']}, depth={data['depth']}):")
    print(f"\nDirect / Tail / Import Callees ({len(data['direct_callees'])}):")
    if data["direct_callees"]:
        _print_table(
            ["Depth", "Site RVA", "Callee RVA", "Callee", "Kind", "Via Thunk"],
            [
                [
                    str(c["depth"]),
                    c["site_rva_hex"],
                    c["callee_rva_hex"],
                    c["callee_name"],
                    c["kind"],
                    "yes" if c["via_thunk"] else "no",
                ]
                for c in data["direct_callees"]
            ],
        )
    if data["indirect_calls"]:
        print(f"\nIndirect Call Sites ({len(data['indirect_calls'])}):")
        _print_table(
            ["Site RVA", "Kind", "Reg", "Slot Offset", "Tail"],
            [
                [
                    ic["site_rva_hex"],
                    ic["kind"],
                    ic["base_reg"] or "-",
                    f"+0x{ic['slot_offset']:x}" if ic["slot_offset"] is not None else "-",
                    "yes" if ic["is_tail"] else "no",
                ]
                for ic in data["indirect_calls"]
            ],
        )
    if data["vcall_resolutions"]:
        print(f"\nVcall Resolutions ({len(data['vcall_resolutions'])}):")
        vcall_rows_fmt: list[list[str]] = []
        for vc in data["vcall_resolutions"]:
            listed = [f"{c['class_name']}->{c['target_name']}" for c in vc["candidates"][:4]]
            total = int(vc.get("candidate_count", len(vc["candidates"])))
            if vc.get("candidates_truncated"):
                if not listed:
                    cand_text = f"({total} candidates omitted)"
                else:
                    omitted = max(0, total - len(listed))
                    cand_text = ", ".join(listed) + f" (+{omitted} more, {total} total)"
            elif len(vc["candidates"]) > 4:
                cand_text = ", ".join(listed) + f" (+{len(vc['candidates']) - 4} more)"
            elif not listed:
                cand_text = "(0 candidates)"
            else:
                cand_text = ", ".join(listed)
            narrowed_list = vc.get("narrowed_classes") or (
                [vc["narrowed_class"]] if vc.get("narrowed_class") else []
            )
            vcall_rows_fmt.append([
                vc["site_rva_hex"],
                f"{vc['slot_index']} (+0x{vc['slot_offset']:x})",
                vc["confidence"],
                ", ".join(narrowed_list) if narrowed_list else "-",
                cand_text,
            ])
        _print_table(
            ["Site RVA", "Slot", "Confidence", "Narrowed", "Candidates"],
            vcall_rows_fmt,
        )
    return 0


def _cmd_class(args: argparse.Namespace) -> int:
    conn = open_readonly(pathlib.Path(args.db))
    try:
        data = query_class(conn, args.pattern)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    if not data["classes"]:
        print(f"No classes matching {data['pattern']!r}")
        return 0
    for cls in data["classes"]:
        bases = ", ".join(cls["direct_bases"]) or "-"
        derived = ", ".join(cls["derived_classes"]) or "-"
        flags = []
        if cls["has_multiple_inheritance"]:
            flags.append("MI")
        if cls["has_virtual_inheritance"]:
            flags.append("VI")
        flag_str = f" [{','.join(flags)}]" if flags else ""
        print(f"Class {cls['demangled_name']} ({cls['mangled_name']}){flag_str}")
        print(f"  Direct bases: {bases} | Derived: {derived} | Ctors: {len(cls['ctors'])} | Dtors: {len(cls['dtors'])}")
        for vt in cls["vtables"]:
            kind = "primary" if vt["is_primary"] else f"secondary({vt['base_subobject'] or '?'}, +0x{vt['subobject_offset']:x})"
            print(f"  Vtable {vt['vtable_rva_hex']} ({kind}, {vt['slot_count']} slots):")
            _print_table(
                ["Slot", "Off", "Func RVA", "Resolved RVA", "Target", "Notes"],
                [
                    [
                        str(s["slot_index"]),
                        f"+0x{s['byte_offset']:x}",
                        s["func_rva_hex"],
                        s["resolved_target_rva_hex"],
                        s["target_name"],
                        " ".join(
                            p
                            for p in (
                                "pure" if s["is_pure_stub"] else "",
                                f"this{s['adjustor_delta']:+d}" if s["adjustor_delta"] is not None else "",
                            )
                            if p
                        )
                        or "-",
                    ]
                    for s in vt["slots"]
                ],
            )
        print()
    return 0


def _cmd_hooks(args: argparse.Namespace) -> int:
    conn = open_readonly(pathlib.Path(args.db))
    try:
        data = query_hooks(conn, verdict=args.verdict)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    label = f" (verdict={data['verdict_filter']})" if data["verdict_filter"] else ""
    print(f"Hook Audits{label}: {data['count']}")
    if data["hook_audits"]:
        _print_table(
            ["Target RVA", "Name", "Verdict", "Strategy", "5B", "14B", "Sig Unique"],
            [
                [
                    h["target_rva_hex"],
                    h["target_name"],
                    h["overall_verdict"],
                    h["recommended_strategy"] or "-",
                    h["detour_5b_verdict"] or "-",
                    h["detour_14b_verdict"] or "-",
                    (
                        "yes"
                        if h["signature_is_unique"] is True
                        else ("no" if h["signature_is_unique"] is False else "-")
                    ),
                ]
                for h in data["hook_audits"]
            ],
        )
    return 0


def _cmd_sql(args: argparse.Namespace) -> int:
    data = query_sql(pathlib.Path(args.db), args.query)
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    if not data["columns"]:
        print("(0 rows)")
        return 0
    _print_table(
        data["columns"],
        [["" if row[c] is None else str(row[c]) for c in data["columns"]] for row in data["rows"]],
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="callmap_sqlite.py",
        description="Ingest and query callscope callmap.v1 JSON bundles in an indexed SQLite database.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ingest = sub.add_parser("ingest", help="Ingest a callmap.v1 JSON bundle into SQLite.")
    p_ingest.add_argument("bundle", help="Path to callmap.v1 JSON bundle.")
    p_ingest.add_argument("--db", required=True, help="Output SQLite database path.")
    p_ingest.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_ingest.set_defaults(_handler=_cmd_ingest)

    p_stats = sub.add_parser("stats", help="Show database metadata and table counts.")
    p_stats.add_argument("--db", required=True, help="Path to SQLite database.")
    p_stats.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_stats.set_defaults(_handler=_cmd_stats)

    p_search = sub.add_parser("search", help="Search functions, RTTI classes, and string xrefs.")
    p_search.add_argument("query", help="Case-insensitive substring query.")
    p_search.add_argument("--db", required=True, help="Path to SQLite database.")
    p_search.add_argument("--limit", type=int, default=25, help="Max results per category (default: 25).")
    p_search.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_search.set_defaults(_handler=_cmd_search)

    p_callers = sub.add_parser("callers", help="List direct callers, vtable slots, and vcalls targeting a function.")
    p_callers.add_argument("target", help="Hex RVA, hex VA, decimal RVA, or symbol/import name.")
    p_callers.add_argument("--db", required=True, help="Path to SQLite database.")
    p_callers.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_callers.set_defaults(_handler=_cmd_callers)

    p_callees = sub.add_parser("callees", help="List callees, indirect call sites, and vcalls inside a function.")
    p_callees.add_argument("target", help="Hex RVA, hex VA, decimal RVA, or symbol name.")
    p_callees.add_argument("--db", required=True, help="Path to SQLite database.")
    p_callees.add_argument("--depth", type=int, default=1, help="BFS depth for direct callees (default: 1).")
    p_callees.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_callees.set_defaults(_handler=_cmd_callees)

    p_class = sub.add_parser("class", help="Show RTTI class hierarchy and vtable slots matching a pattern.")
    p_class.add_argument("pattern", help="Case-insensitive class name substring.")
    p_class.add_argument("--db", required=True, help="Path to SQLite database.")
    p_class.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_class.set_defaults(_handler=_cmd_class)

    p_hooks = sub.add_parser("hooks", help="List audited hook targets, optionally filtered by verdict.")
    p_hooks.add_argument("--verdict", help="Filter by verdict: Safe, Caution, Unsafe, or NotApplicable.")
    p_hooks.add_argument("--db", required=True, help="Path to SQLite database.")
    p_hooks.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_hooks.set_defaults(_handler=_cmd_hooks)

    p_sql = sub.add_parser("sql", help="Run a read-only SELECT query against the SQLite database.")
    p_sql.add_argument("query", help="SQL SELECT statement.")
    p_sql.add_argument("--db", required=True, help="Path to SQLite database.")
    p_sql.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_sql.set_defaults(_handler=_cmd_sql)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args._handler(args))
    except (FileNotFoundError, ValueError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
