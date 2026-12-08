"""Two-Tier Security Verification for DSQL (Strict Fail-Closed, Conjunctive & Query-Scope Aware).

Tier 1 (Syntactic & Structural Isolation - Patent CN113656436B baseline):
  - Single-token lexical validation per WordCategory
  - Strict rejection of SQL metacharacters (whitespace, quotes, comments, semicolons, parens)
  - Bounded integer repetition count for Variable Blocks (0 <= k <= max_block_repeats)

Tier 2 (Schema-Aware & Policy-Based Semantic Verification - Paper Extension):
  - Fail-closed: empty table/column/function allowlists OR empty query table scope reject bindings
  - Deny rules (denied_tables / denied_columns) ALWAYS take precedence over slot & global allowlists
  - Conjunctive enforcement: metadata (`table_columns`), explicit global (`allowed_tables` /
    `allowed_columns`), per-slot (`slot_allowlists`), and runtime query scope ALL apply together
  - Explicit safe-function allowlist blocking SLEEP/PG_SLEEP/LOAD_FILE/RANDOMBLOB
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from typing import Dict, Optional, Set, Tuple

from .ast_nodes import WordCategory

SINGLE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
QUALIFIED_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$")

ALLOWED_COMP_OPS: Set[str] = {"=", "<>", "!=", ">", ">=", "!>", "<", "<=", "!<", "like", "in"}
ALLOWED_LOGICAL_OPS: Set[str] = {"and", "or", "not"}
ALLOWED_KEYWORDS: Set[str] = {
    "asc",
    "desc",
    "distinct",
    "all",
    "inner",
    "left",
    "right",
    "outer",
    "cross",
}
DEFAULT_SAFE_FUNCTIONS: Set[str] = {
    "trim",
    "ltrim",
    "rtrim",
    "upper",
    "lower",
    "length",
    "substr",
    "substring",
    "coalesce",
    "ifnull",
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "replace",
    "abs",
    "round",
    "date",
    "strftime",
}


class DsqlSecurityError(ValueError):
    """Raised when a runtime binding violates Tier-1 or Tier-2 security policies."""

    def __init__(self, message: str, tier: int, category: str) -> None:
        super().__init__(message)
        self.tier = tier
        self.category = category


@dataclass
class SecurityPolicy:
    """Schema-aware allowlist & policy configuration for Tier-2 verification (fail-closed)."""

    allowed_tables: Set[str] = field(default_factory=set)
    allowed_columns: Set[str] = field(default_factory=set)  # unqualified or table.col (lowercase)
    table_columns: Dict[str, Set[str]] = field(default_factory=dict)  # table -> {col, ...}
    denied_tables: Set[str] = field(default_factory=set)
    denied_columns: Set[str] = field(default_factory=set)
    allowed_functions: Set[str] = field(default_factory=lambda: set(DEFAULT_SAFE_FUNCTIONS))
    allowed_comp_ops: Set[str] = field(default_factory=lambda: set(ALLOWED_COMP_OPS))
    allowed_logical_ops: Set[str] = field(default_factory=lambda: set(ALLOWED_LOGICAL_OPS))
    allowed_keywords: Set[str] = field(default_factory=lambda: set(ALLOWED_KEYWORDS))
    slot_allowlists: Dict[str, Set[str]] = field(default_factory=dict)
    max_block_repeats: int = 100

    def normalize(self) -> None:
        self.allowed_tables = {t.lower() for t in self.allowed_tables}
        self.allowed_columns = {c.lower() for c in self.allowed_columns}
        self.table_columns = {
            t.lower(): {c.lower() for c in cols} for t, cols in self.table_columns.items()
        }
        self.denied_tables = {t.lower() for t in self.denied_tables}
        self.denied_columns = {c.lower() for c in self.denied_columns}
        self.allowed_functions = {f.lower() for f in self.allowed_functions}
        self.allowed_comp_ops = {o.lower() for o in self.allowed_comp_ops}
        self.allowed_logical_ops = {o.lower() for o in self.allowed_logical_ops}
        self.allowed_keywords = {k.lower() for k in self.allowed_keywords}
        self.slot_allowlists = {
            k: {v.lower() for v in vals} for k, vals in self.slot_allowlists.items()
        }


class SqliteSchemaLoader:
    """Extracts table/column metadata from SQLite (analogous to DbMetaTool.java JDBC metadata)."""

    @staticmethod
    def load_policy(
        conn: sqlite3.Connection,
        denied_tables: Optional[Set[str]] = None,
        denied_columns: Optional[Set[str]] = None,
        allowed_functions: Optional[Set[str]] = None,
        slot_allowlists: Optional[Dict[str, Set[str]]] = None,
        max_block_repeats: int = 100,
    ) -> SecurityPolicy:
        cur = conn.cursor()
        tables: Set[str] = set()
        columns: Set[str] = set()
        table_cols: Dict[str, Set[str]] = {}
        denied_t = {t.lower() for t in (denied_tables or set())}
        denied_c = {c.lower() for c in (denied_columns or set())}

        cur.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'"
        )
        for (tbl,) in cur.fetchall():
            t_low = tbl.lower()
            if t_low in denied_t:
                continue
            tables.add(t_low)
            table_cols[t_low] = set()
            cur.execute(f'PRAGMA table_info("{tbl}")')
            for row in cur.fetchall():
                col_low = row[1].lower()
                if col_low in denied_c or f"{t_low}.{col_low}" in denied_c:
                    continue
                columns.add(col_low)
                columns.add(f"{t_low}.{col_low}")
                table_cols[t_low].add(col_low)

        policy = SecurityPolicy(
            allowed_tables=tables,
            allowed_columns=columns,
            table_columns=table_cols,
            denied_tables=denied_t,
            denied_columns=denied_c,
            allowed_functions=allowed_functions if allowed_functions is not None else set(DEFAULT_SAFE_FUNCTIONS),
            slot_allowlists=slot_allowlists or {},
            max_block_repeats=max_block_repeats,
        )
        policy.normalize()
        return policy


class Tier1LexicalValidator:
    """Tier-1: Strict single-token lexical & syntactic category isolation."""

    @staticmethod
    def validate_block_count(count: object, max_repeats: int = 100) -> int:
        if isinstance(count, bool) or not isinstance(count, int):
            raise DsqlSecurityError(
                f"Tier-1: Block repeat count must be int, got {type(count).__name__}",
                tier=1,
                category="Block",
            )
        if count < 0 or count > max_repeats:
            raise DsqlSecurityError(
                f"Tier-1: Block repeat count {count} out of bounds [0, {max_repeats}]",
                tier=1,
                category="Block",
            )
        return count

    @staticmethod
    def validate_word(value: object, category: WordCategory) -> str:
        if not isinstance(value, str) or not value:
            raise DsqlSecurityError(
                f"Tier-1: Variable Word ({category.value}) must be a non-empty string",
                tier=1,
                category=category.value,
            )

        if any(c in value for c in (" ", "\t", "\n", "\r", "'", '"', ";", "(", ")", ",")):
            raise DsqlSecurityError(
                f"Tier-1: Illegal SQL metacharacter in {category.value}: {value!r}",
                tier=1,
                category=category.value,
            )
        if "--" in value or "/*" in value or "*/" in value:
            raise DsqlSecurityError(
                f"Tier-1: Comment sequence forbidden in {category.value}: {value!r}",
                tier=1,
                category=category.value,
            )

        low = value.lower()
        if category == WordCategory.COMP:
            if low not in ALLOWED_COMP_OPS:
                raise DsqlSecurityError(
                    f"Tier-1: Invalid comparison operator: {value!r}", tier=1, category="Comp"
                )
            return value

        if category == WordCategory.LOGICAL:
            if low not in ALLOWED_LOGICAL_OPS:
                raise DsqlSecurityError(
                    f"Tier-1: Invalid logical operator: {value!r}", tier=1, category="Logical"
                )
            return value

        if category == WordCategory.KEYWORD:
            if low not in ALLOWED_KEYWORDS:
                raise DsqlSecurityError(
                    f"Tier-1: Invalid SQL keyword: {value!r}", tier=1, category="Keyword"
                )
            return value

        if category == WordCategory.FIELD:
            if not QUALIFIED_FIELD_RE.match(value):
                raise DsqlSecurityError(
                    f"Tier-1: Invalid field identifier: {value!r}", tier=1, category="Field"
                )
            return value

        if category in (WordCategory.TABLE, WordCategory.FUNCTION):
            if not SINGLE_IDENT_RE.match(value):
                raise DsqlSecurityError(
                    f"Tier-1: Invalid {category.value} identifier: {value!r}",
                    tier=1,
                    category=category.value,
                )
            return value

        raise DsqlSecurityError(f"Tier-1: Unsupported category {category}", tier=1, category=str(category))


class Tier2SchemaPolicyValidator:
    """Tier-2: Strict fail-closed, conjunctive, query-scope & alias-aware verification."""

    @staticmethod
    def _col_allowed_globally(resolved_tbl: str, col_only: str, raw_low: str, policy: SecurityPolicy) -> bool:
        """Enforce global allowed_tables and allowed_columns conjunctively with metadata."""
        if not policy.allowed_tables or resolved_tbl not in policy.allowed_tables:
            return False
        if not policy.allowed_columns:
            return False
        return (
            f"{resolved_tbl}.{col_only}" in policy.allowed_columns
            or raw_low in policy.allowed_columns
            or col_only in policy.allowed_columns
        )

    @staticmethod
    def validate_word(
        value: str,
        category: WordCategory,
        ref_name: str,
        policy: SecurityPolicy,
        referenced_tables: Tuple[str, ...] = (),
        alias_map: Optional[Dict[str, str]] = None,
    ) -> str:
        low = value.lower()
        aliases = alias_map or {}

        # 1. Per-slot allowlist restriction (conjunctive: never bypasses deny or global schema)
        if ref_name in policy.slot_allowlists:
            if low not in policy.slot_allowlists[ref_name]:
                raise DsqlSecurityError(
                    f"Tier-2: Value {value!r} not in slot allowlist for {ref_name}",
                    tier=2,
                    category=category.value,
                )

        # 2. Category-specific fail-closed, deny-first, conjunctive verification
        if category == WordCategory.TABLE:
            if low in policy.denied_tables or not policy.allowed_tables or low not in policy.allowed_tables:
                raise DsqlSecurityError(
                    f"Tier-2: Unauthorized table {value!r}", tier=2, category="Table"
                )
            if policy.table_columns and low not in policy.table_columns:
                raise DsqlSecurityError(
                    f"Tier-2: Table {value!r} not present in loaded schema metadata",
                    tier=2,
                    category="Table",
                )
            return value

        if category == WordCategory.FIELD:
            if not referenced_tables:
                raise DsqlSecurityError(
                    f"Tier-2: Fail-closed — cannot verify field {value!r} without resolvable query table scope",
                    tier=2,
                    category="Field",
                )
            if not policy.allowed_columns and not policy.table_columns:
                raise DsqlSecurityError(
                    f"Tier-2: Fail-closed — no authorized columns configured for {value!r}",
                    tier=2,
                    category="Field",
                )

            if "." in low:
                qual, col_only = low.split(".", 1)
                resolved_tbl = aliases.get(qual, qual)
                if (
                    resolved_tbl in policy.denied_tables
                    or low in policy.denied_columns
                    or col_only in policy.denied_columns
                    or f"{resolved_tbl}.{col_only}" in policy.denied_columns
                ):
                    raise DsqlSecurityError(
                        f"Tier-2: Access to sensitive/denied column {value!r} blocked",
                        tier=2,
                        category="Field",
                    )
                if resolved_tbl not in referenced_tables:
                    raise DsqlSecurityError(
                        f"Tier-2: Qualified table {resolved_tbl!r} not in query scope {referenced_tables}",
                        tier=2,
                        category="Field",
                    )
                if policy.table_columns:
                    if resolved_tbl not in policy.table_columns or col_only not in policy.table_columns[resolved_tbl]:
                        raise DsqlSecurityError(
                            f"Tier-2: Column {value!r} not authorized on table {resolved_tbl!r}",
                            tier=2,
                            category="Field",
                        )
                if not Tier2SchemaPolicyValidator._col_allowed_globally(resolved_tbl, col_only, low, policy):
                    raise DsqlSecurityError(
                        f"Tier-2: Column {value!r} disallowed by global table/column policy",
                        tier=2,
                        category="Field",
                    )
                return value

            # Unqualified field: must resolve to at least one authorized table in query scope
            if low in policy.denied_columns:
                raise DsqlSecurityError(
                    f"Tier-2: Access to sensitive/denied column {value!r} blocked",
                    tier=2,
                    category="Field",
                )

            scoped_ok = False
            for tbl in referenced_tables:
                if tbl in policy.denied_tables or f"{tbl}.{low}" in policy.denied_columns:
                    continue
                meta_ok = (not policy.table_columns) or (
                    tbl in policy.table_columns and low in policy.table_columns[tbl]
                )
                glob_ok = Tier2SchemaPolicyValidator._col_allowed_globally(tbl, low, low, policy)
                if meta_ok and glob_ok:
                    scoped_ok = True
                    break

            if not scoped_ok:
                raise DsqlSecurityError(
                    f"Tier-2: Column {value!r} not authorized in query table scope {referenced_tables}",
                    tier=2,
                    category="Field",
                )
            return value

        if category == WordCategory.FUNCTION:
            if not policy.allowed_functions or low not in policy.allowed_functions:
                raise DsqlSecurityError(
                    f"Tier-2: Unauthorized/dangerous SQL function {value!r}",
                    tier=2,
                    category="Function",
                )
            return value

        if category == WordCategory.COMP and low not in policy.allowed_comp_ops:
            raise DsqlSecurityError(f"Tier-2: Operator {value!r} disallowed by policy", tier=2, category="Comp")

        if category == WordCategory.LOGICAL and low not in policy.allowed_logical_ops:
            raise DsqlSecurityError(f"Tier-2: Logical op {value!r} disallowed by policy", tier=2, category="Logical")

        if category == WordCategory.KEYWORD and low not in policy.allowed_keywords:
            raise DsqlSecurityError(f"Tier-2: Keyword {value!r} disallowed by policy", tier=2, category="Keyword")

        return value
