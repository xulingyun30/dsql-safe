"""Unit tests for Tier-2 fail-closed authorization, query-scope alias checks, and 3-branch query family."""

from __future__ import annotations

import sqlite3
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dsql import DsqlEngine, DsqlSecurityError, SecurityPolicy, SqliteSchemaLoader


class TestTier2FailClosedAndScope(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.executescript(
            """
            CREATE TABLE t_document (doc_id INTEGER, title TEXT, unit_code TEXT, created_at TEXT);
            CREATE TABLE t_workflow (doc_id INTEGER, flow_flag TEXT, assignee TEXT);
            CREATE TABLE t_user (user_id INTEGER, username TEXT, password_hash TEXT);
            CREATE TABLE sys_audit_log (log_id INTEGER, secret_token TEXT);
            INSERT INTO t_document VALUES (1, 'Annual report', 'U01', '2026-02-01'), (2, 'Budget plan', 'U01', '2026-03-01');
            INSERT INTO t_workflow VALUES (1, NULL, 'alice'), (2, NULL, 'alice');
            INSERT INTO t_user VALUES (1, 'alice', 'HASH_999');
            INSERT INTO sys_audit_log VALUES (1, 'TOP_SECRET');
            """
        )

    def tearDown(self) -> None:
        self.conn.close()

    def test_empty_allowlists_fail_closed(self) -> None:
        eng = DsqlEngine(SecurityPolicy(), enable_tier2=True)
        with self.assertRaises(DsqlSecurityError):
            eng.generate("SELECT #c:doc_id FROM t_document")
        with self.assertRaises(DsqlSecurityError):
            eng.generate("SELECT doc_id FROM #t:t_document")

    def test_deny_overrides_slot_allowlist(self) -> None:
        policy = SqliteSchemaLoader.load_policy(
            self.conn,
            denied_tables={"sys_audit_log"},
            denied_columns={"password_hash"},
            slot_allowlists={"word1c": {"password_hash", "username"}, "word1t": {"sys_audit_log", "t_user"}},
        )
        eng = DsqlEngine(policy, enable_tier2=True)
        with self.assertRaises(DsqlSecurityError):
            eng.generate("SELECT #c:username FROM t_user", words={"c": "password_hash"})
        with self.assertRaises(DsqlSecurityError):
            eng.generate("SELECT user_id FROM #t:t_user", words={"t": "sys_audit_log"})

    def test_field_scope_rejects_out_of_scope_column(self) -> None:
        policy = SqliteSchemaLoader.load_policy(self.conn, denied_columns={"password_hash"})
        eng = DsqlEngine(policy, enable_tier2=True)
        # 'username' exists in t_user, NOT in t_document -> rejected in t_document query scope!
        with self.assertRaises(DsqlSecurityError):
            eng.generate("SELECT #c:doc_id FROM t_document", words={"c": "username"})
        # Alias 'b' resolves to t_document -> 'b.title' allowed, 'b.username' rejected!
        bound = eng.generate("SELECT #c:b.doc_id FROM t_document b", words={"c": "b.title"})
        self.assertEqual(self.conn.execute(bound.sql, bound.params).fetchall(), [("Annual report",), ("Budget plan",)])
        with self.assertRaises(DsqlSecurityError):
            eng.generate("SELECT #c:b.doc_id FROM t_document b", words={"c": "b.username"})

    def test_three_branch_query_family_equivalence(self) -> None:
        policy = SqliteSchemaLoader.load_policy(self.conn)
        eng = DsqlEngine(policy, enable_tier2=True)
        tpl = (
            "SELECT {#proj:b.doc_id}ProjCols {,#extraCol:b.title}ExtraCols "
            "{COUNT(*)}CountAgg {COUNT(#numCol:b.doc_id)}NumAgg "
            "FROM t_document b LEFT JOIN t_workflow a ON b.doc_id = a.doc_id "
            "WHERE a.flow_flag IS NULL AND b.unit_code = ?unitCode AND a.assignee = ?assignee "
            "{AND b.title LIKE ?lkTitle}FilterTitle "
            "{ORDER BY #sortCol:b.created_at #sortDir:DESC}OrderClause"
        )
        v = {"unitCode": "U01", "assignee": "alice"}
        # Branch 1: List
        b_list = eng.generate(
            tpl, variables=v,
            blocks={
                "ProjCols": [{"words": {"proj": "b.doc_id"}}],
                "ExtraCols": [{"words": {"extraCol": "b.title"}}, {"words": {"extraCol": "b.created_at"}}],
                "FilterTitle": [{"variables": {"lkTitle": "%report%"}}],
                "OrderClause": [{"words": {"sortCol": "b.created_at", "sortDir": "DESC"}}],
            },
        )
        self.assertEqual(self.conn.execute(b_list.sql, b_list.params).fetchall(), [(1, "Annual report", "2026-02-01")])
        # Branch 2: Count
        b_cnt = eng.generate(tpl, variables=v, blocks={"CountAgg": 1})
        self.assertEqual(self.conn.execute(b_cnt.sql, b_cnt.params).fetchall(), [(2,)])
        # Branch 3: Num
        b_num = eng.generate(tpl, variables=v, blocks={"NumAgg": [{"words": {"numCol": "b.doc_id"}}]})
        self.assertEqual(self.conn.execute(b_num.sql, b_num.params).fetchall(), [(2,)])

    def test_schema_qualified_base_table_and_alias(self) -> None:
        policy = SqliteSchemaLoader.load_policy(self.conn)
        eng = DsqlEngine(policy, enable_tier2=True)
        b1 = eng.generate(
            "SELECT #field:d.title FROM main.t_document d ORDER BY d.doc_id",
            words={"field": "d.title"},
        )
        self.assertEqual(
            self.conn.execute(b1.sql, b1.params).fetchall(),
            [("Annual report",), ("Budget plan",)],
        )
        b2 = eng.generate(
            'SELECT #field:d.title FROM "main"."t_document" AS d WHERE d.doc_id = ?id',
            variables={"id": 1},
            words={"field": "d.title"},
        )
        self.assertEqual(self.conn.execute(b2.sql, b2.params).fetchall(), [("Annual report",)])
        # Non-main schemas (e.g., temp / attached DBs) are outside single-schema scope -> fail closed
        with self.assertRaises(DsqlSecurityError):
            eng.generate(
                "SELECT #field:d.title FROM temp.t_document d",
                words={"field": "d.title"},
            )

    def test_variable_default_literals(self) -> None:
        from dsql.parser import DsqlSyntaxError

        policy = SqliteSchemaLoader.load_policy(self.conn)
        eng = DsqlEngine(policy, enable_tier2=True)
        cases = [
            ("SELECT ?v:'memo'", [("memo",)]),
            ("SELECT ?v:-2.5", [(-2.5,)]),
            ("SELECT ?v:NULL", [(None,)]),
            ("SELECT ?v:TRUE", [(1,)]),
            ("SELECT ?v:FALSE", [(0,)]),
            ("SELECT ?v:1e3", [(1000.0,)]),
            ("SELECT ?.5", [(0.5,)]),
            ("SELECT ?-.5", [(-0.5,)]),
            ("SELECT ?:.5", [(0.5,)]),
            ("SELECT ?:-.5", [(-0.5,)]),
        ]
        for tpl, expected in cases:
            b = eng.generate(tpl)
            self.assertEqual(self.conn.execute(b.sql, b.params).fetchall(), expected)
        for bad in ("SELECT ?v:1e", "SELECT ?v:12abc"):
            with self.assertRaises(DsqlSyntaxError):
                eng.generate(bad)


if __name__ == "__main__":
    unittest.main()
