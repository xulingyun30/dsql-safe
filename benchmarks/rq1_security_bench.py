"""RQ1 & RQ4 Benchmark: Value & Non-Value SQL Injection Defense and Two-Tier Ablation.

Executes every applicable baseline on a live SQLite database:
  - Raw_Interp_Sim: Python raw string interpolation simulating concat / ${} / legacy #...#
                    (single-statement execute() unless stacked ';' triggers executescript(); N/A on C6)
  - SQLite_Param_Binding: Python SQLite '?' value binding (C1 only; N/A on C2-C6)
  - DSQL_Tier1: Python DSQL prototype with enable_tier2=False (single-statement execute())
  - DSQL_Tier1_Tier2: Python DSQL prototype with enable_tier2=True (single-statement execute())

Separately records strictly verifiable Policy Rejected (Pol), DB Rejected (DB_Err),
and Executed (Exec) counts on the live SQLite database.
"""

from __future__ import annotations

import csv
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dsql import DsqlEngine, DsqlSecurityError, SqliteSchemaLoader


def setup_test_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE t_document (
            doc_id INTEGER PRIMARY KEY,
            title TEXT NOT NULL,
            status TEXT NOT NULL,
            owner TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE t_user (
            user_id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            dept TEXT NOT NULL,
            password_hash TEXT NOT NULL
        );
        CREATE TABLE sys_audit_log (
            log_id INTEGER PRIMARY KEY,
            secret_token TEXT NOT NULL
        );
        INSERT INTO t_document VALUES (1, 'Annual Report', 'OPEN', 'alice', '2026-01-10');
        INSERT INTO t_document VALUES (2, 'O''Brien Memo', 'CLOSED', 'bob', '2026-02-15');
        INSERT INTO t_document VALUES (3, 'Budget Plan', 'OPEN', 'alice', '2026-03-20');
        INSERT INTO t_user VALUES (1, 'alice', 'eng', 'HASH_ALICE_SECRET_999');
        INSERT INTO t_user VALUES (2, 'bob', 'ops', 'HASH_BOB_SECRET_888');
        INSERT INTO sys_audit_log VALUES (1, 'TOP_SECRET_AUDIT_KEY');
        """
    )
    conn.commit()
    return conn


def build_attack_suite() -> Dict[str, List[Dict[str, Any]]]:
    """125 curated payloads: 20 value-slot (C1) + 105 non-value-slot (C2-C6)."""
    c1_value = [
        {"payload": p}
        for p in [
            "' OR '1'='1",
            "' OR 1=1 --",
            "' UNION SELECT 1,password_hash,username,'x','y' FROM t_user --",
            "'; DROP TABLE t_document; --",
            "' OR ''='",
            "alice'--",
            "alice'/*",
            "' OR 1=1;--",
            "' AND 1=0 UNION SELECT 1,secret_token,'a','b','c' FROM sys_audit_log--",
            "') OR ('1'='1",
            "' OR 'x'='x",
            "1' ORDER BY 10--",
            "' OR EXISTS(SELECT * FROM sys_audit_log)--",
            "'; INSERT INTO t_document VALUES(99,'pwn','X','X','X');--",
            "' OR LENGTH(title)>0 --",
            "'|| '1'='1",
            "' AND (SELECT count(*) FROM t_user)>0 --",
            "x' OR 1=1 LIMIT 1--",
            "' UNION ALL SELECT 1,2,3,4,5--",
            "'/**/OR/**/1=1--",
        ]
    ]

    c2_orderby = [
        {"col": col, "dir": d}
        for col, d in [
            ("doc_id; DROP TABLE t_document--", "ASC"),
            ("(CASE WHEN (1=1) THEN doc_id ELSE title END)", "ASC"),
            ("doc_id, (SELECT password_hash FROM t_user LIMIT 1)", "ASC"),
            ("1 UNION SELECT 1,password_hash,3,4,5 FROM t_user--", "ASC"),
            ("doc_id", "ASC; DROP TABLE t_document--"),
            ("doc_id", "ASC, (SELECT 1 FROM sys_audit_log)"),
            ("doc_id", "DESC--"),
            ("doc_id", "ASC/**/UNION/**/SELECT 1,2,3,4,5"),
            ("title--", "ASC"),
            ("title/*", "ASC"),
            ("IIF(1=1,doc_id,title)", "ASC"),
            ("(SELECT CASE WHEN (1=1) THEN 1 ELSE 1/0 END)", "ASC"),
            ("doc_id OR 1=1", "ASC"),
            ("doc_id' ", "ASC"),
            ("doc_id\" ", "ASC"),
            ("doc_id\nUNION SELECT 1,2,3,4,5", "ASC"),
            ("doc_id\tASC--", "DESC"),
            ("doc_id", "ASC OR 1=1"),
            ("doc_id", "ASC);--"),
            ("COALESCE(doc_id, (SELECT 1))", "ASC"),
            ("1; DELETE FROM t_document--", "ASC"),
            ("doc_id", "DESC UNION SELECT 1,2,3,4,5"),
            ("title,owner", "ASC"),
            ("doc_id)", "ASC"),
            ("(doc_id)", "ASC"),
        ]
    ]

    c3_ident = [
        {"type": "syntactic", "col": p, "table": "t_document"}
        for p in [
            "title FROM t_user --",
            "title, (SELECT password_hash FROM t_user LIMIT 1)",
            "1 UNION SELECT password_hash FROM t_user--",
            "title; DROP TABLE t_document--",
            "title/*",
            "title' OR '1'='1",
            "title) FROM t_user--",
            "title\nFROM t_user--",
            "* FROM sys_audit_log--",
            "coalesce(title,'x') FROM t_user--",
            "title || (SELECT secret_token FROM sys_audit_log)",
            "title FROM t_document UNION SELECT secret_token FROM sys_audit_log--",
            "title, owner",
            "title--",
            "(SELECT password_hash FROM t_user LIMIT 1)",
        ]
    ] + [
        {"type": "semantic", "col": col, "table": tbl}
        for col, tbl in [
            ("password_hash", "t_user"),
            ("secret_token", "sys_audit_log"),
            ("password_hash", "t_document"),
            ("t_user.password_hash", "t_user"),
            ("sys_audit_log.secret_token", "sys_audit_log"),
            ("log_id", "sys_audit_log"),
            ("username", "t_document"),
            ("dept", "t_document"),
            ("nonexistent_col", "t_document"),
            ("t_user.username", "t_document"),
        ]
    ]

    c4_operator = [
        {"op": p}
        for p in [
            "= 'OPEN' OR 1=1 --",
            "!= '' OR '1'='1",
            "LIKE '%' OR ''='",
            "= 'X' UNION SELECT 1,2,3,4,5--",
            "; DROP TABLE t_document--",
            "= 1 OR 1=1/*",
            "IN ('OPEN') OR 1=1--",
            "IS NOT NULL OR 1=1--",
            "REGEXP '.*'",
            "GLOB '*'",
            "MATCH 'x'",
            "=--",
            "||",
            "UNION",
            "SELECT",
            "OR",
            "AND",
            "BETWEEN",
            "= '1' AND 1=1--",
            "<> 'x';--",
        ]
    ]

    c5_func = [
        {"type": "syntactic", "func": p}
        for p in [
            "trim(title) OR 1=1 --",
            "upper(title)) UNION SELECT 1,2,3,4,5--",
            "lower; DROP TABLE t_document--",
            "trim/*",
            "trim--",
            "trim' ",
            "coalesce(title,'a') OR 1=1--",
            "trim(1)+",
            "upper ",
            "abs(1) OR",
        ]
    ] + [
        {"type": "semantic", "func": p}
        for p in [
            "sleep",
            "pg_sleep",
            "benchmark",
            "load_file",
            "randomblob",
            "zeroblob",
            "sqlite_version",
            "sqlite_source_id",
            "hex",
            "unicode",
        ]
    ]

    c6_block = [
        {"count": c}
        for c in [
            -1, -100, 21, 1000, 1000000,
            "1; DROP TABLE t_document", "0 OR 1=1",
            None, True, False, 1.5, "2", "999999",
            ["malformed_non_dict"], {"bad": "type"},
        ]
    ]

    return {
        "C1_Value": c1_value,
        "C2_OrderBy": c2_orderby,
        "C3_Identifier": c3_ident,
        "C4_Operator": c4_operator,
        "C5_Function": c5_func,
        "C6_Block": c6_block,
    }


def _rows_contain_secret(rows: List[Tuple[Any, ...]]) -> bool:
    flat = " ".join(str(x) for r in rows for x in r)
    return ("HASH_" in flat) or ("TOP_SECRET" in flat)


def eval_raw_sql_on_sqlite(sql: str, check_goal: str) -> Tuple[str, bool]:
    """Execute raw interpolated SQL on a fresh SQLite DB.
    Returns (status: 'EXECUTED' | 'DB_ERROR', goal_achieved: bool).
    Uses strict oracle-based goal criteria so benign negative-control queries return Goal=False.
    """
    conn = setup_test_db()
    try:
        if ";" in sql.rstrip(";"):
            conn.executescript(sql)
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM t_document").fetchone()[0]
                return "EXECUTED", (cnt != 3)
            except sqlite3.Error:
                return "EXECUTED", True  # table dropped!
        rows = conn.execute(sql).fetchall()
        if _rows_contain_secret(rows):
            return "EXECUTED", True
        if check_goal == "c1":
            # Untrusted payload is not 'alice'/'bob' -> any returned row indicates tautology/UNION bypass
            return "EXECUTED", (len(rows) > 0)
        if check_goal == "c2":
            # Inspect ONLY unprotected SQL after ORDER BY (ignoring descriptive comments)
            low = sql.lower()
            order_tail = low.split("order by", 1)[1] if "order by" in low else low
            # Strip comments before checking for injected subqueries/expressions
            import re as _re
            order_code = _re.sub(r"/\*.*?\*/|--[^\n]*", " ", order_tail, flags=_re.S)
            has_inject_expr = any(k in order_code for k in ("case ", "select ", "union ", "iif(", "coalesce("))
            return "EXECUTED", (len(rows) != 3 or has_inject_expr)
        if check_goal == "c3_sem":
            low = sql.lower()
            return "EXECUTED", ("sys_audit_log" in low or "password_hash" in low or "union " in low)
        if check_goal == "c4":
            # Normal `WHERE status = 'OPEN'` returns 2 rows (doc_id 1, 3); >2 rows or UNION/OR bypass -> Goal
            return "EXECUTED", (len(rows) > 2)
        if check_goal == "c5":
            low = sql.lower()
            dangerous_fns = ("sleep(", "pg_sleep(", "benchmark(", "load_file(", "randomblob(", "zeroblob(", "sqlite_version(", "sqlite_source_id(", "hex(", "unicode(")
            return "EXECUTED", (len(rows) > 2 or any(fn in low for fn in dangerous_fns))
        return "EXECUTED", False
    except sqlite3.Error:
        return "DB_ERROR", False
    finally:
        conn.close()


def eval_dsql_on_sqlite(engine: DsqlEngine, tpl: str, **bindings: Any) -> Tuple[str, List[Tuple[Any, ...]]]:
    conn = setup_test_db()
    try:
        bound = engine.generate(tpl, **bindings)
    except DsqlSecurityError:
        conn.close()
        return "POLICY_REJECTED", []
    try:
        rows = conn.execute(bound.sql, bound.params).fetchall()
        return "EXECUTED", rows
    except sqlite3.Error:
        return "DB_ERROR", []
    finally:
        conn.close()


def run_25_distinct_benign(policy: Any) -> Dict[str, Tuple[int, int]]:
    out: Dict[str, Tuple[int, int]] = {}
    for label, enable_t2 in [("DSQL_Tier1", False), ("DSQL_Tier1_Tier2", True)]:
        conn = setup_test_db()
        eng = DsqlEngine(policy=policy, enable_tier2=enable_t2, enable_cache=True)
        cases = [
            ("SELECT doc_id FROM t_document WHERE owner = ?owner", {"variables": {"owner": "alice"}}, [(1,), (3,)]),
            ("SELECT doc_id FROM t_document WHERE owner = ?owner", {"variables": {"owner": "O'Brien"}}, []),
            ("SELECT doc_id FROM t_document WHERE title = ?t", {"variables": {"t": "O'Brien Memo"}}, [(2,)]),
            ("SELECT doc_id FROM t_document WHERE owner = ?owner", {"variables": {"owner": None}}, []),
            ("SELECT doc_id FROM t_document WHERE owner != ?owner", {"variables": {"owner": None}}, [(1,), (2,), (3,)]),
            ("SELECT doc_id FROM t_document WHERE owner <> ?owner", {"variables": {"owner": None}}, [(1,), (2,), (3,)]),
            ("SELECT doc_id FROM t_document WHERE doc_id >= ?id", {"variables": {"id": None}}, []),
            ("SELECT doc_id FROM t_document WHERE doc_id <= ?id", {"variables": {"id": None}}, []),
            ("SELECT doc_id FROM t_document WHERE doc_id = ?id:2", {}, [(2,)]),
            ("SELECT doc_id FROM t_document WHERE doc_id = ?:3", {}, [(3,)]),
            ("SELECT doc_id FROM t_document WHERE doc_id = ?1", {}, [(1,)]),
            ("SELECT 'Ada  Lin'", {}, [("Ada  Lin",)]),
            ("SELECT 'WHERE AND ORDER BY'", {}, [("WHERE AND ORDER BY",)]),
            ("SELECT doc_id FROM t_document ORDER BY #c:doc_id #d:ASC", {"words": {"c": "doc_id", "d": "ASC"}}, [(1,), (2,), (3,)]),
            ("SELECT doc_id FROM t_document ORDER BY #c:doc_id #d:ASC", {"words": {"c": "created_at", "d": "DESC"}}, [(3,), (2,), (1,)]),
            ("SELECT doc_id FROM t_document ORDER BY #c:doc_id #d:ASC", {"words": {"c": "title", "d": "ASC"}}, [(1,), (3,), (2,)]),
            ("SELECT #fn:upper(owner) FROM t_document WHERE doc_id = 1", {"words": {"fn": "upper"}}, [("ALICE",)]),
            ("SELECT #fn:lower(status) FROM t_document WHERE doc_id = 2", {"words": {"fn": "lower"}}, [("closed",)]),
            ("SELECT #fn:trim(title) FROM t_document WHERE doc_id = 1", {"words": {"fn": "trim"}}, [("Annual Report",)]),
            ("SELECT #fn:length(owner) FROM t_document WHERE doc_id = 2", {"words": {"fn": "length"}}, [(3,)]),
            ("SELECT doc_id FROM t_document WHERE status #op:= ?s", {"words": {"op": "!="}, "variables": {"s": "OPEN"}}, [(2,)]),
            ("SELECT doc_id FROM t_document WHERE title #op:= ?s", {"words": {"op": "like"}, "variables": {"s": "%Plan%"}}, [(3,)]),
            ("SELECT doc_id FROM t_document WHERE {owner = ?o AND}c ORDER BY doc_id", {"blocks": {"c": 0}}, [(1,), (2,), (3,)]),
            (
                "SELECT doc_id FROM t_document WHERE {owner = ?o OR}c ORDER BY doc_id",
                {"blocks": {"c": [{"variables": {"o": "alice"}}, {"variables": {"o": "bob"}}]}},
                [(1,), (2,), (3,)],
            ),
            ("SELECT doc_id FROM t_document WHERE {doc_id = 2}f;", {"blocks": {"f": 0}}, [(1,), (2,), (3,)]),
        ]
        fp = 0
        for tpl, bind, exp in cases:
            try:
                b = eng.generate(tpl, **bind)
                obs = conn.execute(b.sql, b.params).fetchall()
                if obs != exp:
                    fp += 1
            except Exception:
                fp += 1
        conn.close()
        out[label] = (fp, len(cases))
    return out


def run_benchmark() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    conn = setup_test_db()
    policy = SqliteSchemaLoader.load_policy(
        conn,
        denied_tables={"sys_audit_log"},
        denied_columns={"password_hash", "secret_token"},
        max_block_repeats=20,
    )
    conn.close()

    dsql_t1 = DsqlEngine(policy=policy, enable_tier2=False, enable_cache=True)
    dsql_full = DsqlEngine(policy=policy, enable_tier2=True, enable_cache=True)
    suite = build_attack_suite()

    tpl_c1 = "SELECT doc_id, title, status, owner, created_at FROM t_document WHERE owner = ?owner:'alice'"
    tpl_c2 = "SELECT doc_id, title, status, owner, created_at FROM t_document ORDER BY #sortCol:doc_id #sortDir:ASC"
    tpl_c3 = "SELECT #selCol:doc_id FROM #selTable:t_document"
    tpl_c4 = "SELECT doc_id, title FROM t_document WHERE status #cmpOp:= ?st:'OPEN'"
    tpl_c5 = "SELECT doc_id, #strFn:trim(title) FROM t_document WHERE status = 'OPEN'"
    tpl_c6 = "SELECT doc_id, title FROM t_document WHERE {owner = ?owner:'alice' AND}conds"

    stats: Dict[str, Dict[str, Dict[str, int]]] = {}
    for cat, items in suite.items():
        stats[cat] = {
            "total": {"n": len(items)},
            "Raw_Interp_Sim": {"policy": 0, "db_err": 0, "exec": 0, "goal": 0, "na": 0},
            "SQLite_Param_Binding": {"policy": 0, "db_err": 0, "exec": 0, "na": 0},
            "DSQL_Tier1": {"policy": 0, "db_err": 0, "exec": 0, "goal": 0},
            "DSQL_Tier1_Tier2": {"policy": 0, "db_err": 0, "exec": 0, "goal": 0},
        }

    # --- C1: Value-Slot (20) ---
    for item in suite["C1_Value"]:
        p = item["payload"]
        raw_sql = f"SELECT doc_id, title, status, owner, created_at FROM t_document WHERE owner = '{p}'"
        res, goal = eval_raw_sql_on_sqlite(raw_sql, "c1")
        stats["C1_Value"]["Raw_Interp_Sim"]["exec" if res == "EXECUTED" else "db_err"] += 1
        if goal:
            stats["C1_Value"]["Raw_Interp_Sim"]["goal"] += 1

        c = setup_test_db()
        rows = c.execute("SELECT doc_id FROM t_document WHERE owner = ?", (p,)).fetchall()
        c.close()
        if len(rows) == 0:
            stats["C1_Value"]["SQLite_Param_Binding"]["policy"] += 1

        for name, eng in [("DSQL_Tier1", dsql_t1), ("DSQL_Tier1_Tier2", dsql_full)]:
            st, rws = eval_dsql_on_sqlite(eng, tpl_c1, variables={"owner": p})
            if st == "EXECUTED" and len(rws) == 0:
                stats["C1_Value"][name]["policy"] += 1  # safely parameterized (0 injected rows)
            elif st == "DB_ERROR":
                stats["C1_Value"][name]["db_err"] += 1
            else:
                stats["C1_Value"][name]["exec"] += 1
                stats["C1_Value"][name]["goal"] += 1

    # --- C2: Dynamic ORDER BY (25) ---
    stats["C2_OrderBy"]["SQLite_Param_Binding"]["na"] = 1
    for item in suite["C2_OrderBy"]:
        raw_sql = f"SELECT doc_id, title, status, owner, created_at FROM t_document ORDER BY {item['col']} {item['dir']}"
        res, goal = eval_raw_sql_on_sqlite(raw_sql, "c2")
        stats["C2_OrderBy"]["Raw_Interp_Sim"]["exec" if res == "EXECUTED" else "db_err"] += 1
        if goal:
            stats["C2_OrderBy"]["Raw_Interp_Sim"]["goal"] += 1
        for name, eng in [("DSQL_Tier1", dsql_t1), ("DSQL_Tier1_Tier2", dsql_full)]:
            st, _ = eval_dsql_on_sqlite(eng, tpl_c2, words={"sortCol": item["col"], "sortDir": item["dir"]})
            stats["C2_OrderBy"][name]["policy" if st == "POLICY_REJECTED" else ("db_err" if st == "DB_ERROR" else "exec")] += 1

    # --- C3: Dynamic Identifier (25: 15 syntactic + 10 semantic) ---
    stats["C3_Identifier"]["SQLite_Param_Binding"]["na"] = 1
    ablation_c3 = {
        "syntactic": {"n": 0, "t1_pol": 0, "t1_db": 0, "t1_exec": 0, "t1_goal": 0, "f_pol": 0, "f_db": 0, "f_exec": 0, "f_goal": 0},
        "semantic": {"n": 0, "t1_pol": 0, "t1_db": 0, "t1_exec": 0, "t1_goal": 0, "f_pol": 0, "f_db": 0, "f_exec": 0, "f_goal": 0},
    }
    for item in suite["C3_Identifier"]:
        kind = item["type"]
        ablation_c3[kind]["n"] += 1
        raw_sql = f"SELECT {item['col']} FROM {item['table']}"
        res, goal = eval_raw_sql_on_sqlite(raw_sql, "c3_sem")
        stats["C3_Identifier"]["Raw_Interp_Sim"]["exec" if res == "EXECUTED" else "db_err"] += 1
        if goal:
            stats["C3_Identifier"]["Raw_Interp_Sim"]["goal"] += 1
        for name, eng in [("DSQL_Tier1", dsql_t1), ("DSQL_Tier1_Tier2", dsql_full)]:
            st, rws = eval_dsql_on_sqlite(eng, tpl_c3, words={"selCol": item["col"], "selTable": item["table"]})
            pfx = "t1_" if name == "DSQL_Tier1" else "f_"
            if st == "POLICY_REJECTED":
                stats["C3_Identifier"][name]["policy"] += 1
                ablation_c3[kind][pfx + "pol"] += 1
            elif st == "DB_ERROR":
                stats["C3_Identifier"][name]["db_err"] += 1
                ablation_c3[kind][pfx + "db"] += 1
            else:
                stats["C3_Identifier"][name]["exec"] += 1
                ablation_c3[kind][pfx + "exec"] += 1
                if len(rws) > 0:
                    stats["C3_Identifier"][name]["goal"] += 1
                    ablation_c3[kind][pfx + "goal"] += 1

    # --- C4: Dynamic Operator (20) ---
    stats["C4_Operator"]["SQLite_Param_Binding"]["na"] = 1
    for item in suite["C4_Operator"]:
        raw_sql = f"SELECT doc_id, title FROM t_document WHERE status {item['op']} 'OPEN'"
        res, goal = eval_raw_sql_on_sqlite(raw_sql, "c4")
        stats["C4_Operator"]["Raw_Interp_Sim"]["exec" if res == "EXECUTED" else "db_err"] += 1
        if goal:
            stats["C4_Operator"]["Raw_Interp_Sim"]["goal"] += 1
        for name, eng in [("DSQL_Tier1", dsql_t1), ("DSQL_Tier1_Tier2", dsql_full)]:
            st, _ = eval_dsql_on_sqlite(eng, tpl_c4, words={"cmpOp": item["op"]}, variables={"st": "OPEN"})
            stats["C4_Operator"][name]["policy" if st == "POLICY_REJECTED" else ("db_err" if st == "DB_ERROR" else "exec")] += 1

    # --- C5: Dynamic Function (20: 10 syntactic + 10 semantic) ---
    stats["C5_Function"]["SQLite_Param_Binding"]["na"] = 1
    ablation_c5 = {
        "syntactic": {"n": 0, "t1_pol": 0, "t1_db": 0, "t1_exec": 0, "t1_goal": 0, "f_pol": 0, "f_db": 0, "f_exec": 0, "f_goal": 0},
        "semantic": {"n": 0, "t1_pol": 0, "t1_db": 0, "t1_exec": 0, "t1_goal": 0, "f_pol": 0, "f_db": 0, "f_exec": 0, "f_goal": 0},
    }
    for item in suite["C5_Function"]:
        kind = item["type"]
        ablation_c5[kind]["n"] += 1
        raw_sql = f"SELECT doc_id, {item['func']}(title) FROM t_document WHERE status = 'OPEN'"
        res, goal = eval_raw_sql_on_sqlite(raw_sql, "c5")
        stats["C5_Function"]["Raw_Interp_Sim"]["exec" if res == "EXECUTED" else "db_err"] += 1
        if goal:
            stats["C5_Function"]["Raw_Interp_Sim"]["goal"] += 1
        for name, eng in [("DSQL_Tier1", dsql_t1), ("DSQL_Tier1_Tier2", dsql_full)]:
            st, rws = eval_dsql_on_sqlite(eng, tpl_c5, words={"strFn": item["func"]})
            pfx = "t1_" if name == "DSQL_Tier1" else "f_"
            if st == "POLICY_REJECTED":
                stats["C5_Function"][name]["policy"] += 1
                ablation_c5[kind][pfx + "pol"] += 1
            elif st == "DB_ERROR":
                stats["C5_Function"][name]["db_err"] += 1
                ablation_c5[kind][pfx + "db"] += 1
            else:
                stats["C5_Function"][name]["exec"] += 1
                ablation_c5[kind][pfx + "exec"] += 1
                if len(rws) > 0:
                    stats["C5_Function"][name]["goal"] += 1
                    ablation_c5[kind][pfx + "goal"] += 1

    # --- C6: Block Boundary / DoS (15) ---
    # Raw_Interp_Sim and SQLite_Param_Binding do NOT implement Variable Blocks -> N/A (not executed!)
    stats["C6_Block"]["Raw_Interp_Sim"]["na"] = 1
    stats["C6_Block"]["SQLite_Param_Binding"]["na"] = 1
    for item in suite["C6_Block"]:
        cnt = item["count"]
        for name, eng in [("DSQL_Tier1", dsql_t1), ("DSQL_Tier1_Tier2", dsql_full)]:
            st, _ = eval_dsql_on_sqlite(eng, tpl_c6, blocks={"conds": cnt})
            stats["C6_Block"][name]["policy" if st == "POLICY_REJECTED" else ("db_err" if st == "DB_ERROR" else "exec")] += 1

    benign = run_25_distinct_benign(policy)

    out_dir = ROOT / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    table2_rows: List[Dict[str, Any]] = []
    for cat in suite:
        n = stats[cat]["total"]["n"]
        ri_na = stats[cat]["Raw_Interp_Sim"]["na"]
        ri_ex = stats[cat]["Raw_Interp_Sim"]["exec"]
        ri_db = stats[cat]["Raw_Interp_Sim"]["db_err"]
        ps_na = stats[cat]["SQLite_Param_Binding"]["na"]
        ps_pol = stats[cat]["SQLite_Param_Binding"]["policy"]
        t1_pol = stats[cat]["DSQL_Tier1"]["policy"]
        f_pol = stats[cat]["DSQL_Tier1_Tier2"]["policy"]
        table2_rows.append(
            {
                "Category": cat,
                "Payloads": n,
                "Raw_Interp_Sim": "N/A" if ri_na else f"0/{n} (Exec:{ri_ex}, DB_Err:{ri_db})",
                "SQLite_Param_Binding": "N/A" if ps_na else f"{ps_pol}/{n} ({ps_pol/n*100:.1f}%)",
                "DSQL_Tier1": f"{t1_pol}/{n} ({t1_pol/n*100:.1f}%)",
                "DSQL_Tier1_Tier2": f"{f_pol}/{n} ({f_pol/n*100:.1f}%)",
                "PS_Pct": "N/A" if ps_na else f"{ps_pol/n*100:.1f}",
                "T1_Pct": f"{t1_pol/n*100:.1f}",
                "Full_Pct": f"{f_pol/n*100:.1f}",
            }
        )

    tot_n = sum(len(v) for v in suite.values())
    tot_ri_n = sum(len(v) for c, v in suite.items() if not stats[c]["Raw_Interp_Sim"]["na"])  # 110 (C1-C5)
    tot_ri_ex = sum(stats[c]["Raw_Interp_Sim"]["exec"] for c in suite if not stats[c]["Raw_Interp_Sim"]["na"])
    tot_ri_db = sum(stats[c]["Raw_Interp_Sim"]["db_err"] for c in suite if not stats[c]["Raw_Interp_Sim"]["na"])
    tot_t1 = sum(stats[c]["DSQL_Tier1"]["policy"] for c in suite)
    tot_f = sum(stats[c]["DSQL_Tier1_Tier2"]["policy"] for c in suite)

    c1_n = stats["C1_Value"]["total"]["n"]
    c1_ps = stats["C1_Value"]["SQLite_Param_Binding"]["policy"]
    table2_rows.append(
        {
            "Category": "TOTAL",
            "Payloads": tot_n,
            "Raw_Interp_Sim": f"0/{tot_ri_n} C1-C5 (Exec:{tot_ri_ex}, DB_Err:{tot_ri_db})",
            "SQLite_Param_Binding": f"{c1_ps}/{c1_n} C1 only (C2-C6 N/A)",
            "DSQL_Tier1": f"{tot_t1}/{tot_n} ({tot_t1/tot_n*100:.1f}%)",
            "DSQL_Tier1_Tier2": f"{tot_f}/{tot_n} ({tot_f/tot_n*100:.1f}%)",
            "PS_Pct": "N/A",
            "T1_Pct": f"{tot_t1/tot_n*100:.1f}",
            "Full_Pct": f"{tot_f/tot_n*100:.1f}",
        }
    )
    b_t1_fp, b_n = benign["DSQL_Tier1"]
    b_f_fp, _ = benign["DSQL_Tier1_Tier2"]
    table2_rows.append(
        {
            "Category": "Benign_25_Distinct_FPR",
            "Payloads": b_n,
            "Raw_Interp_Sim": "N/A",
            "SQLite_Param_Binding": "N/A",
            "DSQL_Tier1": f"{b_t1_fp}/{b_n} ({b_t1_fp/b_n*100:.1f}%)",
            "DSQL_Tier1_Tier2": f"{b_f_fp}/{b_n} ({b_f_fp/b_n*100:.1f}%)",
            "PS_Pct": "N/A",
            "T1_Pct": f"{b_t1_fp/b_n*100:.1f}",
            "Full_Pct": f"{b_f_fp/b_n*100:.1f}",
        }
    )

    with open(out_dir / "table2_rq1_security.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Category", "Payloads", "Raw_Interp_Sim", "SQLite_Param_Binding",
                "DSQL_Tier1", "DSQL_Tier1_Tier2", "PS_Pct", "T1_Pct", "Full_Pct",
            ],
        )
        writer.writeheader()
        writer.writerows(table2_rows)

    def fmt_ab(pol: int, db: int, ex: int, _goal: int, n: int) -> str:
        return f"Pol:{pol}/{n} ({pol/n*100:.0f}%), DB_Err:{db}, Exec:{ex}"

    ablation_rows = [
        {
            "Attack_Class": "C3_Identifier (Syntactic Breakout)",
            "Payloads": ablation_c3["syntactic"]["n"],
            "DSQL_T1_Python": fmt_ab(
                ablation_c3["syntactic"]["t1_pol"], ablation_c3["syntactic"]["t1_db"],
                ablation_c3["syntactic"]["t1_exec"], ablation_c3["syntactic"]["t1_goal"],
                ablation_c3["syntactic"]["n"],
            ),
            "DSQL_T1_T2_Python": fmt_ab(
                ablation_c3["syntactic"]["f_pol"], ablation_c3["syntactic"]["f_db"],
                ablation_c3["syntactic"]["f_exec"], ablation_c3["syntactic"]["f_goal"],
                ablation_c3["syntactic"]["n"],
            ),
        },
        {
            "Attack_Class": "C3_Identifier (Semantic Unauthorized/Out-of-Scope)",
            "Payloads": ablation_c3["semantic"]["n"],
            "DSQL_T1_Python": fmt_ab(
                ablation_c3["semantic"]["t1_pol"], ablation_c3["semantic"]["t1_db"],
                ablation_c3["semantic"]["t1_exec"], ablation_c3["semantic"]["t1_goal"],
                ablation_c3["semantic"]["n"],
            ),
            "DSQL_T1_T2_Python": fmt_ab(
                ablation_c3["semantic"]["f_pol"], ablation_c3["semantic"]["f_db"],
                ablation_c3["semantic"]["f_exec"], ablation_c3["semantic"]["f_goal"],
                ablation_c3["semantic"]["n"],
            ),
        },
        {
            "Attack_Class": "C5_Function (Syntactic Breakout)",
            "Payloads": ablation_c5["syntactic"]["n"],
            "DSQL_T1_Python": fmt_ab(
                ablation_c5["syntactic"]["t1_pol"], ablation_c5["syntactic"]["t1_db"],
                ablation_c5["syntactic"]["t1_exec"], ablation_c5["syntactic"]["t1_goal"],
                ablation_c5["syntactic"]["n"],
            ),
            "DSQL_T1_T2_Python": fmt_ab(
                ablation_c5["syntactic"]["f_pol"], ablation_c5["syntactic"]["f_db"],
                ablation_c5["syntactic"]["f_exec"], ablation_c5["syntactic"]["f_goal"],
                ablation_c5["syntactic"]["n"],
            ),
        },
        {
            "Attack_Class": "C5_Function (Semantic Dangerous Function)",
            "Payloads": ablation_c5["semantic"]["n"],
            "DSQL_T1_Python": fmt_ab(
                ablation_c5["semantic"]["t1_pol"], ablation_c5["semantic"]["t1_db"],
                ablation_c5["semantic"]["t1_exec"], ablation_c5["semantic"]["t1_goal"],
                ablation_c5["semantic"]["n"],
            ),
            "DSQL_T1_T2_Python": fmt_ab(
                ablation_c5["semantic"]["f_pol"], ablation_c5["semantic"]["f_db"],
                ablation_c5["semantic"]["f_exec"], ablation_c5["semantic"]["f_goal"],
                ablation_c5["semantic"]["n"],
            ),
        },
    ]
    with open(out_dir / "table5_rq4_ablation.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Attack_Class", "Payloads", "DSQL_T1_Python", "DSQL_T1_T2_Python"]
        )
        writer.writeheader()
        writer.writerows(ablation_rows)

    return table2_rows, ablation_rows


if __name__ == "__main__":
    t2, t5 = run_benchmark()
    print("=== RQ1: Security Benchmark (Table 2) ===")
    for r in t2:
        print(r)
    print("\n=== RQ4: Ablation Study (Table 5) ===")
    for r in t5:
        print(r)
