"""RQ3 Benchmark: Multi-Trial Runtime SQL Generation Latency (Cold Parse vs. Cached AST).

Measures SQL generation time only (excluding DB execution) over 3 independent trials
(200 warmup + 2,000 timed iterations per trial) with accurate JOIN & slot counts.
"""

from __future__ import annotations

import csv
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dsql import DsqlEngine, SecurityPolicy


def build_queries() -> Dict[str, Dict[str, Any]]:
    return {
        "Simple (0 joins, 3 slots)": {
            "dsql": "SELECT doc_id, title FROM t_document WHERE owner = ?owner ORDER BY #sortCol:doc_id #sortDir:ASC",
            "vars": {"owner": "alice"},
            "words": {"sortCol": "title", "sortDir": "DESC"},
            "blocks": {},
        },
        "Medium (1 join, 6 slots)": {
            "dsql": (
                "SELECT b.doc_id, b.title FROM t_document b LEFT JOIN t_workflow a ON b.doc_id = a.doc_id "
                "WHERE b.unit_code = ?unit {AND b.title LIKE ?lkTitle}B1 {AND b.status #op:= ?st}B2 "
                "{ORDER BY #sortCol:b.created_at #sortDir:DESC}B3"
            ),
            "vars": {"unit": "U01"},
            "words": {},
            "blocks": {
                "B1": [{"variables": {"lkTitle": "%report%"}}],
                "B2": [{"words": {"op": "="}, "variables": {"st": "OPEN"}}],
                "B3": [{"words": {"sortCol": "b.created_at", "sortDir": "DESC"}}],
            },
        },
        "Complex (3 joins, 15 slots)": {
            "dsql": (
                "SELECT b.doc_id, b.title, u.username FROM t_document b "
                "LEFT JOIN t_workflow a ON b.doc_id = a.doc_id "
                "LEFT JOIN t_user u ON a.assignee = u.username "
                "LEFT JOIN t_org o ON u.dept = o.org_code "
                "WHERE b.unit_code = ?unit "
                "{AND #f1:b.status #op1:= ?v1}C1 "
                "{AND #f2:b.title #op2:LIKE ?v2}C2 "
                "{AND #f3:u.dept #op3:= ?v3}C3 "
                "{AND #f4:b.created_at #op4:>= ?v4}C4 "
                "{ORDER BY #sortCol:b.created_at #sortDir:DESC}Ord"
            ),
            "vars": {"unit": "U01"},
            "words": {},
            "blocks": {
                "C1": [{"words": {"f1": "b.status", "op1": "="}, "variables": {"v1": "OPEN"}}],
                "C2": [{"words": {"f2": "b.title", "op2": "LIKE"}, "variables": {"v2": "%plan%"}}],
                "C3": [{"words": {"f3": "u.dept", "op3": "="}, "variables": {"v3": "eng"}}],
                "C4": [{"words": {"f4": "b.created_at", "op4": ">="}, "variables": {"v4": "2026-01-01"}}],
                "Ord": [{"words": {"sortCol": "b.created_at", "sortDir": "DESC"}}],
            },
        },
    }


def measure_trial_us(fn, iterations: int = 2000, warmup: int = 200) -> Dict[str, float]:
    for _ in range(warmup):
        fn()
    samples: List[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        samples.append((t1 - t0) / 1000.0)
    samples.sort()
    return {
        "mean_us": statistics.mean(samples),
        "p50_us": samples[int(iterations * 0.50)],
        "p99_us": samples[int(iterations * 0.99)],
    }


def run_benchmark(trials: int = 3) -> List[Dict[str, Any]]:
    policy = SecurityPolicy(
        allowed_tables={"t_document", "t_workflow", "t_user", "t_org"},
        table_columns={
            "t_document": {"doc_id", "title", "status", "owner", "created_at", "unit_code"},
            "t_workflow": {"doc_id", "flow_flag", "assignee"},
            "t_user": {"username", "dept"},
            "t_org": {"org_code"},
        },
        allowed_columns={
            "doc_id", "title", "status", "owner", "created_at", "unit_code",
            "t_document.doc_id", "t_document.title", "t_document.status", "t_document.created_at",
            "t_user.dept", "t_user.username", "t_workflow.assignee", "t_org.org_code",
        },
    )
    eng_cold = DsqlEngine(policy=policy, enable_tier2=True, enable_cache=False)
    eng_t1 = DsqlEngine(policy=policy, enable_tier2=False, enable_cache=True)
    eng_full = DsqlEngine(policy=policy, enable_tier2=True, enable_cache=True)

    queries = build_queries()
    rows: List[Dict[str, Any]] = []

    for tier_name, q in queries.items():
        dsql_str = q["dsql"]
        eng_t1.compile(dsql_str)
        eng_full.compile(dsql_str)

        for mode, fn in [
            ("DSQL_Cold_Parse+T1+T2", lambda: eng_cold.generate(dsql_str, q["vars"], q["words"], q["blocks"])),
            ("DSQL_Cached_AST+T1", lambda: eng_t1.generate(dsql_str, q["vars"], q["words"], q["blocks"])),
            ("DSQL_Cached_AST+T1+T2", lambda: eng_full.generate(dsql_str, q["vars"], q["words"], q["blocks"])),
        ]:
            trial_res = [measure_trial_us(fn, iterations=2000, warmup=200) for _ in range(trials)]
            med_mean = statistics.median(r["mean_us"] for r in trial_res)
            med_p50 = statistics.median(r["p50_us"] for r in trial_res)
            p99_min = min(r["p99_us"] for r in trial_res)
            p99_max = max(r["p99_us"] for r in trial_res)
            rows.append(
                {
                    "Complexity": tier_name,
                    "Mode": mode,
                    "Median_Mean_us": f"{med_mean:.2f}",
                    "Median_P50_us": f"{med_p50:.2f}",
                    "P99_Range_us": f"{p99_min:.2f}-{p99_max:.2f}",
                    "Derived_Throughput_ops_s": f"{1_000_000.0 / med_mean:.0f}",
                }
            )

    out_dir = ROOT / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "table4_rq3_performance.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Complexity", "Mode", "Median_Mean_us", "Median_P50_us",
                "P99_Range_us", "Derived_Throughput_ops_s",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    return rows


if __name__ == "__main__":
    rows = run_benchmark()
    print("=== RQ3: 3-Trial SQL Generation Overhead (Table 4) ===")
    for r in rows:
        print(r)
