"""One-command runner for all DSQL-Safe paper benchmarks (RQ1-RQ4)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from benchmarks import rq1_security_bench, rq2_workload_bench, rq3_perf_bench


def to_md_table(rows, headers) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for r in rows:
        lines.append("| " + " | ".join(str(r[h]) for h in headers) + " |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run all DSQL-Safe benchmarks (RQ1-RQ4).")
    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=None,
        help="Optional path to private enterprise SQL corpus (defaults to DSQL_CORPUS_DIR or synthetic-only fallback)",
    )
    args = parser.parse_args()

    t2, t5 = rq1_security_bench.run_benchmark()
    t3, _ = rq2_workload_bench.run_benchmark(args.corpus_dir)
    t4 = rq3_perf_bench.run_benchmark()

    md = [
        "# DSQL-Safe Benchmark Results (RQ1–RQ4)\n",
        "## Table 2 (RQ1): Value & Non-Value SQLi Defense Rate (125 Payloads + 25 Distinct Benign)\n",
        to_md_table(
            t2,
            ["Category", "Payloads", "Raw_Interp_Sim", "SQLite_Param_Binding", "DSQL_Tier1", "DSQL_Tier1_Tier2"],
        ),
        "\n## Table 5 (RQ4): Ablation Study — Python Tier-1 vs. Tier-1 + Tier-2 (Policy / DB_Err / Exec)\n",
        to_md_table(t5, ["Attack_Class", "Payloads", "DSQL_T1_Python", "DSQL_T1_T2_Python"]),
        "\n## Table 3 (RQ2): Enterprise Corpus, Heuristic Consolidation & 3-Branch SQLite Equivalence\n",
        to_md_table(t3, ["Metric", "Value"]),
        "\n## Table 4 (RQ3): Same-Process 3-Trial SQL Generation Latency (µs, excluding DB execution)\n",
        to_md_table(t4, ["Complexity", "Mode", "Median_Mean_us", "Median_P50_us", "P99_Range_us", "Derived_Throughput_ops_s"]),
        "",
    ]
    out_file = ROOT / "results" / "BENCHMARK_SUMMARY.md"
    out_file.write_text("\n".join(md), encoding="utf-8")
    print(f"All benchmarks completed! Summary written to: {out_file}")


if __name__ == "__main__":
    main()
