# dsql-safe

Reference implementation and reproducible evaluation artifact for the paper:

> **DSQL: Mitigating Non-Value SQL Injection via Grammar-Driven Structural Isolation and Schema-Aware Verification**  
> Lingyun Xu (`13980605807@163.com`, ORCID: [0009-0007-5820-710X](https://orcid.org/0009-0007-5820-710X))  
> *Chengdu Aeronautic Polytechnic University, Chengdu 610100, Sichuan, China*

## Overview

`dsql-safe` is a zero-dependency Python 3.13 reference engine for **DSQL**, a lightweight SQL-superset DSL that prevents both syntactic and semantic non-value SQL injection while consolidating near-duplicate SQL query families into concise, auditable templates:

- **Typed Dynamic Primitives**: `?` (Variables), `#` (Variable Words across 6 lexical categories), and `{}` (Non-nested Variable Blocks).
- **Fail-Closed Two-Tier Security**:
  - **Tier 1 (AST & Lexical Isolation)**: Rejects SQL delimiters/comments in `#` slots and enforces bounded block expansion ($0 \le k \le K_{\max}$).
  - **Tier 2 (Query-Scope & Schema-Aware Verification)**: Enforces deny-first precedence and query-scoped allowlist validation against live RDBMS metadata (`SqliteSchemaLoader`) over the declared single-schema (`main`) non-CTE base-table/view DML subset.
- **Comment-Transparent Lexer-Aware Syntactic Healing**: Prunes dangling clause boundaries (`WHERE`, `GROUP BY`, `ORDER BY`, `AND`, `OR`, `,`) and rewrites strict `=`/`!=`/`<>` + `NULL` to `IS [NOT] NULL` (outside `UPDATE ... SET` and without right-hand expression continuation) while preserving string literals, double-quoted identifiers, and comments verbatim.

## Repository Structure

```text
dsql-safe/
├── dsql/
│   ├── ast_nodes.py          # Immutable AST nodes & WordCategory enum
│   ├── parser.py             # Recursive-descent EBNF parser & AST cache
│   ├── security.py           # Tier-1/Tier-2 validators & SqliteSchemaLoader
│   ├── healer.py             # Lexer-aware fixed-point syntactic healer
│   └── engine.py             # DsqlEngine orchestration & scope resolution
├── tests/
│   └── test_security_and_semantics.py   # Unit & boundary tests (6/6)
├── benchmarks/
│   ├── rq1_security_bench.py # RQ1 & RQ4: 125 SQLi payloads + 25 benign queries
│   ├── rq2_workload_bench.py # RQ2: Enterprise corpus & 3-branch SQLite equivalence
│   ├── rq3_perf_bench.py     # RQ3: Same-process 3-trial SQL generation latency
│   ├── run_all.py            # Unified runner regenerating results/ CSVs & summary
│   └── generate_figures.py   # Data-driven publication figure generator (matplotlib)
└── results/
    ├── BENCHMARK_SUMMARY.md
    ├── table2_rq1_security.csv
    ├── table3_rq2_workload.csv
    ├── table4_rq3_performance.csv
    ├── table5_rq4_ablation.csv
    └── anonymized_corpus_summary.json
```

## Quick Start & Reproduction

Requires **Python 3.10+** (tested on Python 3.13.9). The core engine and all benchmarks have **zero third-party runtime dependencies** (`matplotlib` is only needed for `generate_figures.py`).

### 1. Run Unit & Security Boundary Tests
```bash
python tests/test_security_and_semantics.py -v
```

### 2. Reproduce All Benchmarks (RQ1–RQ4)
```bash
python benchmarks/run_all.py
```
This regenerates all CSV tables and `results/BENCHMARK_SUMMARY.md`. Because the raw enterprise SQL files are proprietary, `run_all.py` automatically falls back to `results/anonymized_corpus_summary.json` for RQ2 corpus statistics while still executing the 3-branch synthetic SQLite equivalence benchmark live. If you have access to a local SQL corpus directory, pass `--corpus-dir /path/to/dml`.

### 3. Regenerate Data-Driven Figures (Optional)
```bash
pip install matplotlib
python benchmarks/generate_figures.py
```

## Prior Patent & License

The initial syntactic concept of DSQL (`?`, `#`, `{}`) was previously disclosed in Chinese Invention Patent **ZL 2021 1 0979341.8 (CN 113656436 B, granted January 24, 2025)**. This artifact is released under the [MIT License](LICENSE).
