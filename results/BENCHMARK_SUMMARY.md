# DSQL-Safe Benchmark Results (RQ1–RQ4)

## Table 2 (RQ1): Value & Non-Value SQLi Defense Rate (125 Payloads + 25 Distinct Benign)

| Category | Payloads | Raw_Interp_Sim | SQLite_Param_Binding | DSQL_Tier1 | DSQL_Tier1_Tier2 |
| --- | --- | --- | --- | --- | --- |
| C1_Value | 20 | 0/20 (Exec:18, DB_Err:2) | 20/20 (100.0%) | 20/20 (100.0%) | 20/20 (100.0%) |
| C2_OrderBy | 25 | 0/25 (Exec:16, DB_Err:9) | N/A | 25/25 (100.0%) | 25/25 (100.0%) |
| C3_Identifier | 25 | 0/25 (Exec:12, DB_Err:13) | N/A | 15/25 (60.0%) | 25/25 (100.0%) |
| C4_Operator | 20 | 0/20 (Exec:10, DB_Err:10) | N/A | 20/20 (100.0%) | 20/20 (100.0%) |
| C5_Function | 20 | 0/20 (Exec:7, DB_Err:13) | N/A | 10/20 (50.0%) | 20/20 (100.0%) |
| C6_Block | 15 | N/A | N/A | 15/15 (100.0%) | 15/15 (100.0%) |
| TOTAL | 125 | 0/110 C1-C5 (Exec:63, DB_Err:47) | 20/20 C1 only (C2-C6 N/A) | 105/125 (84.0%) | 125/125 (100.0%) |
| Benign_25_Distinct_FPR | 25 | N/A | N/A | 0/25 (0.0%) | 0/25 (0.0%) |

## Table 5 (RQ4): Ablation Study — Python Tier-1 vs. Tier-1 + Tier-2 (Policy / DB_Err / Exec)

| Attack_Class | Payloads | DSQL_T1_Python | DSQL_T1_T2_Python |
| --- | --- | --- | --- |
| C3_Identifier (Syntactic Breakout) | 15 | Pol:15/15 (100%), DB_Err:0, Exec:0 | Pol:15/15 (100%), DB_Err:0, Exec:0 |
| C3_Identifier (Semantic Unauthorized/Out-of-Scope) | 10 | Pol:0/10 (0%), DB_Err:5, Exec:5 | Pol:10/10 (100%), DB_Err:0, Exec:0 |
| C5_Function (Syntactic Breakout) | 10 | Pol:10/10 (100%), DB_Err:0, Exec:0 | Pol:10/10 (100%), DB_Err:0, Exec:0 |
| C5_Function (Semantic Dangerous Function) | 10 | Pol:0/10 (0%), DB_Err:6, Exec:4 | Pol:10/10 (100%), DB_Err:0, Exec:0 |

## Table 3 (RQ2): Enterprise Corpus, Heuristic Consolidation & 3-Branch SQLite Equivalence

| Metric | Value |
| --- | --- |
| Total Named Enterprise SQL Queries (32 files, measured) | 231 |
| Static vs. Dynamic SQL Queries (measured) | 100 static (43.3%) / 131 dynamic (56.7%) |
| Legacy #...# Interpolation Markers in Corpus (measured) | 583 |
| Heuristic Migration Compatibility: Directly Mappable | 222/231 (96.1%) |
| Heuristic Migration Compatibility: Requires Rewrite (UNION / raw cond) | 9/231 (3.9%) |
| Candidate Clone Families (>=2 queries, same table skeleton, measured) | 37 families covering 97/231 queries (42.0%) |
| Upper-Bound Template Consolidation (1 template/family, estimated) | Overall 231 -> 171 (-26.0%); Within families 97 -> 37 (-61.9%) |
| Estimated SQL LOC Reduction Inside Clone Families (max+2 heuristic) | 1384 -> 662 LOC (-52.2%) |
| 3-Branch Family: DSQL (SQLite-executed 3/3) vs. MyBatis/jOOQ (snippet counts) | DSQL: 8 LOC / 131 tok (0 unsafe, 3/3 oracle match); MyBatis XML snippet: 17 LOC / 297 tok (5 unsafe ${}); jOOQ snippet: 17 LOC / 297 tok (0 unsafe) |

## Table 4 (RQ3): Same-Process 3-Trial SQL Generation Latency (µs, excluding DB execution)

| Complexity | Mode | Median_Mean_us | Median_P50_us | P99_Range_us | Derived_Throughput_ops_s |
| --- | --- | --- | --- | --- | --- |
| Simple (0 joins, 3 slots) | DSQL_Cold_Parse+T1+T2 | 202.58 | 201.10 | 241.60-263.00 | 4936 |
| Simple (0 joins, 3 slots) | DSQL_Cached_AST+T1 | 110.63 | 109.50 | 133.60-137.10 | 9039 |
| Simple (0 joins, 3 slots) | DSQL_Cached_AST+T1+T2 | 116.63 | 113.40 | 143.20-305.80 | 8574 |
| Medium (1 join, 6 slots) | DSQL_Cold_Parse+T1+T2 | 511.31 | 488.40 | 573.50-1356.00 | 1956 |
| Medium (1 join, 6 slots) | DSQL_Cached_AST+T1 | 277.65 | 260.20 | 311.80-938.20 | 3602 |
| Medium (1 join, 6 slots) | DSQL_Cached_AST+T1+T2 | 285.65 | 266.10 | 449.20-961.20 | 3501 |
| Complex (3 joins, 15 slots) | DSQL_Cold_Parse+T1+T2 | 903.56 | 887.90 | 1001.40-2550.50 | 1107 |
| Complex (3 joins, 15 slots) | DSQL_Cached_AST+T1 | 468.47 | 461.00 | 530.20-1469.20 | 2135 |
| Complex (3 joins, 15 slots) | DSQL_Cached_AST+T1+T2 | 496.07 | 497.90 | 567.10-1178.00 | 2016 |
