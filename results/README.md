# Results provenance

All CSVs, figures and the evidence package in this directory are from a single
reference run of the reference implementation (v1.7), executed with the commands
in the top-level README. The security suite reports 14/14 checks; the recovery
Monte-Carlo uses 800 trials per point (max |empirical - analytic| = 0.036); the
per-dataset timing table, per-stage/throughput/scaling figures and the
comparative evaluation cover payloads up to 100 MB in this run.

Every table and figure in the manuscript corresponds to a file here:
  Table (17.4 datasets)      -> realistic.csv
  Recovery (Fig 5)           -> recovery.csv, fig_recovery.*
  Per-stage cost (Fig 6)     -> benchmark.csv, fig_stage_breakdown.*
  Throughput (Fig 7)         -> benchmark.csv, fig_throughput.*
  Shard-hash scaling (Fig 8) -> scaling.csv, fig_scaling.*
  TLS overhead (Fig 9)       -> compare_tls_overhead.csv, fig_tls_overhead.*
  Failure vs TLS (Fig 10)    -> compare_failure.csv, fig_failure_vs_tls.*
  Dispersed overhead (Tbl 7) -> compare_dispersed.csv
  Capability table (Tbl 8)   -> compare_parity.csv
  Overhead n/k               -> overhead.csv
  Security suite             -> test_results.csv
  Signed R5 evidence         -> evidence_package.json

Larger-scale evaluation (multi-gigabyte payloads) requires a host with more
memory headroom and is identified as future work in the manuscript.
