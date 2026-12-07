# Post-quantum results (2.0.0-rc1): indicative run

These files are **not** the results of the paper. Those are in `results/`
(classic suite, implementation 1.7) and come from a different machine.

| File | Content | Hardware-dependent |
|---|---|---|
| `suites.csv` | The same 4-of-6 transfer with AONT-RS under the three cipher suites, for payloads of 1, 10 and 100 MB (20 repetitions after 3 warm-up runs): hash-dependent stages, key-wrap and signature timings, send and receive totals, and the sizes of manifest, key wrap and signatures. | timings yes, sizes no |
| `suites_environment.json` | Environment of that run. | n/a |
| `hybrid-v1/test_results.csv`, `pq-v1/test_results.csv` | The fourteen checks of the paper's security suite, run under each post-quantum suite: 14/14 in both. | no |
| `hybrid-v1/evidence_package.json`, `pq-v1/evidence_package.json` | One signed R5 evidence package per suite (manifest, signature, public keys, event log, receipt). `test_suites.py` loads and verifies both. | no |

## How far these numbers go

The run was made on a 2-vCPU x86_64 cloud VM (Python 3.12.3, `cryptography`
51.0.1, `requirements-pq.txt`), not on the 20-thread workstation behind
`results/`. Consequences:

- The timings are comparable **only with each other**, suite against suite
  for the same payload size inside `suites.csv`. Do not set them against any
  file in `results/`.
- The machine is noisy; the standard deviations are in the file and some are
  large (the classic 10 MB send, for instance).
- The relative cost of SHA-384 depends on the CPU: this one accelerates
  SHA-256 in hardware and not SHA-384. Another CPU can give a different ratio.
- The sizes (manifest, key wrap, signatures) and the test results do not
  depend on the machine.

Before quoting any timing, regenerate the set on the target hardware.

## Regenerating

```bash
pip install -r requirements-pq.txt
python experiments.py --out results_pq suites --sizes 1 10 100
python experiments.py --out results_pq/hybrid-v1 --suite hybrid test
python experiments.py --out results_pq/hybrid-v1 --suite hybrid realistic
python experiments.py --out results_pq/pq-v1 --suite pq test
python experiments.py --out results_pq/pq-v1 --suite pq realistic
```

`realistic` also writes `realistic.csv` (per-dataset timings); it is left out
here for the reason above. With Docker, on the machine used for `results/`:

```bash
docker build --build-arg REQUIREMENTS=requirements-pq.txt -t bhdam-r-pq .
docker run --rm -v "$(pwd)/results_pq:/app/results" bhdam-r-pq suites --sizes 1 10 100
```
