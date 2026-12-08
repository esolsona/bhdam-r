# BHDAM-R — Reference Implementation

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/)
[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.21280515-blue.svg)](https://doi.org/10.5281/zenodo.21280515)
[![tests](https://github.com/esolsona/bhdam-r/actions/workflows/tests.yml/badge.svg)](https://github.com/esolsona/bhdam-r/actions/workflows/tests.yml)

Reference implementation and reproducible experiment artefact for the paper
**"BHDAM-R: A Secure Multi-Channel Erasure-Coded Model for Transferring Health
Data Across Untrusted Intermediary Environments"**.

BHDAM-R transfers a regulated dataset from one controlled environment to
another across partially trusted routes by combining authenticated encryption,
k-of-n Reed-Solomon dispersal over independent channels, sender-signed
manifests, controlled reconstruction at the destination, and automatic
generation of a regulatory evidence package (trust states R0–R5). An optional
all-or-nothing transform (AONT-RS) turns the reconstruction threshold *k* into
a confidentiality boundary as well as an availability one.

**Versions.** 1.7.0 is the implementation behind the paper; its results are in
`results/`. This tree is **2.0.0-rc1**, a release candidate that adds
post-quantum cipher suites (see "Cipher suites"). The classic suite, and with
it everything the paper reports, is unchanged: classic output is byte-identical
to 1.7.0 and the evidence published with the paper still verifies. See
`CHANGELOG.md`.

> This is a research prototype accompanying an academic paper. It is not
> production software; see *Scope and limitations* below.

## Video explainer

[Watch or download the BHDAM-R 2.0 post-quantum explainer](docs/BHDAM-R_PostQuantum_Helena.mp4) — 71-second English narrated overview of the hybrid post-quantum profile, multi-channel dispersal, reconstruction and cryptographic delivery evidence.

## Repository layout

| Path | Contents |
|---|---|
| `bhdam_r.py` | Reference library: Sender / Recipient, AES-256-GCM, X25519+HKDF DEK wrap, Ed25519 manifests, Reed-Solomon (zfec), AONT-RS, per-shard multithreaded hashing, R0–R5 evidence; post-quantum cipher suites (`hybrid-v1`, `pq-v1`). |
| `datasets.py` | Deterministic synthetic-but-representative datasets (CT-like imaging volume, omics matrix, clinical bundle) and size-scaling payloads. |
| `experiments.py` | Experiment harness: `test`, `bench`, `overhead`, `recover`, `scaling`, `realistic`, `suites`, `all`. |
| `compare.py` | Comparative evaluation: TLS-like baseline, real TLS loopback, channel-failure vs TLS retransmission, dispersed-storage (AONT-RS) baseline, capability parity. |
| `experiment_b_channels.py` | Real multi-channel deployment validation over S3, Azure Blob, SFTP and FTPS plus a local physical channel. |
| `test_suites.py` | Cipher-suite checks: hybrid and post-quantum key wrap and signatures, SHA-384 digests, downgrade refusal, mandatory AONT, manifest wire round trip, two-process transfer, classic wire-format compatibility. |
| `.github/workflows/tests.yml` | CI: paper test suite on the pinned environment, plus all suites on `requirements-pq.txt`. |
| `results/` | Reference results reported in the paper (CSV tables, PNG/PDF figures, `environment.json`, example R5 `evidence_package.json`). |
| `Dockerfile`, `requirements.txt` | Pinned, reproducible container build. |
| `requirements-pq.txt` | Pinned environment for the post-quantum suites (`cryptography>=48`: ML-KEM-1024, ML-DSA-87, HPKE). |
| `results_pq/` | Indicative post-quantum run: cost of each suite, the paper's checks under each post-quantum suite, example signed evidence. Not the paper's hardware; see its README. |
| `CHANGELOG.md` | What changed between 1.7.0 (the paper) and this version. |
| `CITATION.cff`, `LICENSE` | How to cite; MIT license. |

## Quick start (Docker, recommended)

```bash
docker build -t bhdam-r .

# security test suite (exits 0 iff all 14 checks pass)
docker run --rm bhdam-r test

# full experiment suite, writing results to ./results on the host
docker run --rm -v "$(pwd)/results:/app/results" bhdam-r all \
       --sizes 1 10 100 --reps 20 --warmup 3 --trials 800
```

On Windows PowerShell use `-v "${PWD}\results:/app/results"`.

## Quick start (local Python)

```bash
pip install -r requirements.txt
python experiments.py test
python experiments.py --out out all
```

Note: `--out` is a global flag and must precede the subcommand.

## Comparative evaluation

`compare.py` reproduces the comparison against a TLS baseline and a
dispersed-storage baseline reported in the paper (Section 18):

```bash
python compare.py all-compare --out results \
       --sizes 1 10 100 --reps 10 --warmup 2 --trials 5000
```

It writes `compare_*.csv` and the comparison figures. Throughput is reported
absolutely (MB/s); BHDAM-R sealing is intrinsically more expensive than a single
AEAD pass but sustains rates above typical inter-organisational links, and it
provides survivability, split custody and evidence that a plain channel does not.

## Real multi-channel validation

`experiment_b_channels.py` performs one end-to-end transfer over genuinely
heterogeneous, real transports (Amazon S3, Azure Blob, SFTP, FTPS and a local
physical channel), loses several shards deliberately, and reconstructs from the
survivors with a signed R5 evidence package. Endpoints are supplied via
environment variables (comma-separated lists); see the module docstring. This is
a deployment validation, not a throughput benchmark.

## Visual demo

`demo_image_transfer.py` transfers a synthetic CT slice with a 4-of-6 profile
and AONT-RS enabled, loses two channels in transit, reconstructs the image
byte-for-byte from the four surviving shards, shows that three shards are
insufficient, and emits the signed R5 evidence package:

```bash
python demo_image_transfer.py demo_out
```

![Proof of transfer](docs/demo_figure.png)

## Experiments

- **test** — the fourteen functional and fault-injection checks of the paper (Section 14):
  reconstruction with exactly k and with all n shards; failure below k;
  detection of tampered, replayed, duplicate and unknown shards; rejection of a
  wrong recipient key and of a forged sender signature; and the AONT threshold
  property (k−1 shards insufficient). Every check runs against a real transfer.
- **bench** — per-stage timing (packaging, AEAD, AONT, RS encode/decode,
  per-shard hashing, decrypt) with warm-up and repetitions, mean ± sd, across
  payload sizes × k-of-n profiles × AONT on/off. Flags: `--sizes`, `--profiles`,
  `--aont {both,on,off}`, `--workers N`.
- **overhead** — storage/transfer overhead (n/k) per profile.
- **recover** — Monte-Carlo transfer-recovery probability under independent
  per-channel failure, for each profile and a single-channel baseline,
  validated against the exact binomial model P(X ≥ k); every trial performs a
  real reconstruction.
- **scaling** — per-shard hashing latency and speedup versus worker threads
  (`hashlib` releases the GIL, so threads parallelise across cores without
  copying shard bytes).
- **realistic** — end-to-end timing on the representative datasets under a
  two-lost-channels scenario; also emits the example R5 evidence package.

Reference results in `results/` were produced with
`all --sizes 1 10 100 --reps 20 --warmup 3 --trials 800` on the environment
recorded in `results/environment.json`. Absolute timings are
hardware-dependent; re-running regenerates every table and figure.

## Cryptographic composition

| Stage | Mechanism | Reference |
|---|---|---|
| Integrity inventory | SHA-256 per file, binary Merkle root | FIPS 180-4 |
| Confidentiality | AES-256-GCM, fresh random DEK | NIST SP 800-38D |
| Recipient-only key control | X25519 + HKDF-SHA256 + AES-GCM (ECIES) | RFC 7748 / RFC 5869 |
| Threshold confidentiality (optional) | AONT package transform over ciphertext | Rivest 1997; Resch & Plank, FAST 2011 (AONT-RS) |
| Availability / resilience | k-of-n Reed-Solomon (zfec) | Reed & Solomon 1960 |
| Authenticity / origin | Ed25519 over the canonical manifest | RFC 8032 |

Pipeline: `dataset → manifest → AES-GCM(DEK) → [AONT] → k-of-n erasure code →
sign → disperse`, reversed at the destination only after signature, hash,
threshold and AEAD verification.

### Cipher suites (post-paper addition)

The suite is carried in the signed manifest and fixes the hash, the DEK wrap,
the signature scheme of the manifest and of the R5 receipt, and whether AONT is
mandatory. It follows from the key types: the sender signing key, the recipient
KEM key and the recipient receipt key must belong to the same suite, and a
recipient accepts only that suite. There is no negotiation and no fallback.

| Suite | Hash | DEK wrap | Signatures | AONT | Environment |
|---|---|---|---|---|---|
| `BHDAM-R/classic-v1` (default) | SHA-256 | X25519 + HKDF-SHA256 + AES-256-GCM | Ed25519 | optional | `requirements.txt` |
| `BHDAM-R/hybrid-v1` | SHA-384 | HPKE with the hybrid KEM ECDH P-384 + ML-KEM-1024 (FIPS 203), HKDF-SHA384, AES-256-GCM | ECDSA P-384 + ML-DSA-87 (FIPS 204), both must verify | required | `requirements-pq.txt` |
| `BHDAM-R/pq-v1` | SHA-384 | HPKE with ML-KEM-1024 as KEM, HKDF-SHA384, AES-256-GCM | ML-DSA-87 | required | `requirements-pq.txt` |

```python
suite = bhdam_r.SUITE_HYBRID
sender = Sender("Hospital-Source", bhdam_r.generate_signing_key(suite))
kem = bhdam_r.generate_kem_key(suite)          # recipient side
recipient = Recipient("Biotech-Lab", kem)      # receipt key generated to match
manifest, descriptors, shards, sig, ev = sender.build_transfer(
    files, "Biotech-Lab", kem.public_key(), k, n, channels)  # suite from the key
```

- `classic-v1` is the construction of the paper, byte for byte: classic
  manifests, receipts and event logs are unchanged, so the published results
  and evidence examples are unaffected.
- `pq-v1` uses the CNSA 2.0 algorithm set: ML-KEM-1024, ML-DSA-87, SHA-384 and
  AES-256. `hybrid-v1` pairs it with the classical P-384 primitives of
  CNSA 1.0 and stays secure while either half holds. This is a choice of
  parameter sets, not a compliance claim and not a statement about the
  security level of the protocol as a whole: nothing here is a validated
  implementation.
- Standards status. ML-KEM (FIPS 203), ML-DSA (FIPS 204), SHA-384, AES-GCM and
  the HPKE framework (RFC 9180) are final. The ML-KEM and hybrid KEMs *for
  HPKE* are not in RFC 9180: they are specified in an IETF Internet-Draft
  (`draft-ietf-hpke-pq`) and used here as implemented by `cryptography`, so
  the key-wrap format of these suites may still change and is not a stable
  interoperable format. The dual signature is a both-must-verify construction
  of this prototype (ECDSA and ML-DSA over the same labelled message), not the
  IETF composite-signature format.
- In both, SHA-384 replaces SHA-256 everywhere: per-file digests, Merkle tree,
  package and per-shard digests, the AONT mask, the manifest and event-log
  digests bound by the R5 receipt, HKDF inside HPKE and the ECDSA message hash.
  The signed manifest declares `"hash_alg": "SHA-384"` and names its digest
  fields `hash` / `package_hash` (receipts: `manifest_hash` / `events_hash`).
- The wrapped DEK is bound to the transfer, sender and recipient ids, and
  signatures are domain-separated by suite and role.
- AONT is mandatory there because it is the one confidentiality layer that
  rests on symmetric primitives only: below *k* shards, recovering anything
  requires breaking AES or the hash, whatever happens to the key wrap. That
  is the computational argument of AONT-RS (Resch & Plank), not a formal proof
  for this implementation. Without AONT a single captured shard is a literal
  slice of the ciphertext. `test_suites.py` exercises both cases; those tests
  are evidence, not proof.
- SHA-384 is paid per byte. Whether it is slower or faster than SHA-256 depends
  on the CPU (SHA extensions), so run `experiments.py suites` on the target
  machine before quoting an overhead.
- Still out of scope, as for the rest of the prototype: certificates,
  revocation and trusted timestamping, which long-term validity of R5 evidence
  also requires.

```bash
pip install -r requirements-pq.txt
python test_suites.py --require-pq         # suite checks; fails if the PQ suites cannot run
python experiments.py --suite hybrid test  # the fourteen paper checks under hybrid-v1
python experiments.py --out out suites     # per-suite cost at 10 and 100 MB (--sizes to change)
python demo_image_transfer.py out --suite hybrid
python experiment_b_channels.py --suite hybrid --out results_b_hybrid
```

Without `--require-pq`, `test_suites.py` reports the post-quantum suites as
SKIPPED on `cryptography<48` and still exits 0, so the pinned environment of
the paper keeps passing. The GitHub Actions workflow runs both environments.

### Between two systems

Only bytes need to cross between sender and recipient:

```python
# recipient -> sender, once
kem_pub_json = bhdam_r.export_public_key(kem.public_key())
# sender
manifest, _, shards, sig, _ = sender.build_transfer(
    files, "Biotech-Lab", bhdam_r.load_public_key(kem_pub_json), k, n, channels)
wire = manifest.canonical_bytes()            # send with `sig` and the shards
# recipient
manifest = bhdam_r.Manifest.from_canonical_bytes(wire)
recipient.receive(manifest, sig, sender_verify_key, arriving, evidence)
```

`from_canonical_bytes` is strict: exact canonical encoding, no unknown or
mis-typed fields, and fields that agree with each other (suite and digest
lengths, AEAD parameters, a shard table covering share numbers 0..n-1 with
consistent k, n and sizes). It authenticates nothing by itself: `receive`
checks the signature, refuses a manifest addressed to a different recipient id
and re-runs the same consistency checks. `verify_receipt` accepts only an R5
receipt of the defined shape (exact fields, sane types and ranges, digests of
the suite's length) and, given the manifest, one that names the same transfer
and addressee and does not predate it. Pass it both the manifest and the event
log: without the event log, the event-log digest in the receipt can only be
checked for shape.

`export_public_key` / `load_public_key` move public keys only. Whether a key
belongs to the organisation it claims is the PKI question the prototype leaves
out; until then, compare `public_key_fingerprint(key)` over a channel both
sides already trust. `test_suites.py` runs a transfer between two separate
processes for every suite.

With Docker: `docker build --build-arg REQUIREMENTS=requirements-pq.txt -t bhdam-r-pq .`
then `docker run --rm bhdam-r-pq --suite hybrid test`.

## Large payloads and memory

The pipeline is in-memory and keeps several full copies of the payload alive
at once; peak resident memory scales at roughly **6.5 × payload size + ~40 MB**
(measured 32→256 MB). A 1 GB transfer therefore peaks near 6.7 GB — give the
Docker VM at least 8 GB and restrict the matrix, e.g.:

```bash
docker run --rm -v "$(pwd)/results:/app/results" bhdam-r \
       bench --sizes 1024 --profiles 4-of-6 --aont on --reps 3 --warmup 1
```

Since v1.4 the AEAD layer seals the package in independent 1 GiB segments (each with a distinct nonce and index-bound AAD), so payloads are no longer limited by the 2 GiB per-invocation cap of AES-GCM; multi-gigabyte transfers work directly. Peak memory is still proportional to payload size because the pipeline holds the package in memory; a fully streaming, bounded-memory implementation remains future work.

## Scope and limitations

- Channels are simulated in memory; chain-of-custody for physical media is an
  operational control outside this code.
- Datasets are synthetic and deterministic; they match the size and structure
  of real payloads but contain no protected data. No compression is applied,
  so payload entropy does not affect pipeline cost.
- PKI is reduced to raw keys (Ed25519/X25519, or the suite's equivalents);
  certificate chains, revocation and timestamping are out of scope for the
  prototype, and so are private-key storage and rotation.
- The manifest is signed but not encrypted: it exposes file names, sizes and
  per-file digests. Do not put identifiers in file names; sealing the
  inventory inside the encrypted package is future work.
- The whole-transfer anti-replay ledger is an in-memory set unless the caller
  supplies one; a persistent, transactional store is outside the prototype.
- `results/` holds the classic-v1 results of the paper. `results_pq/` holds an
  indicative post-quantum run made on different hardware: regenerate it on the
  target machine before quoting any timing.
- No independent cryptographic review or audit of this implementation has been
  carried out.
- The identities used in demos ("Hospital-Source", "Biotech-Lab") are
  illustrative labels only.

## Citing

See `CITATION.cff` (GitHub renders a "Cite this repository" button).
Archived on Zenodo: https://zenodo.org/records/23374063 (the classic
implementation used for the paper). 2.0.0-rc1 is a release candidate and has
no Zenodo record of its own yet: to cite the results of the paper, cite the
archived version.

## License

MIT — © 2026 Enric Solsona i Sola. See `LICENSE`.
