# Changelog

## 2.0.0-rc1 (2026-12-07, release candidate)

Post-quantum cipher suites and operation between two separate systems.

The classic suite is unchanged. For a valid transfer, manifests, signatures,
shards, receipts and event logs are byte-identical to 1.7.0, and the evidence
published with the paper still loads and verifies under this code
(`test_suites.py`). Everything the paper reports therefore still holds, and
`results/` is untouched.

### Added

- Cipher suites, carried in the signed manifest and fixed by the key types:
  - `BHDAM-R/classic-v1` (default): the construction of the paper.
  - `BHDAM-R/hybrid-v1`: SHA-384; HPKE with ECDH P-384 + ML-KEM-1024;
    ECDSA P-384 + ML-DSA-87 signatures, both required; AONT mandatory.
  - `BHDAM-R/pq-v1`: SHA-384; HPKE with ML-KEM-1024; ML-DSA-87; AONT mandatory.
- `Manifest.from_canonical_bytes()` and `Manifest.validate()`: strict loading
  of a manifest from its signed wire form, and consistency checks.
- `export_public_key()`, `load_public_key()`, `public_key_fingerprint()`.
- `test_suites.py`: suite, downgrade, wire-format, two-process and
  stored-evidence checks; `--require-pq` fails when the post-quantum suites
  cannot be validated.
- `experiments.py --suite {classic,hybrid,pq}` and the `suites` subcommand
  (cost of each suite); `--suite` in `demo_image_transfer.py` and
  `experiment_b_channels.py`.
- `requirements-pq.txt`, the Docker build argument `REQUIREMENTS`, and a
  GitHub Actions workflow covering both environments.
- `results_pq/`: an indicative post-quantum run (see its README).
- `bhdam_r.__version__`, recorded in the environment files.

### Changed

- The recipient refuses a manifest addressed to a different recipient id, and
  a manifest whose fields do not agree with each other, even when it is
  correctly signed.
- `Recipient.verify_receipt()` is strict: exact fields, state R5, sane types
  and ranges, digests of the suite's length and, with the manifest supplied,
  the same transfer, the same addressee and an issue time that does not
  predate the manifest.
- Security suite of the paper (`experiments.py test`, still fourteen checks):
  "fail when recipient key does not match" now uses the same recipient id with
  a different key, so that it keeps testing the key and not the new addressee
  check.

### Fixed

- `demo_image_transfer.py`: the k-1 negative case was being refused by the
  anti-replay check, not by the threshold. It now uses a fresh recipient and
  aborts if the refusal has any other cause.
- README: the Docker section said 8 checks; the suite has 14.

### Not in this version

Private-key storage and rotation, PKI and revocation, a persistent anti-replay
ledger, trusted timestamping, and confidentiality of the manifest's file
inventory. No independent cryptographic review has been carried out. See
"Scope and limitations" in the README.

## 1.7.0 (2026-09-22)

The implementation behind the results reported in the paper (classic suite
only). Reference results in `results/`.
