#!/usr/bin/env python3
"""
BHDAM-R cipher-suite checks: classic-v1 compatibility, hybrid-v1 and pq-v1.

Kept separate from `experiments.py test` so the fourteen checks of paper v1
(Section 14) stay exactly as published. (Those fourteen can also be run under
another suite: `python experiments.py --suite hybrid test`.)

    python test_suites.py [--require-pq]

Exit code 0 iff every check passes. hybrid-v1 and pq-v1 need cryptography>=48;
on an older install (e.g. the pinned 46.0.6) they are reported as SKIPPED and
only the classic checks run. With --require-pq a skipped post-quantum suite is
a failure (exit code 2): use it wherever those suites are meant to be validated.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import bhdam_r
from bhdam_r import (Sender, Recipient, Evidence, ReconstructionError,
                     SUITE_CLASSIC, SUITE_HYBRID, SUITE_PQ)

K, N = 4, 6
CH = [f"ch{i}" for i in range(N)]
FILES = {"scan.dcm": bytes(range(256)) * 512, "report.json": b'{"ok":true}'}
PACKAGE = b"".join(len(FILES[n]).to_bytes(8, "big") + FILES[n] for n in sorted(FILES))
# classic: Ed25519; hybrid: ECDSA P-384 (r || s) + ML-DSA-87; pq: ML-DSA-87
SIG_LEN = {SUITE_CLASSIC: 64, SUITE_HYBRID: 96 + 4627, SUITE_PQ: 4627}

results: list[tuple[str, bool]] = []


def check(name: str, ok) -> None:
    results.append((name, bool(ok)))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")


def refused(fn, needle: str = "") -> bool:
    """True iff fn() raises ReconstructionError (mentioning `needle`)."""
    try:
        fn()
    except ReconstructionError as e:
        return needle in str(e)
    return False


def raises(exc, fn) -> bool:
    try:
        fn()
    except exc:
        return True
    return False


def ev_for(m) -> Evidence:
    return Evidence(transfer_id=m.transfer_id, trust_state="R3")


def party(suite):
    sk, kem = bhdam_r.generate_signing_key(suite), bhdam_r.generate_kem_key(suite)
    return Sender("Hospital-Source", sk), sk, Recipient("Partner-Lab", kem), kem


def merkle(alg: str) -> str:
    """Merkle root of FILES recomputed here, independently of the library."""
    h = lambda b: hashlib.new(alg, b).digest()
    a, b = (h(h(FILES[n])) for n in sorted(FILES))
    return h(a + b).hex()


# --------------------------------------------------------------------------- #
# classic-v1: nothing changes for the paper artefact
# --------------------------------------------------------------------------- #
def classic_checks() -> None:
    s, sk, r, kem = party(SUITE_CLASSIC)
    m, _, sh, sig, _ = s.build_transfer(FILES, r.recipient_id, kem.public_key(),
                                        K, N, CH, use_aont=True)
    ev = ev_for(m)
    r.receive(m, sig, sk.public_key(), [(i, sh[i]) for i in (0, 2, 3, 5)], ev)
    wire = json.loads(m.canonical_bytes())
    check("classic: manifest and receipt keep the v1 wire format",
          m.suite == SUITE_CLASSIC and "suite" not in wire
          and "hash_alg" not in wire and "suite" not in ev.receipt
          and len(sig) == 64
          and set(m.dek_wrap) == {"ephemeral_pub", "nonce", "ciphertext"})
    check("classic: every digest is still SHA-256 under the v1 field names",
          wire["merkle_root"] == merkle("sha256")
          and all(d["sha256"] == hashlib.sha256(sh[i]).hexdigest()
                  for i, d in enumerate(wire["shards"]))
          and all(f["sha256"] == hashlib.sha256(FILES[f["name"]]).hexdigest()
                  for f in wire["files"])
          and len(wire["package_sha256"]) == 64
          and ev.receipt["manifest_sha256"]
          == hashlib.sha256(m.canonical_bytes()).hexdigest()
          and len(ev.receipt["events_sha256"]) == 64)
    check("classic: transfer reaches R5 and the receipt verifies",
          ev.trust_state == "R5"
          and Recipient.verify_receipt(ev.receipt, ev.receipt_signature_hex,
                                       r.receipt_public_key(), manifest=m,
                                       events=ev.events))
    m2, _, _, _, ev_s = s.build_transfer(FILES, r.recipient_id, kem.public_key(),
                                         K, N, CH)
    check("classic: AONT stays optional and off by default, event log unchanged",
          m2.aont is False
          and not any("suite" in e or "hash" in e for e in ev_s.events))


# --------------------------------------------------------------------------- #
# Evidence stored in the repository still loads and verifies
# --------------------------------------------------------------------------- #
HERE = os.path.dirname(os.path.abspath(__file__))


def _stored(*path):
    full = os.path.join(HERE, *path)
    return json.load(open(full)) if os.path.exists(full) else None


def _verifies(pkg: dict, spub, rpub, suite: str) -> bool:
    """Manifest loads strictly; sender signature and R5 receipt both verify."""
    canon = lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
    try:
        m = bhdam_r.Manifest.from_canonical_bytes(canon(pkg["manifest"]))
        bhdam_r.verify_message(spub, suite, "manifest",
                               bytes.fromhex(pkg["signature_hex"]),
                               m.canonical_bytes())
        ev = pkg["evidence"]
        return m.suite == suite and Recipient.verify_receipt(
            ev["receipt"], ev["receipt_signature_hex"], rpub,
            manifest=m, events=ev["events"])
    except Exception as e:
        print(f"    {type(e).__name__}: {e}")
        return False


def paper_evidence_checks() -> None:
    """The evidence published with the paper (v1.7) under the current code."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pkg = _stored("results", "evidence_package.json")
    if pkg is None:
        print("  [SKIPPED] results/evidence_package.json is not present")
    else:
        key = lambda name: Ed25519PublicKey.from_public_bytes(bytes.fromhex(pkg[name]))
        check("paper evidence (v1.7): manifest loads, signature and R5 receipt verify",
              _verifies(pkg, key("sender_public_key_hex"),
                        key("recipient_public_key_hex"), SUITE_CLASSIC))
    pkg = _stored("results", "multichannel_evidence.json")
    if pkg is not None:
        canon = json.dumps(pkg["manifest"], sort_keys=True,
                           separators=(",", ":")).encode()
        check("paper multi-channel evidence (v1.7): manifest loads and is consistent",
              not raises(Exception,
                         lambda: bhdam_r.Manifest.from_canonical_bytes(canon)))


def stored_pq_evidence_check(suite: str) -> None:
    """The example evidence shipped in results_pq/ for a post-quantum suite."""
    tag = suite.split("/")[1]
    pkg = _stored("results_pq", tag, "evidence_package.json")
    if pkg is None:
        return
    load = lambda name: bhdam_r.load_public_key(pkg[name])
    check(f"{tag}: example evidence in results_pq/ loads and verifies",
          _verifies(pkg, load("sender_public_key_hex"),
                    load("recipient_public_key_hex"), suite))


# --------------------------------------------------------------------------- #
# Interoperability between two systems (every suite, classic included)
# --------------------------------------------------------------------------- #
SENDER_PROCESS = r"""
import json, sys, bhdam_r
d = sys.argv[1]
rpub = bhdam_r.load_public_key(json.load(open(d + "/recipient_kem_pub.json")))
suite = bhdam_r.suite_for_kem_key(rpub)
sk = bhdam_r.generate_signing_key(suite)
files = {"scan.dcm": bytes(range(256)) * 512, "report.json": b'{"ok":true}'}
m, _, shards, sig, _ = bhdam_r.Sender("Hospital-Source", sk).build_transfer(
    files, "Partner-Lab", rpub, 4, 6, ["ch%d" % i for i in range(6)], use_aont=True)
open(d + "/manifest.json", "wb").write(m.canonical_bytes())
open(d + "/manifest.sig", "wb").write(sig)
for i, s in enumerate(shards):
    open(d + "/shard%d.bin" % i, "wb").write(s)
json.dump(bhdam_r.export_public_key(sk.public_key()),
          open(d + "/sender_sig_pub.json", "w"))
"""


def wire_checks(suite: str) -> None:
    tag = suite.split("/")[1]
    s, sk, r, kem = party(suite)
    m, _, sh, sig, _ = s.build_transfer(FILES, r.recipient_id, kem.public_key(),
                                        K, N, CH, use_aont=True)
    raw = m.canonical_bytes()
    loaded = bhdam_r.Manifest.from_canonical_bytes(raw)
    ev = ev_for(loaded)
    out = r.receive(loaded, sig, sk.public_key(), [(i, sh[i]) for i in (0, 2, 3, 5)], ev)
    check(f"{tag}: manifest round-trips through its wire form and is accepted",
          loaded == m and loaded.canonical_bytes() == raw
          and out == PACKAGE and ev.trust_state == "R5")

    wire = json.loads(raw)
    def bad(mutate) -> bool:
        d = json.loads(raw); mutate(d)
        blob = json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
        return raises(ValueError, lambda: bhdam_r.Manifest.from_canonical_bytes(blob))
    digest_key = "sha256" if suite == SUITE_CLASSIC else "hash"
    other_key = "hash" if suite == SUITE_CLASSIC else "sha256"
    ok = (raises(ValueError, lambda: bhdam_r.Manifest.from_canonical_bytes(
              json.dumps(wire, indent=1).encode()))          # not canonical
          and raises(ValueError, lambda: bhdam_r.Manifest.from_canonical_bytes(b"[]"))
          and bad(lambda d: d.update(extra=1))                  # unknown field
          and bad(lambda d: d.pop("k"))                         # missing field
          and bad(lambda d: d.update(k="4"))                    # wrong type
          and bad(lambda d: d.update(suite="BHDAM-R/none"))     # unknown suite
          and bad(lambda d: d["shards"][0].update({other_key: d["shards"][0].pop(digest_key)})))
    if suite == SUITE_CLASSIC:
        ok = ok and bad(lambda d: d.update(suite=SUITE_CLASSIC))   # classic carries no suite
    else:
        ok = ok and bad(lambda d: d.update(hash_alg="SHA-256")) and bad(
            lambda d: d.pop("hash_alg"))
    check(f"{tag}: malformed or non-canonical manifests are rejected on load", ok)

    # fields that are well-typed but do not agree with each other
    def flip_last(v: str) -> str:
        return v[:-2] + ("00" if v[-2:] != "00" else "11")
    ok = (bad(lambda d: d["shards"][1].update(sharenum=0))         # duplicate share number
          and bad(lambda d: d["shards"][0].update(k=d["k"] + 1))   # shard k differs
          and bad(lambda d: d["shards"][0].update(transfer_id="other"))
          and bad(lambda d: d["shards"][0].update(size=d["shards"][0]["size"] + 1))
          and bad(lambda d: d.update(orig_package_len=d["orig_package_len"] + K))
          and bad(lambda d: d["shards"][0].update({digest_key: d["shards"][0][digest_key][:-2]}))
          and bad(lambda d: d["shards"][0].update({digest_key: d["shards"][0][digest_key][:-2] + "zz"}))
          and bad(lambda d: d.update(merkle_root=d["merkle_root"][:-2]))
          and bad(lambda d: d.update(aead_alg="AES-128-GCM"))
          and bad(lambda d: d.update(aead_nonce="00" * 8))
          and bad(lambda d: d.update(dek_wrap={"other": "00"}))
          and bad(lambda d: d["files"].reverse())                  # inventory order
          and not bad(lambda d: d.update(merkle_root=flip_last(d["merkle_root"]))))  # control
    if suite != SUITE_CLASSIC:
        ok = ok and bad(lambda d: d.update(aont=False))
    # ... and the recipient refuses them even when the real sender signs them
    dup = [dict(x) for x in m.shards]; dup[1]["sharenum"] = 0
    for forged in (dataclasses.replace(m, shards=dup),
                   dataclasses.replace(m, aead_nonce="00" * 8)):
        fsig = bhdam_r.sign_message(sk, suite, "manifest", forged.canonical_bytes())
        evf = ev_for(forged)
        ok = (ok and refused(lambda: Recipient(r.recipient_id, kem).receive(
                  forged, fsig, sk.public_key(), list(enumerate(sh)), evf),
                  "malformed manifest")
              and any(e.get("reason") == "malformed_manifest" for e in evf.events))
    check(f"{tag}: internally inconsistent manifests are rejected, signed or not", ok)

    # receipt coherence: a receipt validly signed by the recipient is still
    # refused unless it is an R5 receipt for this transfer and this addressee
    canon = lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
    def signed_ok(rcpt: dict, with_manifest: bool = True) -> bool:
        sig_hex = bhdam_r.sign_message(r.signing_key, suite, "receipt",
                                       canon(rcpt)).hex()
        return Recipient.verify_receipt(rcpt, sig_hex, r.receipt_public_key(),
                                        manifest=loaded if with_manifest else None)
    check(f"{tag}: a signed receipt must be an R5 receipt for this transfer "
          "and addressee",
          signed_ok(dict(ev.receipt))
          and not signed_ok({**ev.receipt, "trust_state": "R4"})
          and not signed_ok({**ev.receipt,
                             "transfer_id": "00000000-0000-0000-0000-000000000000"})
          and not signed_ok({**ev.receipt, "recipient_id": "Other-Lab"})
          and not signed_ok({**ev.receipt, "note": "extra"})
          and not signed_ok({k: v for k, v in ev.receipt.items()
                             if k != "issued_utc"}))

    # ... and it must be well formed even when neither the manifest nor the
    # event log is supplied: types, ranges and digest lengths
    mkey, ekey = bhdam_r._receipt_hash_keys(suite)
    def malformed(**change) -> bool:
        return not signed_ok({**ev.receipt, **change}, with_manifest=False)
    check(f"{tag}: a signed receipt with bad types, ranges or digest lengths "
          "is refused without manifest or event log",
          signed_ok(dict(ev.receipt), with_manifest=False)             # control
          and all(malformed(event_count=v) for v in (-1, 0, True, "8", 8.0, None))
          and all(malformed(issued_utc=v) for v in
                  (-1, 0, "2026-12-07", None, True, float("nan"), float("inf")))
          and all(malformed(**{key: v(ev.receipt[key])}) for key in (mkey, ekey)
                  for v in (lambda h: h[:-2], lambda h: h + "00",
                            lambda h: h[:-2] + "zz", lambda h: h.upper()
                            if h.upper() != h else h[:-1] + "A", lambda h: 7))
          and all(malformed(transfer_id=v) for v in ("", 7, None))
          and all(malformed(recipient_id=v) for v in ("", 7, None))
          and malformed(trust_state="r5"))
    day = 86400.0
    check(f"{tag}: a receipt cannot predate its manifest beyond clock skew",
          signed_ok({**ev.receipt, "issued_utc": loaded.created_utc - 10.0})
          and not signed_ok({**ev.receipt, "issued_utc": loaded.created_utc - 2 * day}))
    check(f"{tag}: a malformed event log is refused, not an exception",
          not Recipient.verify_receipt(ev.receipt, ev.receipt_signature_hex,
                                       r.receipt_public_key(), manifest=loaded,
                                       events=["not-an-event"])
          and not Recipient.verify_receipt(ev.receipt, ev.receipt_signature_hex,
                                           r.receipt_public_key(), events="x")
          and not Recipient.verify_receipt("not-a-receipt", ev.receipt_signature_hex,
                                           r.receipt_public_key())
          and not Recipient.verify_receipt(ev.receipt, "zz",
                                           r.receipt_public_key()))

    # addressee: right key, wrong name
    evn = ev_for(m)
    check(f"{tag}: a manifest addressed to someone else is refused",
          refused(lambda: Recipient("Other-Lab", kem).receive(
              m, sig, sk.public_key(), list(enumerate(sh)), evn),
              "addressed to")
          and any(e.get("reason") == "recipient_mismatch" for e in evn.events))

    # public keys survive export / import, and garbage does not load
    kem_pub = bhdam_r.load_public_key(json.loads(json.dumps(
        bhdam_r.export_public_key(kem.public_key()))))
    sig_pub = bhdam_r.load_public_key(json.loads(json.dumps(
        bhdam_r.export_public_key(sk.public_key()))))
    m2, _, sh2, sig2, _ = s.build_transfer(FILES, r.recipient_id, kem_pub,
                                           K, N, CH, use_aont=True)
    ev2 = ev_for(m2)
    r.receive(m2, sig2, sig_pub, list(enumerate(sh2)), ev2)
    exported = bhdam_r.export_public_key(kem.public_key())
    check(f"{tag}: public keys round-trip through export/import",
          ev2.trust_state == "R5" and exported["suite"] == suite
          and exported["use"] == "kem"
          and bhdam_r.export_public_key(sig_pub) == bhdam_r.export_public_key(sk.public_key())
          and raises(ValueError, lambda: bhdam_r.load_public_key(
              {**exported, "use": "sig"}))
          and raises(ValueError, lambda: bhdam_r.load_public_key(
              {**exported, "key": {**exported["key"], "extra": "00"}}))
          and raises(ValueError, lambda: bhdam_r.load_public_key(
              {**exported, "key": {k: v[:-2] for k, v in exported["key"].items()}})))

    fp = bhdam_r.public_key_fingerprint
    check(f"{tag}: key fingerprints survive export/import and differ between keys",
          fp(kem_pub) == fp(kem.public_key()) and fp(sig_pub) == fp(sk.public_key())
          and fp(kem_pub) != fp(bhdam_r.generate_kem_key(suite).public_key())
          and fp(kem_pub) != fp(sig_pub) and len(fp(kem_pub)) == 96)

    # two processes: the sender runs in its own interpreter and only files
    # cross the boundary (recipient public key in; manifest, signature, shards
    # and sender verification key out)
    here = HERE
    with tempfile.TemporaryDirectory() as d:
        json.dump(bhdam_r.export_public_key(kem.public_key()),
                  open(os.path.join(d, "recipient_kem_pub.json"), "w"))
        proc = subprocess.run([sys.executable, "-c", SENDER_PROCESS, d], cwd=here,
                              capture_output=True, text=True)
        ok = proc.returncode == 0
        if ok:
            rd = lambda name: open(os.path.join(d, name), "rb").read()
            mx = bhdam_r.Manifest.from_canonical_bytes(rd("manifest.json"))
            spub = bhdam_r.load_public_key(json.loads(rd("sender_sig_pub.json")))
            evx = ev_for(mx)
            outx = r.receive(mx, rd("manifest.sig"), spub,
                             [(i, rd(f"shard{i}.bin")) for i in (1, 2, 4, 5)], evx)
            receipt_pub = bhdam_r.load_public_key(json.loads(json.dumps(
                bhdam_r.export_public_key(r.receipt_public_key()))))
            ok = (outx == PACKAGE and evx.trust_state == "R5" and mx.suite == suite
                  and Recipient.verify_receipt(
                      json.loads(json.dumps(evx.receipt)), evx.receipt_signature_hex,
                      receipt_pub,
                      manifest=bhdam_r.Manifest.from_canonical_bytes(rd("manifest.json")),
                      events=json.loads(json.dumps(evx.events))))
        elif proc.stderr:
            print("    sender process failed:", proc.stderr.strip().splitlines()[-1])
    check(f"{tag}: transfer between two separate processes, bytes only, reaches R5", ok)


# --------------------------------------------------------------------------- #
# Why AONT is mandatory outside classic-v1 (runs on any install)
# --------------------------------------------------------------------------- #
def _read_shard_with_dek(dek: bytes, m, shard: bytes, index: int):
    """What ONE captured primary shard yields to someone who holds the DEK.

    Without AONT the first k shards are literal slices of the AES-GCM
    ciphertext (zfec is systematic), and GCM is CTR underneath, so a slice at a
    known offset decrypts on its own. Returns (plaintext offset, bytes).
    """
    header = 12                                   # segment count + length
    start = index * len(shard)                    # shard offset in the package
    p0 = max(0, start - header)                   # matching plaintext offset
    nonce = bytes.fromhex(m.aead_nonce)[:4] + (0).to_bytes(8, "big")  # segment 0
    counter = nonce + (2 + p0 // 16).to_bytes(4, "big")   # GCM data counter
    dec = Cipher(algorithms.AES(dek), modes.CTR(counter)).decryptor()
    dec.update(b"\x00" * (p0 % 16))               # align inside the AES block
    return p0, dec.update(shard[max(0, header - start):])


def exposure_checks() -> None:
    s, sk, r, kem = party(SUITE_CLASSIC)
    pub = kem.public_key()

    # The adversary of interest recovered the DEK by breaking the key wrap
    # (harvest now, decrypt later) and captured a single channel: shard 1.
    m, _, sh, _, _ = s.build_transfer(FILES, r.recipient_id, pub, K, N, CH,
                                      use_aont=False)
    p0, got = _read_shard_with_dek(r._unwrap_dek(m), m, sh[1], 1)
    check("no AONT: one shard + the DEK reads 1/k of the dataset",
          len(got) > 1000 and got == PACKAGE[p0:p0 + len(got)])

    m, _, sh, _, _ = s.build_transfer(FILES, r.recipient_id, pub, K, N, CH,
                                      use_aont=True)
    p0, got = _read_shard_with_dek(r._unwrap_dek(m), m, sh[1], 1)
    check("AONT: the same shard + the DEK reads nothing",
          got != PACKAGE[p0:p0 + len(got)])

    # All-or-nothing: with one of the k shards missing, the transform cannot be
    # inverted (the inner key depends on every byte of the package).
    whole = b"".join(sh[:K])[:m.orig_package_len]
    holed = sh[0] + bytes(len(sh[1])) + sh[2] + sh[3]
    good = bhdam_r.aont_decode(whole)
    bad = bhdam_r.aont_decode(holed[:m.orig_package_len])
    blocks = lambda b: {b[i:i + 16] for i in range(0, len(b) - 15, 16)}
    check("AONT: k-1 shards decode to bytes unrelated to the ciphertext",
          not (blocks(good) & blocks(bad)))


# --------------------------------------------------------------------------- #
# hybrid-v1 and pq-v1
# --------------------------------------------------------------------------- #
def suite_checks(suite: str) -> None:
    tag = suite.split("/")[1]
    s, sk, r, kem = party(suite)
    spub, rpub = sk.public_key(), kem.public_key()
    all_of = lambda shards: list(enumerate(shards))
    sha384 = lambda b: hashlib.sha384(b).hexdigest()

    def fresh():
        return s.build_transfer(FILES, r.recipient_id, rpub, K, N, CH)

    # round trip with exactly k shards (two channels lost)
    m, _, sh, sig, ev_s = fresh()
    ev = ev_for(m)
    out = r.receive(m, sig, spub, [(i, sh[i]) for i in (0, 2, 3, 5)], ev)
    check(f"{tag}: reconstruct with exactly k shards reaches R5",
          ev.trust_state == "R5" and out == PACKAGE)

    raw = m.canonical_bytes()
    wire = json.loads(raw)
    check(f"{tag}: suite is in the signed manifest, AONT on by default",
          wire.get("suite") == suite and m.aont is True
          and set(m.dek_wrap) == {"hpke"} and len(sig) == SIG_LEN[suite])

    # ---- SHA-384 everywhere, recomputed here from the raw bytes ----
    package = b"".join(sh[:K])[:m.orig_package_len]     # zfec is systematic
    check(f"{tag}: every manifest digest is SHA-384, under neutral names",
          wire.get("hash_alg") == "SHA-384" and b"sha256" not in raw
          and wire["merkle_root"] == merkle("sha384")
          and wire["package_hash"] == sha384(package)
          and all(d["hash"] == sha384(sh[i]) for i, d in enumerate(wire["shards"]))
          and all(f["hash"] == sha384(FILES[f["name"]]) for f in wire["files"]))

    sealed = [e for e in ev_s.events if e["event"] == "sealed"][0]
    check(f"{tag}: AONT is keyed to SHA-384 and the event log says so",
          bhdam_r.aont_decode(package, "sha384")[:4] == b"\x00\x00\x00\x01"
          and bhdam_r.aont_decode(package, "sha256")[:64]
          != bhdam_r.aont_decode(package, "sha384")[:64]
          and sealed.get("hash") == "SHA-384" and sealed.get("suite") == suite)

    covered = json.dumps(ev.events[:-1], sort_keys=True,
                         separators=(",", ":")).encode()
    check(f"{tag}: R5 receipt names the suite, binds SHA-384 digests, verifies",
          ev.receipt.get("suite") == suite
          and ev.receipt.get("manifest_hash") == sha384(raw)
          and ev.receipt.get("events_hash") == sha384(covered)
          and "sha256" not in json.dumps(ev.receipt)
          and len(ev.receipt_signature_hex) // 2 == SIG_LEN[suite]
          and Recipient.verify_receipt(ev.receipt, ev.receipt_signature_hex,
                                       r.receipt_public_key(), manifest=m,
                                       events=ev.events))

    # ---- receipt forgeries ----
    other_sig_pub = bhdam_r.generate_signing_key(suite).public_key()
    classic_pub = bhdam_r.generate_signing_key(SUITE_CLASSIC).public_key()
    forged_events = list(ev.events) + [{"t": 0.0, "event": "forged_event"}]
    stripped = dict(ev.receipt); del stripped["suite"]
    check(f"{tag}: receipt refused under a wrong key, a classic key, a "
          "tampered event log or with the suite removed",
          not Recipient.verify_receipt(ev.receipt, ev.receipt_signature_hex,
                                       other_sig_pub)
          and not Recipient.verify_receipt(ev.receipt, ev.receipt_signature_hex,
                                           classic_pub)
          and not Recipient.verify_receipt(ev.receipt, ev.receipt_signature_hex,
                                           r.receipt_public_key(), manifest=m,
                                           events=forged_events)
          and not Recipient.verify_receipt(stripped, ev.receipt_signature_hex,
                                           r.receipt_public_key()))

    # ---- key wrap ----
    m, _, sh, sig, _ = fresh()
    raw = m.canonical_bytes()
    other = Recipient(r.recipient_id, bhdam_r.generate_kem_key(suite))
    check(f"{tag}: wrong recipient KEM key is refused",
          refused(lambda: other.receive(m, sig, spub, all_of(sh), ev_for(m)),
                  "DEK unwrap failed"))

    # the wrap opened here with the library's HPKE directly: ML-KEM-1024
    # (+ P-384 in hybrid-v1) with HKDF-SHA384 opens it, HKDF-SHA256 does not
    from cryptography.hazmat.primitives import hpke
    kem_id = (hpke.KEM.MLKEM1024_P384 if suite == SUITE_HYBRID
              else hpke.KEM.MLKEM1024)
    info = bhdam_r._wrap_context(suite, m.transfer_id, m.sender_id, m.recipient_id)
    sealed = bytes.fromhex(m.dek_wrap["hpke"])
    raw_kem = (hpke.MLKEM1024P384PrivateKey(kem.mlkem, kem.ecdh)
               if suite == SUITE_HYBRID else kem)
    opener = lambda kdf: hpke.Suite(kem_id, kdf, hpke.AEAD.AES_256_GCM).decrypt(
        sealed, raw_kem, info)
    check(f"{tag}: key wrap is HPKE with ML-KEM-1024 and HKDF-SHA384",
          opener(hpke.KDF.HKDF_SHA384) == r._unwrap_dek(m)
          and raises(Exception, lambda: opener(hpke.KDF.HKDF_SHA256)))

    ok = r._unwrap_dek(m) is not None
    for fld, value in (("transfer_id", "00000000-0000-0000-0000-000000000000"),
                       ("sender_id", "Other-Hospital"),
                       ("recipient_id", "Other-Lab")):
        moved = dataclasses.replace(m, **{fld: value})
        ok = ok and refused(lambda: r._unwrap_dek(moved), "DEK unwrap failed")
    check(f"{tag}: wrap is bound to transfer, sender and recipient ids", ok)

    # ---- manifest signature ----
    def bad_sig(b: bytes) -> bool:
        return refused(lambda: r.receive(m, b, spub, all_of(sh), ev_for(m)),
                       "manifest signature invalid")

    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    ok = bad_sig(flip(sig, 0)) and bad_sig(flip(sig, len(sig) - 1))
    if suite == SUITE_HYBRID:
        # either half alone is not a signature, and corrupting either half fails
        ok = ok and bad_sig(sig[:96]) and bad_sig(sig[96:])
    check(f"{tag}: a corrupted or partial manifest signature is refused", ok)

    if suite == SUITE_HYBRID:
        der = encode_dss_signature(int.from_bytes(sig[:48], "big"),
                                   int.from_bytes(sig[48:96], "big"))
        ecdsa_pub, alg = sk.ecdsa.public_key(), ec.ECDSA(hashes.SHA384())
        labelled = bhdam_r._sig_input(suite, "manifest", raw)
        check("hybrid-v1: the ECDSA half signs the labelled message, not the "
              "bare manifest",
              not raises(Exception, lambda: ecdsa_pub.verify(der, labelled, alg))
              and raises(Exception, lambda: ecdsa_pub.verify(der, raw, alg)))

    check(f"{tag}: a manifest signature does not verify as a receipt signature",
          raises(Exception, lambda: bhdam_r.verify_message(
              spub, suite, "receipt", sig, raw)))

    # ---- downgrade ----
    forged = dataclasses.replace(m, suite=SUITE_CLASSIC)
    check(f"{tag}: suite rewritten to classic breaks the signature",
          refused(lambda: r.receive(forged, sig, spub, all_of(sh), ev_for(m)),
                  "manifest signature invalid"))

    check(f"{tag}: a classic sender key cannot vouch for the manifest",
          refused(lambda: r.receive(m, sig, classic_pub, all_of(sh), ev_for(m)),
                  "manifest signature invalid"))

    cs, csk, cr, ckem = party(SUITE_CLASSIC)
    mc, _, shc, sigc, _ = cs.build_transfer(FILES, r.recipient_id,
                                            ckem.public_key(), K, N, CH,
                                            use_aont=True)
    evc = ev_for(mc)
    check(f"{tag}: recipient refuses a validly signed classic transfer",
          refused(lambda: r.receive(mc, sigc, csk.public_key(), all_of(shc), evc),
                  "suite mismatch")
          and any(e.get("reason") == "suite_mismatch" for e in evc.events))
    check(f"{tag}: classic recipient refuses a {tag} transfer",
          refused(lambda: cr.receive(m, sig, spub, all_of(sh), ev_for(m)),
                  "suite mismatch"))

    # ---- AONT is mandatory ----
    no_aont = dataclasses.replace(m, aont=False)        # signed by the real sender
    sig2 = bhdam_r.sign_message(sk, suite, "manifest", no_aont.canonical_bytes())
    check(f"{tag}: AONT cannot be switched off (sender and recipient side)",
          raises(ValueError, lambda: s.build_transfer(
              FILES, r.recipient_id, rpub, K, N, CH, use_aont=False))
          and refused(lambda: r.receive(no_aont, sig2, spub, all_of(sh),
                                        ev_for(m)), "requires AONT"))

    # ---- keys of different suites cannot be mixed ----
    check(f"{tag}: mixing keys of different suites is rejected up front",
          raises(ValueError, lambda: cs.build_transfer(
              FILES, r.recipient_id, rpub, K, N, CH))
          and raises(ValueError, lambda: s.build_transfer(
              FILES, r.recipient_id, ckem.public_key(), K, N, CH))
          and raises(ValueError, lambda: Recipient("x", kem, signing_key=csk)))


def level_checks() -> None:
    """Only the level-5 parameter sets are accepted; smaller ones have no suite."""
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    p256 = ec.generate_private_key(ec.SECP256R1())
    check("keys below the suite level (ML-KEM-768, ML-DSA-65, P-256) are rejected",
          raises(TypeError, lambda: Recipient("x", mlkem.MLKEM768PrivateKey.generate()))
          and raises(TypeError, lambda: Sender("x", mldsa.MLDSA65PrivateKey.generate()))
          and raises(TypeError, lambda: bhdam_r.HybridSigningKey(
              p256, mldsa.MLDSA87PrivateKey.generate()))
          and raises(TypeError, lambda: bhdam_r.HybridSigningKey(
              ec.generate_private_key(ec.SECP384R1()),
              mldsa.MLDSA65PrivateKey.generate()))
          and raises(TypeError, lambda: bhdam_r.HybridKemPrivateKey(
              mlkem.MLKEM768PrivateKey.generate(),
              ec.generate_private_key(ec.SECP384R1())))
          and raises(TypeError, lambda: bhdam_r.HybridKemPrivateKey(
              mlkem.MLKEM1024PrivateKey.generate(), p256)))


def main() -> int:
    require_pq = "--require-pq" in sys.argv[1:]
    classic_checks()
    paper_evidence_checks()
    wire_checks(SUITE_CLASSIC)
    exposure_checks()
    skipped = not bhdam_r.pq_available()
    if skipped:
        import cryptography
        print(f"  [{'FAIL' if require_pq else 'SKIPPED'}] hybrid-v1, pq-v1: need "
              f"cryptography>=48 (installed {cryptography.__version__})")
    else:
        for suite in (SUITE_HYBRID, SUITE_PQ):
            suite_checks(suite)
            wire_checks(suite)
            stored_pq_evidence_check(suite)
        level_checks()

    passed = sum(ok for _, ok in results)
    print(f"\n  {passed}/{len(results)} checks passed"
          + ("  (post-quantum suites skipped)" if skipped else ""))
    if skipped and require_pq:
        print("  --require-pq: post-quantum suites were not validated")
        return 2
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
