#!/usr/bin/env python3
"""
BHDAM-R -- Biotech Health Data Resilient Replication Model
Proof-of-Concept reference implementation.

This module implements the transfer lifecycle described in the BHDAM-R paper
(Sections 8.1-8.6), the transfer trust states R0-R5 (Section 9), the security
test suite (Section 14) and the evaluation metrics (Section 16). It is meant to
accompany the paper as reproducible artefact evidence, not as production code.

Cryptographic composition (Section 8.3 / 10.1):

    dataset
      -> canonicalise + per-file SHA-256 + Merkle root      (manifest, Sec 8.2)
      -> AES-256-GCM with fresh random DEK                   (AEAD, recipient-only)
      -> [optional] AONT package transform over ciphertext   (Sec 3 / point 3)
      -> k-of-n Reed-Solomon erasure coding (zfec)           (Sec 8.4)
      -> Ed25519 signature over manifest + shard descriptors (Sec 8.5)
      -> DEK wrapped for recipient via X25519 ECIES          (Sec 8.3)

Cipher suites (crypto-agility, added after paper v1). The suite identifier is
carried inside the signed manifest and fixes the hash, the DEK wrap, the
signature scheme of the manifest and of the R5 receipt, and whether AONT is
mandatory:

    suite               hash     DEK wrap                    signatures               AONT
    BHDAM-R/classic-v1  SHA-256  X25519 + HKDF + AES-GCM     Ed25519                  optional
    BHDAM-R/hybrid-v1   SHA-384  HPKE, P-384 + ML-KEM-1024   ECDSA P-384 + ML-DSA-87  required
    BHDAM-R/pq-v1       SHA-384  HPKE, ML-KEM-1024           ML-DSA-87                required

classic-v1 is the paper-v1 construction, byte for byte. pq-v1 uses the CNSA 2.0
algorithm set (ML-KEM-1024, ML-DSA-87, SHA-384, AES-256). hybrid-v1 pairs it
with the classical P-384 primitives of CNSA 1.0 and stays secure while either
half holds (both signatures must verify). In both, SHA-384 replaces SHA-256
everywhere: files, Merkle tree, package, shards, AONT, manifest and event-log
digests, HKDF inside HPKE and the ECDSA message hash. This is a choice of
parameter sets, not a compliance claim and not a statement about the security
level of the protocol as a whole: nothing here is a validated implementation.

Standards status: ML-KEM (FIPS 203), ML-DSA (FIPS 204) and the HPKE framework
(RFC 9180) are final. The ML-KEM and hybrid KEMs for HPKE are NOT part of
RFC 9180; they come from an IETF Internet-Draft (draft-ietf-hpke-pq) as
implemented by `cryptography`, so the key-wrap format of the post-quantum
suites may still change. The dual signature of hybrid-v1 is a both-must-verify
construction of this prototype, not the IETF composite-signature format.
Out of scope, as for the rest of the prototype: certificates, revocation,
key storage and rotation, and trusted timestamping, which long-term validity
of R5 evidence also needs.

Threat-model note (point 2): confidentiality holds for any adversary controlling
t <= n channels, because dispersal is applied to AEAD ciphertext under a fresh
random DEK; the threshold k governs *availability*, not confidentiality. When the
AONT stage is enabled (AONT-RS, Resch & Plank, FAST 2011), the threshold ALSO
becomes a confidentiality boundary: k-1 shards reveal nothing, even about the
ciphertext, reducing dependence on DEK secrecy.

Primitives / references:
  AES-GCM            NIST SP 800-38D
  Ed25519            RFC 8032
  X25519 + HKDF      RFC 7748 / RFC 5869
  Reed-Solomon       Reed & Solomon 1960; zfec (Tahoe-LAFS)
  AONT / package     Rivest 1997; AONT-RS: Resch & Plank, FAST 2011
"""

from __future__ import annotations

import hashlib
import math
import struct
import hmac
import json
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from typing import Optional

import zfec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

# 1.7.0 is the implementation behind the results of the paper (classic-v1 only).
# 2.0.0 adds the post-quantum cipher suites; classic-v1 output is unchanged.
__version__ = "2.0.0-rc1"

# HPKE, ML-KEM and ML-DSA need cryptography >= 48. The classic suite does not,
# so the pinned environment of the paper (cryptography 46.0.6) keeps working
# unchanged and only the post-quantum suites are unavailable there.
try:
    from cryptography.hazmat.primitives import hpke as _hpke
    from cryptography.hazmat.primitives.asymmetric import (
        mlkem as _mlkem, mldsa as _mldsa)
except ImportError:
    _hpke = _mlkem = _mldsa = None


# --------------------------------------------------------------------------- #
# Cipher suites (crypto-agility)
# --------------------------------------------------------------------------- #
# The suite lives in the signed manifest, so the recipient reads it from
# authenticated data. Key types map one-to-one to suites: a key can never be
# used under a construction it was not generated for, and the sender's signing
# key, the recipient's KEM key and the recipient's receipt key must all belong
# to the same suite. There is no negotiation and no fallback.
SUITE_CLASSIC = "BHDAM-R/classic-v1"
SUITE_HYBRID = "BHDAM-R/hybrid-v1"
SUITE_PQ = "BHDAM-R/pq-v1"
SUITES = (SUITE_CLASSIC, SUITE_HYBRID, SUITE_PQ)

# Hash per suite (hashlib name). The post-quantum suites use SHA-384 for every
# digest: files, Merkle tree, package, shards, AONT, manifest and event log,
# plus HKDF-SHA384 inside HPKE and SHA-384 inside ECDSA.
_HASH = {SUITE_CLASSIC: "sha256", SUITE_HYBRID: "sha384", SUITE_PQ: "sha384"}
HASH_LABEL = {"sha256": "SHA-256", "sha384": "SHA-384"}

# HPKE key encapsulation per suite (KDF: HKDF-SHA384, AEAD: AES-256-GCM).
_HPKE_KEM = {SUITE_HYBRID: "MLKEM1024_P384", SUITE_PQ: "MLKEM1024"}

ED25519_SIG_LEN = 64
ECDSA_P384_SIG_LEN = 96         # raw r || s, fixed length
MLDSA87_SIG_LEN = 4627          # FIPS 204, ML-DSA-87


def _check_hybrid_pair(ecdsa_key, mldsa_key, private: bool) -> None:
    ec_type = ec.EllipticCurvePrivateKey if private else ec.EllipticCurvePublicKey
    if not isinstance(ecdsa_key, ec_type) or ecdsa_key.curve.name != "secp384r1":
        raise TypeError("hybrid-v1 needs an ECDSA key on P-384")
    pq_type = None if _mldsa is None else (
        _mldsa.MLDSA87PrivateKey if private else _mldsa.MLDSA87PublicKey)
    if pq_type is None or not isinstance(mldsa_key, pq_type):
        raise TypeError("hybrid-v1 needs an ML-DSA-87 key")


@dataclass(frozen=True)
class HybridVerifyKey:
    """Public half of a hybrid signer: ECDSA P-384 and ML-DSA-87, used together."""
    ecdsa: object
    mldsa: object

    def __post_init__(self):
        _check_hybrid_pair(self.ecdsa, self.mldsa, private=False)


@dataclass(frozen=True)
class HybridSigningKey:
    """Signer for hybrid-v1: one ECDSA P-384 key and one ML-DSA-87 key."""
    ecdsa: object
    mldsa: object

    def __post_init__(self):
        _check_hybrid_pair(self.ecdsa, self.mldsa, private=True)

    def public_key(self) -> HybridVerifyKey:
        return HybridVerifyKey(self.ecdsa.public_key(), self.mldsa.public_key())


def _check_hybrid_kem(mlkem_key, ecdh_key, private: bool) -> None:
    ec_type = ec.EllipticCurvePrivateKey if private else ec.EllipticCurvePublicKey
    if not isinstance(ecdh_key, ec_type) or ecdh_key.curve.name != "secp384r1":
        raise TypeError("hybrid-v1 needs an ECDH key on P-384")
    pq_type = None if _mlkem is None else (
        _mlkem.MLKEM1024PrivateKey if private else _mlkem.MLKEM1024PublicKey)
    if pq_type is None or not isinstance(mlkem_key, pq_type):
        raise TypeError("hybrid-v1 needs an ML-KEM-1024 key")


@dataclass(frozen=True)
class HybridKemPublicKey:
    """Recipient public key for hybrid-v1: ML-KEM-1024 and ECDH P-384.

    The two halves are kept as separate keys so the public key can be exported
    (see export_public_key); the HPKE key object is built from them on use.
    """
    mlkem: object
    ecdh: object

    def __post_init__(self):
        _check_hybrid_kem(self.mlkem, self.ecdh, private=False)

    def _hpke_key(self):
        return _hpke.MLKEM1024P384PublicKey(self.mlkem, self.ecdh)


@dataclass(frozen=True)
class HybridKemPrivateKey:
    """Recipient private key for hybrid-v1: ML-KEM-1024 and ECDH P-384."""
    mlkem: object
    ecdh: object

    def __post_init__(self):
        _check_hybrid_kem(self.mlkem, self.ecdh, private=True)

    def public_key(self) -> HybridKemPublicKey:
        return HybridKemPublicKey(self.mlkem.public_key(), self.ecdh.public_key())

    def _hpke_key(self):
        return _hpke.MLKEM1024P384PrivateKey(self.mlkem, self.ecdh)


_PQ_OK: Optional[bool] = None   # probed once, on first use


def pq_available() -> bool:
    """True if the installed `cryptography` can run hybrid-v1 and pq-v1."""
    global _PQ_OK
    if _PQ_OK is None:
        ok = (_hpke is not None
              and all(hasattr(_hpke.KEM, name) for name in _HPKE_KEM.values())
              and hasattr(_hpke.KDF, "HKDF_SHA384")
              and hasattr(_hpke, "MLKEM1024P384PrivateKey"))
        if ok:
            try:  # the API can exist while the backend lacks the algorithms
                _mlkem.MLKEM1024PrivateKey.generate()
                _mldsa.MLDSA87PrivateKey.generate()
            except Exception:
                ok = False
        _PQ_OK = ok
    return _PQ_OK


def available_suites() -> tuple:
    """Suites the installed `cryptography` can run."""
    return SUITES if pq_available() else (SUITE_CLASSIC,)


def _require_suite(suite: str) -> None:
    if suite not in SUITES:
        raise ValueError(f"unknown suite: {suite!r}")
    if suite != SUITE_CLASSIC and not pq_available():
        import cryptography
        raise RuntimeError(
            f"suite {suite} needs cryptography>=48 with ML-KEM and ML-DSA "
            f"support (installed: {cryptography.__version__})")


def hash_name(suite: str) -> str:
    """hashlib name of the suite's hash: "sha256" (classic-v1) or "sha384"."""
    if suite not in _HASH:
        raise ValueError(f"unknown suite: {suite!r}")
    return _HASH[suite]


def requires_aont(suite: str) -> bool:
    """AONT is mandatory outside classic-v1.

    AONT is the one confidentiality layer that rests on symmetric primitives
    only: below k shards, recovering anything requires breaking AES or the
    hash, whatever happens to the key wrap (the computational argument of
    AONT-RS, not a formal proof for this code). The post-quantum suites
    therefore never run without it.
    """
    return suite != SUITE_CLASSIC


def generate_kem_key(suite: str = SUITE_CLASSIC):
    """Fresh recipient KEM private key for `suite`."""
    _require_suite(suite)
    if suite == SUITE_CLASSIC:
        return X25519PrivateKey.generate()
    if suite == SUITE_HYBRID:
        return HybridKemPrivateKey(_mlkem.MLKEM1024PrivateKey.generate(),
                                   ec.generate_private_key(ec.SECP384R1()))
    return _mlkem.MLKEM1024PrivateKey.generate()


def generate_signing_key(suite: str = SUITE_CLASSIC):
    """Fresh signing key for `suite` (sender manifests, recipient receipts)."""
    _require_suite(suite)
    if suite == SUITE_CLASSIC:
        return Ed25519PrivateKey.generate()
    if suite == SUITE_HYBRID:
        return HybridSigningKey(ec.generate_private_key(ec.SECP384R1()),
                                _mldsa.MLDSA87PrivateKey.generate())
    return _mldsa.MLDSA87PrivateKey.generate()


def suite_for_kem_key(key) -> str:
    """Suite implied by a recipient KEM key (public or private)."""
    if isinstance(key, (X25519PublicKey, X25519PrivateKey)):
        return SUITE_CLASSIC
    if isinstance(key, (HybridKemPublicKey, HybridKemPrivateKey)):
        return SUITE_HYBRID
    if _mlkem is not None and isinstance(
            key, (_mlkem.MLKEM1024PublicKey, _mlkem.MLKEM1024PrivateKey)):
        return SUITE_PQ
    raise TypeError(f"unsupported recipient KEM key type: {type(key).__name__}")


def suite_for_signing_key(key) -> str:
    """Suite implied by a signing key (public or private)."""
    if isinstance(key, (Ed25519PublicKey, Ed25519PrivateKey)):
        return SUITE_CLASSIC
    if isinstance(key, (HybridVerifyKey, HybridSigningKey)):
        return SUITE_HYBRID
    if _mldsa is not None and isinstance(
            key, (_mldsa.MLDSA87PublicKey, _mldsa.MLDSA87PrivateKey)):
        return SUITE_PQ
    raise TypeError(f"unsupported signing key type: {type(key).__name__}")


_HEX_DIGITS = frozenset("0123456789abcdef")


def _is_hex(v, nbytes: Optional[int] = None) -> bool:
    """Lower-case hex string; of exactly `nbytes` bytes when given."""
    if not isinstance(v, str) or not v or len(v) % 2 or not set(v) <= _HEX_DIGITS:
        return False
    return nbytes is None or len(v) == 2 * nbytes


def _lp(*parts: bytes) -> bytes:
    """Length-prefixed concatenation: distinct part lists never collide."""
    return b"".join(struct.pack(">H", len(p)) + p for p in parts)


def _wrap_context(suite: str, transfer_id: str, sender_id: str,
                  recipient_id: str) -> bytes:
    """HPKE `info`: binds the wrapped DEK to its suite, transfer and parties.

    A wrap lifted into another transfer, sender, recipient or suite fails to open.
    """
    return _lp(b"BHDAM-R-dek-wrap", suite.encode(), transfer_id.encode(),
               sender_id.encode(), recipient_id.encode())


def _hpke_suite(suite: str):
    _require_suite(suite)
    return _hpke.Suite(getattr(_hpke.KEM, _HPKE_KEM[suite]),
                       _hpke.KDF.HKDF_SHA384, _hpke.AEAD.AES_256_GCM)


# --------------------------------------------------------------------------- #
# Signatures, per suite
# --------------------------------------------------------------------------- #
def _sig_input(suite: str, role: str, msg: bytes) -> bytes:
    """What the post-quantum suites sign: the message under a label.

    The label carries the suite and the role ("manifest" or "receipt"), so
    neither half of a hybrid signature is a plain signature of the message and
    a manifest signature cannot be replayed as a receipt signature.
    """
    return _lp(b"BHDAM-R-sig", suite.encode(), role.encode()) + msg


def _ecdsa_sign_raw(key, m: bytes) -> bytes:
    """ECDSA P-384 / SHA-384 as fixed-length r || s (96 bytes)."""
    r, s = decode_dss_signature(key.sign(m, ec.ECDSA(hashes.SHA384())))
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")


def _ecdsa_verify_raw(pub, raw: bytes, m: bytes) -> None:
    der = encode_dss_signature(int.from_bytes(raw[:48], "big"),
                               int.from_bytes(raw[48:], "big"))
    pub.verify(der, m, ec.ECDSA(hashes.SHA384()))


def sign_message(key, suite: str, role: str, msg: bytes) -> bytes:
    """Sign `msg` under `suite`. hybrid-v1 returns ECDSA P-384 || ML-DSA-87."""
    key_suite = suite_for_signing_key(key)
    if key_suite != suite:
        raise ValueError(f"signing key is for {key_suite}, not {suite}")
    if suite == SUITE_CLASSIC:
        return key.sign(msg)                 # paper v1: the raw message
    m = _sig_input(suite, role, msg)
    if suite == SUITE_HYBRID:
        return _ecdsa_sign_raw(key.ecdsa, m) + key.mldsa.sign(m)
    return key.sign(m)


def verify_message(pub, suite: str, role: str, signature: bytes,
                   msg: bytes) -> None:
    """Verify a sign_message() signature; raises on any failure.

    hybrid-v1 requires BOTH component signatures to verify.
    """
    key_suite = suite_for_signing_key(pub)
    if key_suite != suite:
        raise ValueError(f"verification key is for {key_suite}, not {suite}")
    if suite == SUITE_CLASSIC:
        pub.verify(signature, msg)
        return
    m = _sig_input(suite, role, msg)
    if suite == SUITE_HYBRID:
        if len(signature) != ECDSA_P384_SIG_LEN + MLDSA87_SIG_LEN:
            raise ValueError("hybrid signature has the wrong length")
        _ecdsa_verify_raw(pub.ecdsa, signature[:ECDSA_P384_SIG_LEN], m)
        pub.mldsa.verify(signature[ECDSA_P384_SIG_LEN:], m)
        return
    pub.verify(signature, m)


def public_key_hex(pub) -> dict:
    """Public key material per algorithm, hex (for evidence packages).

    Ed25519 and ML-DSA-87 keys are raw; the P-384 key is the uncompressed
    X9.62 point.
    """
    raw = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    point = (serialization.Encoding.X962,
             serialization.PublicFormat.UncompressedPoint)
    suite = suite_for_signing_key(pub)
    if suite == SUITE_CLASSIC:
        return {"ed25519": pub.public_bytes(*raw).hex()}
    if suite == SUITE_HYBRID:
        return {"ecdsa-p384": pub.ecdsa.public_bytes(*point).hex(),
                "ml-dsa-87": pub.mldsa.public_bytes_raw().hex()}
    return {"ml-dsa-87": pub.public_bytes_raw().hex()}


def export_public_key(pub) -> dict:
    """JSON-ready form of a public key, to hand it to the other party.

    Works for recipient KEM keys ("use": "kem") and for signature verification
    keys ("use": "sig") of every suite. This only moves key material between
    systems: whether an imported key is to be trusted is the PKI question the
    prototype leaves out (certificates, revocation). Private keys are not
    exportable here; their storage and rotation are out of scope too.
    """
    raw = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    point = (serialization.Encoding.X962,
             serialization.PublicFormat.UncompressedPoint)
    try:
        suite, use = suite_for_kem_key(pub), "kem"
    except TypeError:
        suite, use = suite_for_signing_key(pub), "sig"
    if use == "sig":
        key = public_key_hex(pub)
    elif suite == SUITE_CLASSIC:
        key = {"x25519": pub.public_bytes(*raw).hex()}
    elif suite == SUITE_HYBRID:
        key = {"ecdh-p384": pub.ecdh.public_bytes(*point).hex(),
               "ml-kem-1024": pub.mlkem.public_bytes_raw().hex()}
    else:
        key = {"ml-kem-1024": pub.public_bytes_raw().hex()}
    return {"suite": suite, "use": use, "key": key}


def public_key_fingerprint(pub) -> str:
    """SHA-384 fingerprint (hex) of a public key, for out-of-band comparison.

    Importing a key says nothing about whose it is. Without a PKI, the two
    organisations compare this value over a channel they already trust before
    relying on the key, as with SSH host keys.
    """
    blob = json.dumps(export_public_key(pub), sort_keys=True,
                      separators=(",", ":")).encode()
    return hashlib.sha384(blob).hexdigest()


def load_public_key(data: dict):
    """Inverse of export_public_key(); raises ValueError on anything malformed."""
    try:
        suite, use, key = data["suite"], data["use"], data["key"]
        _require_suite(suite)
        b = {name: bytes.fromhex(value) for name, value in key.items()}
        p384 = lambda v: ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP384R1(), v)
        expected = {
            ("kem", SUITE_CLASSIC): {"x25519"},
            ("kem", SUITE_HYBRID): {"ecdh-p384", "ml-kem-1024"},
            ("kem", SUITE_PQ): {"ml-kem-1024"},
            ("sig", SUITE_CLASSIC): {"ed25519"},
            ("sig", SUITE_HYBRID): {"ecdsa-p384", "ml-dsa-87"},
            ("sig", SUITE_PQ): {"ml-dsa-87"},
        }[(use, suite)]
        if set(b) != expected:
            raise ValueError(f"expected key parts {sorted(expected)}")
        if use == "kem":
            if suite == SUITE_CLASSIC:
                return X25519PublicKey.from_public_bytes(b["x25519"])
            mlkem = _mlkem.MLKEM1024PublicKey.from_public_bytes(b["ml-kem-1024"])
            if suite == SUITE_HYBRID:
                return HybridKemPublicKey(mlkem, p384(b["ecdh-p384"]))
            return mlkem
        if suite == SUITE_CLASSIC:
            return Ed25519PublicKey.from_public_bytes(b["ed25519"])
        mldsa = _mldsa.MLDSA87PublicKey.from_public_bytes(b["ml-dsa-87"])
        if suite == SUITE_HYBRID:
            return HybridVerifyKey(p384(b["ecdsa-p384"]), mldsa)
        return mldsa
    except RuntimeError:
        raise                      # suite known but not available in this install
    except Exception as e:
        raise ValueError(f"malformed public key: {e}")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_hex(data: bytes, alg: str = "sha256") -> str:
    """Hex digest under a hashlib algorithm name (see hash_name())."""
    return hashlib.new(alg, data).hexdigest()


def _hash_many(items: list[bytes], workers: int = 1,
               alg: str = "sha256") -> list[str]:
    """Hash a list of byte strings, optionally across threads.

    hashlib releases the GIL for inputs larger than a few KB, so threads give
    real parallelism on multiple cores without copying shard bytes between
    processes. Order of results matches the input order.
    """
    one = lambda b: hashlib.new(alg, b).hexdigest()
    if workers <= 1 or len(items) <= 1:
        return [one(b) for b in items]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(one, items))


def merkle_root(leaves: list[bytes], alg: str = "sha256") -> str:
    """Binary Merkle root over pre-hashed leaves (Section 8.2)."""
    h = lambda b: hashlib.new(alg, b).digest()
    if not leaves:
        return h(b"").hex()
    layer = [h(leaf) for leaf in leaves]
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])  # duplicate last (standard padding)
        layer = [h(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0].hex()


class _Timer:
    """Lightweight per-stage timer. If `sink` is None, timing is a no-op."""
    def __init__(self, sink: Optional[dict]):
        self.sink = sink
        self._t0 = None

    def start(self):
        if self.sink is not None:
            self._t0 = time.perf_counter()

    def stop(self, key: str):
        if self.sink is not None and self._t0 is not None:
            self.sink[key] = self.sink.get(key, 0.0) + (
                time.perf_counter() - self._t0) * 1000.0


# --------------------------------------------------------------------------- #
# AONT package transform (canonical AONT-RS, Resch & Plank 2011)
# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# Segmented AEAD (v1.4): AES-256-GCM has a hard per-invocation limit of
# 2**31-1 bytes. To support arbitrarily large payloads with bounded per-call
# memory, the package is sealed in independent 1 GiB segments. Each segment
# uses a distinct nonce derived from a fresh per-transfer base nonce and the
# segment index, and binds (index, total) into its AAD so that reordering or
# truncation of segments is detected. Payloads below the segment size produce a
# single segment, so the format is uniform for all sizes.
# --------------------------------------------------------------------------- #
AEAD_SEGMENT = 1 << 30  # 1 GiB

def _segment_nonce(base_nonce12: bytes, idx: int) -> bytes:
    """12-byte nonce = 4 fixed bytes from the per-transfer base + 8-byte counter."""
    return base_nonce12[:4] + struct.pack(">Q", idx)

def aead_seal_segmented(key: bytes, base_nonce12: bytes, data: bytes, aad: bytes) -> bytes:
    aead = AESGCM(key)
    n_seg = max(1, (len(data) + AEAD_SEGMENT - 1) // AEAD_SEGMENT)
    out = struct.pack(">I", n_seg)
    for i in range(n_seg):
        seg = data[i * AEAD_SEGMENT:(i + 1) * AEAD_SEGMENT]
        seg_aad = aad + struct.pack(">II", i, n_seg)
        ct = aead.encrypt(_segment_nonce(base_nonce12, i), seg, seg_aad)
        out += struct.pack(">Q", len(ct)) + ct
    return out

def aead_open_segmented(key: bytes, base_nonce12: bytes, blob: bytes, aad: bytes) -> bytes:
    aead = AESGCM(key)
    (n_seg,) = struct.unpack(">I", blob[:4]); off = 4
    parts = []
    for i in range(n_seg):
        (clen,) = struct.unpack(">Q", blob[off:off + 8]); off += 8
        ct = blob[off:off + clen]; off += clen
        seg_aad = aad + struct.pack(">II", i, n_seg)
        parts.append(aead.decrypt(_segment_nonce(base_nonce12, i), ct, seg_aad))
    return b"".join(parts)


def aont_encode(data: bytes, alg: str = "sha256") -> bytes:
    """
    All-or-nothing transform over `data`.
    Package = AES-CTR(K, data) || (K XOR H(ciphertext)), H = SHA-256 by default.
    Recovering K requires the ENTIRE ciphertext, so any missing block => nothing.
    K is internal and keyless from the caller's perspective.
    With `alg="sha384"` (post-quantum suites) H is SHA-384 truncated to the
    32 bytes of K.
    """
    k_internal = os.urandom(32)
    # AES-CTR via AESGCM is not CTR; use AES in CTR mode explicitly:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    nonce = b"\x00" * 16  # deterministic; K is fresh so (K, nonce) never repeats
    enc = Cipher(algorithms.AES(k_internal), modes.CTR(nonce)).encryptor()
    ct = enc.update(data) + enc.finalize()
    digest = hashlib.new(alg, ct).digest()[:32]
    difference = bytes(a ^ b for a, b in zip(k_internal, digest))
    return ct + difference  # last 32 bytes = difference block


def aont_decode(package: bytes, alg: str = "sha256") -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    ct, difference = package[:-32], package[-32:]
    digest = hashlib.new(alg, ct).digest()[:32]
    k_internal = bytes(a ^ b for a, b in zip(difference, digest))
    nonce = b"\x00" * 16
    dec = Cipher(algorithms.AES(k_internal), modes.CTR(nonce)).decryptor()
    return dec.update(ct) + dec.finalize()


# --------------------------------------------------------------------------- #
# Erasure coding (k-of-n, systematic Reed-Solomon via zfec)  -- Section 8.4
# --------------------------------------------------------------------------- #
def erasure_encode(data: bytes, k: int, n: int) -> tuple[list[bytes], int]:
    """Return (n shares, original_length). Any k shares reconstruct `data`."""
    orig_len = len(data)
    pad = (-orig_len) % k
    padded = data + b"\x00" * pad
    block = len(padded) // k
    blocks = [padded[i * block:(i + 1) * block] for i in range(k)]
    shares = zfec.Encoder(k, n).encode(blocks)  # list of n byte strings
    return shares, orig_len


def erasure_decode(
    shares: list[bytes], sharenums: list[int], k: int, n: int, orig_len: int
) -> bytes:
    if len(shares) < k:
        raise ValueError(f"need {k} shares, got {len(shares)}")
    dec = zfec.Decoder(k, n)
    blocks = dec.decode(shares[:k], sharenums[:k])
    return b"".join(blocks)[:orig_len]


# --------------------------------------------------------------------------- #
# Data classes
# --------------------------------------------------------------------------- #
@dataclass
class ShardDescriptor:
    shard_id: str
    transfer_id: str
    sharenum: int
    k: int
    n: int
    size: int
    sha256: str        # shard digest under the suite hash (see Manifest note)
    channel: str


# Wire names of the digest fields. The Python field names keep their paper-v1
# spelling (`sha256`, `package_sha256`) in every suite so existing code keeps
# working; under a SHA-384 suite they hold SHA-384 digests and are serialised
# under neutral names, next to an explicit `hash_alg`.
_NEUTRAL = {"sha256": "hash", "package_sha256": "package_hash"}


def _receipt_hash_keys(suite: str) -> tuple:
    """Names of the manifest and event-log digests inside an R5 receipt."""
    if suite == SUITE_CLASSIC:
        return "manifest_sha256", "events_sha256"
    return "manifest_hash", "events_hash"


# A receipt may not predate the manifest it acknowledges by more than this
# (sender and recipient clocks belong to different organisations).
RECEIPT_CLOCK_SKEW_S = 86400.0


def _receipt_well_formed(receipt, suite: str) -> bool:
    """Shape of an R5 delivery receipt: exact fields, types, ranges and digest
    lengths. Checked before the signature, and whatever else is supplied."""
    if not isinstance(receipt, dict):
        return False
    mkey, ekey = _receipt_hash_keys(suite)
    fields = {"transfer_id", mkey, "recipient_id", "trust_state",
              "event_count", ekey, "issued_utc"}
    if suite != SUITE_CLASSIC:
        fields.add("suite")
    if set(receipt) != fields:
        return False
    dlen = hashlib.new(hash_name(suite)).digest_size
    issued, count = receipt["issued_utc"], receipt["event_count"]
    return (receipt["trust_state"] == "R5"
            and all(isinstance(receipt[k], str) and receipt[k]
                    for k in ("transfer_id", "recipient_id"))
            and type(count) is int and count >= 1
            and type(issued) in (int, float) and math.isfinite(issued)
            and issued > 0
            and _is_hex(receipt[mkey], dlen) and _is_hex(receipt[ekey], dlen))


@dataclass
class Manifest:
    transfer_id: str
    dataset_version: str
    sender_id: str
    recipient_id: str
    created_utc: float
    files: list[dict]              # inventory: name, size, sha256
    merkle_root: str
    k: int
    n: int
    aont: bool
    package_sha256: str           # hash of the (optionally AONT'd) ciphertext package
    orig_package_len: int
    aead_alg: str
    # recipient-only DEK protection, format set by `suite`:
    #   classic-v1          ephemeral_pub, nonce, ciphertext (all hex)
    #   hybrid-v1 / pq-v1   hpke (hex of HPKE enc || ciphertext)
    dek_wrap: dict
    aead_nonce: str              # hex
    shards: list[dict]           # ShardDescriptor dicts
    suite: str = SUITE_CLASSIC   # cipher suite (see SUITES)

    def canonical_bytes(self) -> bytes:
        d = asdict(self)
        # classic-v1 keeps the exact paper-v1 wire format (no `suite` key), so
        # manifests and signatures issued before suites existed still verify
        # and classic transfers sign the same bytes as before. Every other
        # suite is serialised and therefore covered by the manifest signature:
        # adding or removing the key changes the signed bytes either way.
        if d["suite"] == SUITE_CLASSIC:
            del d["suite"]
        else:
            # Post-quantum suites: digests are SHA-384, so the signed manifest
            # says so and does not label them "sha256" (see _NEUTRAL).
            rename = lambda e: {_NEUTRAL.get(k, k): v for k, v in e.items()}
            d = rename(d)
            d["hash_alg"] = HASH_LABEL[hash_name(self.suite)]
            d["files"] = [rename(f) for f in d["files"]]
            d["shards"] = [rename(s) for s in d["shards"]]
        return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()

    @classmethod
    def from_canonical_bytes(cls, data: bytes) -> "Manifest":
        """Rebuild a manifest from its signed wire form.

        Inverse of canonical_bytes(): this is how a recipient in another
        process or organisation obtains the object to pass, with the detached
        signature, to Recipient.receive(). Parsing is strict. The input must be
        exactly the canonical encoding, so the bytes that get verified are the
        bytes that were received, and unknown, missing or mis-typed fields are
        rejected with ValueError. It authenticates nothing by itself: the
        signature is checked by receive().
        """
        if isinstance(data, str):
            data = data.encode()
        try:
            d = json.loads(data)
            if not isinstance(d, dict):
                raise ValueError("top level is not an object")
            suite = d.get("suite", SUITE_CLASSIC)
            if suite not in SUITES:
                raise ValueError(f"unknown suite: {suite!r}")
            if suite != SUITE_CLASSIC:
                if d.pop("hash_alg", None) != HASH_LABEL[hash_name(suite)]:
                    raise ValueError("hash_alg does not match the suite")
                back = {wire: name for name, wire in _NEUTRAL.items()}
                rename = lambda e: {back.get(k, k): v for k, v in e.items()}
                d = rename(d)
                d["files"] = [rename(f) for f in d["files"]]
                d["shards"] = [rename(s) for s in d["shards"]]
            m = cls(**d)
            m.validate()
        except ValueError as e:
            raise ValueError(f"malformed manifest: {e}")
        except Exception as e:
            raise ValueError(f"malformed manifest: {type(e).__name__}: {e}")
        if m.canonical_bytes() != bytes(data):
            raise ValueError("malformed manifest: not in canonical form")
        return m

    def _check_types(self) -> None:
        def need(ok: bool, what: str) -> None:
            if not ok:
                raise ValueError(f"bad field: {what}")

        is_int = lambda v: type(v) is int and v >= 0
        for name in ("transfer_id", "dataset_version", "sender_id",
                     "recipient_id", "merkle_root", "package_sha256",
                     "aead_alg", "aead_nonce", "suite"):
            need(isinstance(getattr(self, name), str), name)
        need(type(self.created_utc) in (int, float), "created_utc")
        need(type(self.aont) is bool, "aont")
        need(is_int(self.k) and is_int(self.n) and 0 < self.k < self.n <= 256,
             "k/n")
        need(is_int(self.orig_package_len), "orig_package_len")
        need(isinstance(self.dek_wrap, dict)
             and all(isinstance(v, str) for v in self.dek_wrap.values()),
             "dek_wrap")
        need(isinstance(self.files, list), "files")
        for f in self.files:
            need(isinstance(f, dict) and set(f) == {"name", "size", "sha256"}
                 and isinstance(f["name"], str) and is_int(f["size"])
                 and isinstance(f["sha256"], str), "files[]")
        shard_fields = {f.name: f.type for f in ShardDescriptor.__dataclass_fields__.values()}
        need(isinstance(self.shards, list) and len(self.shards) == self.n,
             "shards")
        for s in self.shards:
            need(isinstance(s, dict) and set(s) == set(shard_fields), "shards[]")
            for name, typ in shard_fields.items():
                need(is_int(s[name]) if typ == "int" else isinstance(s[name], str),
                     f"shards[].{name}")

    def validate(self) -> None:
        """Type and internal-consistency checks; raises ValueError.

        Beyond field types, the fields have to agree with each other: the suite
        and the digests it implies, the AEAD parameters, the shape of the key
        wrap, the file inventory order, and the shard table (one descriptor per
        share number 0..n-1, each naming this transfer with the same k and n,
        all of the size the package length dictates). Run on load
        (from_canonical_bytes) and by Recipient.receive() once the signature
        has been verified: an authentic manifest can still be malformed.
        """
        self._check_types()

        def need(ok: bool, what: str) -> None:
            if not ok:
                raise ValueError(f"inconsistent manifest: {what}")

        is_hex = _is_hex
        need(self.suite in SUITES, f"unknown suite {self.suite!r}")
        need(math.isfinite(self.created_utc) and self.created_utc > 0,
             "created_utc")
        need(not requires_aont(self.suite) or self.aont,
             f"{self.suite} requires AONT")
        dlen = hashlib.new(hash_name(self.suite)).digest_size
        need(is_hex(self.merkle_root, dlen), "merkle_root length")
        need(is_hex(self.package_sha256, dlen), "package digest length")
        need(self.aead_alg == "AES-256-GCM", f"aead_alg {self.aead_alg!r}")
        need(is_hex(self.aead_nonce, 12), "aead_nonce must be 12 bytes")
        wrap_keys = ({"ephemeral_pub", "nonce", "ciphertext"}
                     if self.suite == SUITE_CLASSIC else {"hpke"})
        need(set(self.dek_wrap) == wrap_keys, "dek_wrap fields for this suite")
        need(all(is_hex(v) for v in self.dek_wrap.values()),
             "dek_wrap values must be hex")

        names = [f["name"] for f in self.files]
        need(names == sorted(set(names)), "files must be unique, in name order")
        need(all(is_hex(f["sha256"], dlen) for f in self.files),
             "file digest length")

        need(self.orig_package_len > 0, "orig_package_len")
        share_size = (self.orig_package_len + (-self.orig_package_len) % self.k) // self.k
        need(sorted(s["sharenum"] for s in self.shards) == list(range(self.n)),
             "shards must cover share numbers 0..n-1 exactly once")
        for s in self.shards:
            need(s["transfer_id"] == self.transfer_id, "shard of another transfer")
            need(s["k"] == self.k and s["n"] == self.n, "shard k/n")
            need(s["size"] == share_size, "shard size vs package length")
            need(is_hex(s["sha256"], dlen), "shard digest length")


@dataclass
class Evidence:
    """R5 evidence package (Section 9 / 13)."""
    transfer_id: str
    trust_state: str
    events: list[dict] = field(default_factory=list)
    receipt: dict = field(default_factory=dict)          # signed delivery receipt
    # recipient signature (hybrid-v1: ECDSA P-384 || ML-DSA-87, both required)
    receipt_signature_hex: str = ""

    def log(self, event: str, **kw):
        self.events.append({"t": round(time.time(), 3), "event": event, **kw})


# --------------------------------------------------------------------------- #
# Sender  (R0 -> R3)
# --------------------------------------------------------------------------- #
class Sender:
    def __init__(self, sender_id: str, signing_key):
        self.sender_id = sender_id
        # Ed25519PrivateKey (classic-v1) or a key from generate_signing_key().
        self.signing_key = signing_key
        self.suite = suite_for_signing_key(signing_key)

    def build_transfer(
        self,
        files: dict[str, bytes],      # filename -> content
        recipient_id: str,
        recipient_pub,                # recipient KEM public key (fixes the suite)
        k: int,
        n: int,
        channels: list[str],
        dataset_version: str = "1.0",
        use_aont: Optional[bool] = None,   # None: off for classic-v1, on otherwise
        timings: Optional[dict] = None,
        workers: int = 1,
        suite: Optional[str] = None,
    ) -> tuple[Manifest, list[ShardDescriptor], list[bytes], bytes, Evidence]:
        assert n <= 256 and 0 < k < n, "zfec requires 0<k<n<=256"
        assert len(channels) == n, "one channel per shard"
        # The suite follows from the recipient key type. Passing `suite` makes
        # the choice explicit and is checked against the keys.
        key_suite = suite_for_kem_key(recipient_pub)
        if suite is None:
            suite = key_suite
        elif suite not in SUITES:
            raise ValueError(f"unknown suite: {suite!r}")
        elif suite != key_suite:
            raise ValueError(
                f"suite {suite} does not match recipient key ({key_suite})")
        if self.suite != suite:
            raise ValueError(
                f"sender signing key is for {self.suite}, recipient key is "
                f"for {suite}: both must belong to the same suite")
        if use_aont is None:
            use_aont = requires_aont(suite)
        elif requires_aont(suite) and not use_aont:
            raise ValueError(f"suite {suite} requires AONT (use_aont=True)")
        alg = hash_name(suite)        # "sha256" (classic-v1) or "sha384"
        _t = _Timer(timings)
        tid = str(uuid.uuid4())
        ev = Evidence(transfer_id=tid, trust_state="R0")

        # R1: canonicalise + manifest (Section 8.2)
        _t.start()
        inventory, leaves = [], []
        for name in sorted(files):
            content = files[name]
            h = digest_hex(content, alg)
            inventory.append({"name": name, "size": len(content), "sha256": h})
            leaves.append(bytes.fromhex(h))
        # deterministic package: length-prefixed sorted files
        package = b"".join(
            len(files[n_]).to_bytes(8, "big") + files[n_] for n_ in sorted(files)
        )
        mroot = merkle_root(leaves, alg)
        _t.stop("package_ms")
        ev.trust_state = "R1"; ev.log("packaged", files=len(files), merkle_root=mroot)

        # R2: encrypt with fresh DEK (AES-256-GCM), then optional AONT
        _t.start()
        dek = AESGCM.generate_key(bit_length=256)
        aead_nonce = os.urandom(12)
        ciphertext = aead_seal_segmented(dek, aead_nonce, package, tid.encode())
        _t.stop("encrypt_ms")
        _t.start()
        transfer_package = aont_encode(ciphertext, alg) if use_aont else ciphertext
        _t.stop("aont_ms")
        pkg_hash = digest_hex(transfer_package, alg)

        # wrap DEK for recipient (recipient-only decryption), per suite
        _t.start()
        dek_wrap = self._wrap_dek(
            dek, recipient_pub, suite,
            _wrap_context(suite, tid, self.sender_id, recipient_id))
        _t.stop("wrap_ms")
        ev.trust_state = "R2"
        if suite == SUITE_CLASSIC:      # event log unchanged from paper v1
            ev.log("sealed", aont=use_aont, aead="AES-256-GCM")
        else:
            ev.log("sealed", aont=use_aont, aead="AES-256-GCM", suite=suite,
                   hash=HASH_LABEL[alg])

        # R3: erasure-code the package into n shards (Section 8.4)
        _t.start()
        shares, orig_len = erasure_encode(transfer_package, k, n)
        _t.stop("erasure_encode_ms")
        # Per-shard hashing is embarrassingly parallel across the n shards.
        _t.start()
        share_hashes = _hash_many(shares, workers, alg)
        _t.stop("shard_hash_ms")
        descriptors, shard_dicts = [], []
        for i, share in enumerate(shares):
            d = ShardDescriptor(
                shard_id=f"{tid}:{i}",
                transfer_id=tid,
                sharenum=i,
                k=k, n=n,
                size=len(share),
                sha256=share_hashes[i],
                channel=channels[i],
            )
            descriptors.append(d)
            shard_dicts.append(asdict(d))

        manifest = Manifest(
            transfer_id=tid,
            dataset_version=dataset_version,
            sender_id=self.sender_id,
            recipient_id=recipient_id,
            created_utc=time.time(),
            files=inventory,
            merkle_root=mroot,
            k=k, n=n,
            aont=use_aont,
            package_sha256=pkg_hash,
            orig_package_len=orig_len,
            aead_alg="AES-256-GCM",
            dek_wrap=dek_wrap,
            aead_nonce=aead_nonce.hex(),
            shards=shard_dicts,
            suite=suite,
        )
        # Sign the manifest (descriptors are inside it -> single signature covers
        # all). hybrid-v1 yields ECDSA P-384 || ML-DSA-87 over the same bytes.
        _t.start()
        signature = sign_message(self.signing_key, suite, "manifest",
                                 manifest.canonical_bytes())
        _t.stop("sign_ms")
        ev.trust_state = "R3"
        ev.log("dispersed", n=n, k=k, channels=channels)
        return manifest, descriptors, shares, signature, ev

    @staticmethod
    def _wrap_dek(dek: bytes, recipient_pub, suite: str = SUITE_CLASSIC,
                  context: bytes = b"") -> dict:
        if suite in _HPKE_KEM:
            # HPKE base mode, single shot; `context` is bound through HPKE
            # `info`. In hybrid-v1 both shared secrets (ECDH P-384 and
            # ML-KEM-1024) feed the key schedule, so the DEK stays secret while
            # either holds.
            if suite == SUITE_HYBRID:
                recipient_pub = recipient_pub._hpke_key()
            sealed = _hpke_suite(suite).encrypt(dek, recipient_pub, context)
            return {"hpke": sealed.hex()}
        if suite != SUITE_CLASSIC:
            raise ValueError(f"unknown suite: {suite!r}")
        # classic-v1: unchanged from paper v1 (the wrap is bound to the
        # transfer only through the manifest signature; `context` is unused).
        eph = X25519PrivateKey.generate()
        shared = eph.exchange(recipient_pub)
        kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=b"BHDAM-R-dek-wrap").derive(shared)
        nonce = os.urandom(12)
        wrapped = AESGCM(kek).encrypt(nonce, dek, b"dek")
        eph_pub = eph.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"ephemeral_pub": eph_pub.hex(), "nonce": nonce.hex(),
                "ciphertext": wrapped.hex()}


# --------------------------------------------------------------------------- #
# Recipient  (R3 -> R5)
# --------------------------------------------------------------------------- #
class ReconstructionError(Exception):
    pass


class Recipient:
    def __init__(self, recipient_id: str, kem_key,
                 signing_key=None,
                 seen_transfers: "set | None" = None):
        self.recipient_id = recipient_id
        # X25519PrivateKey (classic-v1) or a key from generate_kem_key(). The
        # key type fixes the only suite this recipient accepts.
        self.kem_key = kem_key
        self.suite = suite_for_kem_key(kem_key)
        # Recipient signing key: used to sign the R5 delivery receipt (Section 9).
        # If none is provided, a per-instance key is generated so the receipt is
        # always signed; production deployments pass a persistent recipient key.
        # It must belong to the same suite as the KEM key.
        if signing_key is None:
            signing_key = generate_signing_key(self.suite)
        elif suite_for_signing_key(signing_key) != self.suite:
            raise ValueError(
                f"receipt signing key is for {suite_for_signing_key(signing_key)}, "
                f"KEM key is for {self.suite}: both must belong to the same suite")
        self.signing_key = signing_key
        # Persistent ledger of accepted transfer_ids for whole-transfer
        # anti-replay (Section 10). Callers may pass a shared set to persist it
        # across invocations / processes.
        self.seen_transfers = seen_transfers if seen_transfers is not None else set()

    def receipt_public_key(self):
        return self.signing_key.public_key()

    def receive(
        self,
        manifest: Manifest,
        signature: bytes,
        sender_pub,                          # sender verification key (per suite)
        arriving: list[tuple[int, bytes]],   # (sharenum, bytes) as they arrive
        ev: Evidence,
        timings: Optional[dict] = None,
        workers: int = 1,
        enforce_replay_check: bool = True,
    ) -> bytes:
        # enforce_replay_check gates the whole-transfer anti-replay ledger. It is
        # True in production so a replayed transfer is refused. Benchmarks that
        # deliberately re-run the same transfer to obtain repeated measurements
        # (recover, bench, realistic) pass False; correctness of the anti-replay
        # control itself is covered by the test suite with the default True.
        _t = _Timer(timings)
        # 1. Verify sender signature over the manifest (Section 10.2), under the
        # suite the manifest declares. The sender key must be of that suite, and
        # the suite is inside the signed bytes, so a manifest cannot be moved to
        # a weaker suite. hybrid-v1 needs both component signatures to verify.
        _t.start()
        try:
            verify_message(sender_pub, manifest.suite, "manifest", signature,
                           manifest.canonical_bytes())
        except Exception as e:
            raise ReconstructionError(f"manifest signature invalid: {e}")
        _t.stop("verify_ms")
        ev.log("manifest_verified", sender=manifest.sender_id)

        # Addressee: the manifest must name this recipient. The key wrap already
        # keeps the DEK from anyone else; this check keeps the R5 receipt, which
        # is signed under this recipient's identity, consistent with the
        # manifest it acknowledges.
        if manifest.recipient_id != self.recipient_id:
            ev.trust_state = "R3"
            ev.log("rejected", reason="recipient_mismatch",
                   manifest_recipient=manifest.recipient_id)
            raise ReconstructionError(
                f"manifest is addressed to {manifest.recipient_id!r}, "
                f"not to {self.recipient_id!r}")

        # Suite policy: the (signed) suite must be the one this recipient's keys
        # were generated for. A hybrid recipient therefore never accepts a
        # classic transfer, which rules out a downgrade to X25519/Ed25519 only.
        if manifest.suite != self.suite:
            ev.trust_state = "R3"
            ev.log("rejected", reason="suite_mismatch",
                   manifest_suite=manifest.suite, recipient_suite=self.suite)
            raise ReconstructionError(
                f"suite mismatch: manifest {manifest.suite!r}, "
                f"recipient accepts {self.suite!r}")
        if requires_aont(manifest.suite) and not manifest.aont:
            ev.trust_state = "R3"
            ev.log("rejected", reason="aont_required", suite=manifest.suite)
            raise ReconstructionError(
                f"suite {manifest.suite} requires AONT; manifest has aont=False")
        # An authentic manifest can still be malformed: check that its fields
        # agree with each other before acting on any of them.
        try:
            manifest.validate()
        except ValueError as e:
            ev.trust_state = "R3"
            ev.log("rejected", reason="malformed_manifest")
            raise ReconstructionError(f"malformed manifest: {e}")

        # Whole-transfer anti-replay (Section 10): a transfer_id accepted before
        # is refused, so a replayed complete transfer cannot reach R5 twice.
        if enforce_replay_check and manifest.transfer_id in self.seen_transfers:
            ev.trust_state = "R3"
            ev.log("rejected", reason="replayed_transfer")
            raise ReconstructionError(
                f"replayed transfer refused: {manifest.transfer_id}")

        expected = {s["sharenum"]: s for s in manifest.shards}
        alg = hash_name(manifest.suite)      # every digest below uses the suite hash

        # 2. Validate each arriving shard against its signed descriptor (Section 8.6).
        # Per-shard hashing is parallel across the arriving shards.
        _t.start()
        arriving_hashes = _hash_many([blob for _, blob in arriving], workers, alg)
        _t.stop("shard_validate_hash_ms")
        valid_shares, valid_nums = [], []
        for (num, blob), blob_hash in zip(arriving, arriving_hashes):
            desc = expected.get(num)
            if desc is None:
                ev.log("quarantine", sharenum=num, reason="unknown_shard"); continue
            if desc["transfer_id"] != manifest.transfer_id:
                ev.log("quarantine", sharenum=num, reason="replay_wrong_transfer"); continue
            if blob_hash != desc["sha256"]:
                ev.log("quarantine", sharenum=num, reason="hash_mismatch_tamper"); continue
            if num in valid_nums:
                ev.log("quarantine", sharenum=num, reason="duplicate"); continue
            valid_shares.append(blob); valid_nums.append(num)
            ev.log("shard_accepted", sharenum=num)

        # 3. Threshold check
        if len(valid_shares) < manifest.k:
            ev.trust_state = "R3"
            raise ReconstructionError(
                f"insufficient shards: {len(valid_shares)}/{manifest.k}")

        # 4. Reconstruct package (any k valid shards)
        _t.start()
        pkg = erasure_decode(valid_shares, valid_nums, manifest.k, manifest.n,
                             manifest.orig_package_len)
        _t.stop("erasure_decode_ms")
        if digest_hex(pkg, alg) != manifest.package_sha256:
            raise ReconstructionError("package hash mismatch after decode")
        ev.log("package_reconstructed", used=len(valid_shares))

        # 5. Reverse AONT if used
        _t.start()
        ciphertext = aont_decode(pkg, alg) if manifest.aont else pkg
        _t.stop("aont_decode_ms")

        # 6. Unwrap DEK (recipient-only) and decrypt (AEAD) -- R4
        _t.start()
        dek = self._unwrap_dek(manifest)   # raises on wrong key
        _t.stop("unwrap_ms")
        _t.start()
        try:
            plaintext = aead_open_segmented(
                dek, bytes.fromhex(manifest.aead_nonce), ciphertext,
                manifest.transfer_id.encode())
        except Exception as e:
            raise ReconstructionError(f"AEAD decryption failed: {e}")
        _t.stop("decrypt_ms")
        ev.trust_state = "R4"; ev.log("decrypted", aead_ok=True)

        # 7. Validate reconstructed files against manifest -- R5
        # Package is length-prefixed in sorted-name order; manifest.files is in the
        # same sorted order, so map blocks positionally back to names.
        blocks = self._unpack(plaintext)
        if len(blocks) != len(manifest.files):
            raise ReconstructionError("file count mismatch")
        files = {}
        for entry, block in zip(manifest.files, blocks):
            if digest_hex(block, alg) != entry["sha256"]:
                raise ReconstructionError(f"file hash mismatch {entry['name']}")
            files[entry["name"]] = block
        ev.trust_state = "R5"; ev.log("evidence_ready", files=len(files))

        # Record acceptance for whole-transfer anti-replay (only when enforcing).
        if enforce_replay_check:
            self.seen_transfers.add(manifest.transfer_id)

        # Signed delivery receipt (Section 9): the recipient signs a canonical
        # record binding the transfer id, the manifest hash, the recipient id,
        # the final trust state and a hash over the ordered event log. This
        # extends the signed chain beyond the sender's manifest to the delivery
        # evidence itself, so tampering with post-receipt events is detectable.
        events_bytes = json.dumps(ev.events, sort_keys=True,
                                  separators=(",", ":")).encode()
        # Classic receipts keep the paper-v1 format, as manifests do. Outside
        # classic-v1 the receipt names its suite inside the signed bytes and its
        # two digests (SHA-384) go under neutral names.
        mkey, ekey = _receipt_hash_keys(manifest.suite)
        receipt = {
            "transfer_id": manifest.transfer_id,
            mkey: digest_hex(manifest.canonical_bytes(), alg),
            "recipient_id": self.recipient_id,
            "trust_state": ev.trust_state,
            "event_count": len(ev.events),
            ekey: digest_hex(events_bytes, alg),
            "issued_utc": round(time.time(), 3),
        }
        if manifest.suite != SUITE_CLASSIC:
            receipt["suite"] = manifest.suite
        receipt_bytes = json.dumps(receipt, sort_keys=True,
                                   separators=(",", ":")).encode()
        _t.start()
        receipt_sig = sign_message(self.signing_key, manifest.suite, "receipt",
                                   receipt_bytes)
        _t.stop("receipt_sign_ms")
        ev.receipt = receipt
        ev.receipt_signature_hex = receipt_sig.hex()
        ev.log("receipt_signed", by=self.recipient_id)
        return plaintext

    @staticmethod
    def verify_receipt(receipt: dict, receipt_signature_hex: str,
                       recipient_pub,
                       manifest: "Manifest | None" = None,
                       events: "list | None" = None) -> bool:
        """Verify a delivery receipt.

        Always checks the recipient signature over the receipt, under the suite
        the receipt declares (classic-v1 when it declares none); the key must be
        of that suite and hybrid-v1 needs both component signatures. When the
        manifest and/or the covered event list are supplied, ALSO recomputes the
        bound hashes and checks they match those signed in the receipt, so that
        tampering with the manifest or the events is detected and not only
        tampering with the receipt itself. The covered events are those present
        at signing time, i.e. every event up to but excluding the terminal
        'receipt_signed' entry (see build in receive()).

        Beyond signature and hashes, the receipt must have exactly the defined
        fields with sane types and ranges (state R5, a positive event count, a
        finite positive issue time, digests of the suite's length) and, with
        the manifest supplied, the same transfer_id, the recipient_id the
        manifest is addressed to and an issue time not earlier than the
        manifest's creation.

        What can be checked depends on what is supplied. Without `events` the
        event-log digest is only checked for shape, and without `manifest` so
        is the manifest digest: pass both for a full verification."""
        # A valid signature is not enough. The receipt must first be a
        # delivery receipt of the defined shape: exact fields, state R5 (the
        # only state at which one is issued), sane types and ranges, digests of
        # the length the suite dictates.
        suite = (receipt.get("suite", SUITE_CLASSIC)
                 if isinstance(receipt, dict) else None)
        if not isinstance(suite, str) or suite not in SUITES:
            return False
        if not _receipt_well_formed(receipt, suite):
            return False
        rb = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
        try:
            verify_message(recipient_pub, suite, "receipt",
                           bytes.fromhex(receipt_signature_hex), rb)
        except Exception:
            return False
        alg = hash_name(suite)
        mkey, ekey = _receipt_hash_keys(suite)
        if manifest is not None:
            if manifest.suite != suite:
                return False
            if (receipt["transfer_id"] != manifest.transfer_id
                    or receipt["recipient_id"] != manifest.recipient_id):
                return False
            if receipt["issued_utc"] < manifest.created_utc - RECEIPT_CLOCK_SKEW_S:
                return False
            if digest_hex(manifest.canonical_bytes(), alg) != receipt[mkey]:
                return False
        if events is not None:
            if not isinstance(events, list) or not all(
                    isinstance(e, dict) for e in events):
                return False
            # The signed hash covers every event up to and excluding a single
            # terminal 'receipt_signed' marker. Enforce that structure: exactly
            # one 'receipt_signed', and it must be the last event.
            rs_idx = [i for i, e in enumerate(events)
                      if e.get("event") == "receipt_signed"]
            if len(rs_idx) != 1 or rs_idx[0] != len(events) - 1:
                return False
            covered = events[:-1]
            eb = json.dumps(covered, sort_keys=True, separators=(",", ":")).encode()
            if digest_hex(eb, alg) != receipt.get(ekey):
                return False
            if receipt.get("event_count") != len(covered):
                return False
        return True

    def _unwrap_dek(self, manifest: Manifest) -> bytes:
        wrap = manifest.dek_wrap
        if manifest.suite in _HPKE_KEM:
            context = _wrap_context(manifest.suite, manifest.transfer_id,
                                    manifest.sender_id, manifest.recipient_id)
            hpke_suite = _hpke_suite(manifest.suite)
            kem_key = (self.kem_key._hpke_key() if manifest.suite == SUITE_HYBRID
                       else self.kem_key)
            try:
                return hpke_suite.decrypt(
                    bytes.fromhex(wrap["hpke"]), kem_key, context)
            except Exception as e:
                raise ReconstructionError(
                    "DEK unwrap failed (wrong recipient key or transfer "
                    f"context?): {e}")
        if manifest.suite != SUITE_CLASSIC:
            raise ReconstructionError(f"unknown suite: {manifest.suite!r}")
        eph_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(wrap["ephemeral_pub"]))
        shared = self.kem_key.exchange(eph_pub)
        kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=b"BHDAM-R-dek-wrap").derive(shared)
        try:
            return AESGCM(kek).decrypt(bytes.fromhex(wrap["nonce"]),
                                       bytes.fromhex(wrap["ciphertext"]), b"dek")
        except Exception as e:
            raise ReconstructionError(f"DEK unwrap failed (wrong recipient key?): {e}")

    @staticmethod
    def _unpack(package: bytes) -> list[bytes]:
        """Inverse of the length-prefixed concatenation -> ordered list of blocks."""
        out, off = [], 0
        while off < len(package):
            ln = int.from_bytes(package[off:off + 8], "big"); off += 8
            out.append(package[off:off + ln]); off += ln
        return out
