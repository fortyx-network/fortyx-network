"""Domain-separated signatures. ML-DSA-65 / SLH-DSA with no-downgrade rules.

Key custody (changed 2026-11-17): PQ signing and verification run entirely
in process memory (OpenSSL EVP via :mod:`fortress.pq_native`, or the library
engines in :mod:`fortress.pq_lib`).  Secret key material is NEVER written to
disk: the historical OpenSSL-CLI path, which staged the private key in a
temporary file for every signature, has been removed.  If no in-memory PQ
engine is available at runtime, PQ operations raise instead of falling back
to any file-based path (fail closed).
"""
from __future__ import annotations
import hashlib
from collections import OrderedDict
from threading import RLock
import json
import os
import shutil
import subprocess
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256

DEMO = "ed25519-demo"  # NOT post-quantum
PQC = "ML-DSA-65"  # NIST FIPS 204
SLH = "SLH-DSA-SHA2-128s"  # NIST FIPS 205; slow, experimental backup
ECDSA = "ECDSA-secp256k1"  # NOT post-quantum; docs/NATIVE_ECDSA_DESIGN_20261128.md
SUPPORTED = (DEMO, PQC, SLH, ECDSA)
_OPENSSL_ALGS = (PQC, SLH)

# secp256k1 group order and its half (low-s bound, enforced on verify).
_SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_HALF_ORDER = _SECP256K1_ORDER // 2

# A bounded *positive-only* signature verification cache. Cache keys include the
# exact public key and signature bytes plus SHA3-256 of the domain-separated
# signed message; only a signature independently checked as valid is inserted.
# Hash collisions are assumed infeasible (same cryptographic assumption already
# used by state/block commitments). The cache is performance-only: turning it
# off cannot change whether a transaction is accepted.
_POSITIVE_VERIFY_CACHE = OrderedDict()
_CACHE_LOCK = RLock()
_CACHE_CAPACITY = 4096


def _verified_before(algorithm: str, public: bytes, signature: bytes, message: bytes) -> tuple:
    key = (algorithm, public, signature, hashlib.sha3_256(message).digest())
    with _CACHE_LOCK:
        if key in _POSITIVE_VERIFY_CACHE:
            _POSITIVE_VERIFY_CACHE.move_to_end(key)
            return key, True
    return key, False


def _remember_valid(key: tuple) -> None:
    with _CACHE_LOCK:
        _POSITIVE_VERIFY_CACHE[key] = True
        _POSITIVE_VERIFY_CACHE.move_to_end(key)
        if len(_POSITIVE_VERIFY_CACHE) > _CACHE_CAPACITY:
            _POSITIVE_VERIFY_CACHE.popitem(last=False)


def clear_verification_cache() -> None:
    """Operator/test tool; does not affect consensus correctness."""
    with _CACHE_LOCK:
        _POSITIVE_VERIFY_CACHE.clear()


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def digest(obj: object) -> str:
    return hashlib.sha3_256(canonical(obj)).hexdigest()


def address(algorithm: str, public_key: str) -> str:
    if algorithm not in SUPPORTED:
        raise ValueError("unsupported signature algorithm")
    raw = bytes.fromhex(public_key)
    if not raw or len(raw) > 8192:
        raise ValueError("invalid public key length")
    if algorithm == DEMO and len(raw) != 32:
        raise ValueError("invalid Ed25519 public key length")
    if algorithm == ECDSA and not (len(raw) == 33 and raw[0] in (0x02, 0x03)):
        raise ValueError("invalid ECDSA public key encoding")
    if algorithm in _OPENSSL_ALGS and not (raw.startswith(b"-----BEGIN PUBLIC KEY-----\n") and raw.rstrip().endswith(b"-----END PUBLIC KEY-----")):
        raise ValueError("invalid PQ public key encoding")
    return "fort1" + hashlib.sha3_256((algorithm + ":").encode() + raw).hexdigest()[:40]


def _openssl(args: list[str], *, data: bytes | None = None, timeout: int = 15) -> bytes:
    if not shutil.which("openssl"):
        raise RuntimeError("OpenSSL executable missing; requires OpenSSL >=3.5 for PQ signatures")
    try:
        result = subprocess.run(["openssl", *args], input=data, capture_output=True,
                                check=False, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("OpenSSL command timed out") from exc
    if result.returncode:
        raise RuntimeError("OpenSSL operation failed: " + result.stderr.decode(errors="replace")[:300])
    return result.stdout


def _new_pq_wallet(algorithm: str) -> tuple[bytes, bytes]:
    # In-memory key generation first (fortress.pq_lib).  The OpenSSL CLI is
    # only a pipe-based fallback for key *generation*: genpkey/pkey stream the
    # key through stdin/stdout and never write it to a file.
    from . import pq_lib
    try:
        return pq_lib.keygen(algorithm)
    except pq_lib.PQEngineUnavailable:
        pass
    priv = _openssl(["genpkey", "-algorithm", algorithm], timeout=40)
    pub = _openssl(["pkey", "-pubout"], data=priv)
    return priv, pub


def _pq_sign(algorithm: str, private_pem: bytes, message: bytes) -> bytes:
    """Sign with an in-memory engine.  Never writes key material to disk.

    Engine selection (FORTRESS_PQ_BACKEND): ``openssl-native`` forces the
    EVP bridge; ``library`` forces fortress.pq_lib; anything else (default)
    prefers EVP for ML-DSA-65.  Both engines are in-process and the EVP
    bridge itself falls back to the library engines when libcrypto lacks
    ML-DSA-65.  No engine -> RuntimeError (fail closed).
    """
    from . import pq_lib
    backend = os.environ.get("FORTRESS_PQ_BACKEND", "auto")
    if algorithm == PQC:
        if backend == "library":
            return pq_lib.sign(algorithm, private_pem, message)
        from .pq_native import sign_ml_dsa65
        return sign_ml_dsa65(private_pem, message)
    if algorithm == SLH:
        return pq_lib.sign(algorithm, private_pem, message)
    raise ValueError("unsupported PQ signature algorithm")


def _pq_verify(algorithm: str, public_pem: bytes, message: bytes, signature: bytes) -> bool:
    """Verify with an in-memory engine (public keys only, still no files)."""
    from . import pq_lib
    backend = os.environ.get("FORTRESS_PQ_BACKEND", "auto")
    if algorithm == PQC:
        if backend == "library":
            return pq_lib.verify(algorithm, public_pem, message, signature)
        from .pq_native import verify_ml_dsa65
        return verify_ml_dsa65(public_pem, message, signature)
    if algorithm == SLH:
        return pq_lib.verify(algorithm, public_pem, message, signature)
    raise ValueError("unsupported PQ signature algorithm")


def _pq_op(operation: str, algorithm: str, key_pem: bytes, message: bytes, signature: bytes | None = None) -> bytes:
    """Compatibility shim for the historical OpenSSL-CLI helper.

    Kept for existing callers/tests, but reimplemented on the in-memory
    engines: no temporary files, no subprocess, and the algorithm/key-type
    binding is enforced by the PEM parsers (a key whose OID does not match
    ``algorithm`` is rejected, preserving the anti-downgrade check the CLI
    text inspection used to provide).  ``verify`` returns the historical
    success marker b"Verified Successfully" and raises RuntimeError on a
    bad signature, exactly as the CLI path did.
    """
    if algorithm not in _OPENSSL_ALGS:
        raise ValueError("unsupported PQ signature algorithm")
    if len(message) > 2_000_000:
        raise ValueError("message too large")
    if operation == "sign":
        return _pq_sign(algorithm, key_pem, message)
    if operation == "verify":
        if _pq_verify(algorithm, key_pem, message, signature or b""):
            return b"Verified Successfully"
        raise RuntimeError("PQ signature verification failed")
    raise ValueError("unsupported PQ operation")


def _ecdsa_private_key(private: bytes):
    if len(private) != 32:
        raise ValueError("invalid ECDSA private key")
    scalar = int.from_bytes(private, "big")
    if scalar == 0 or scalar >= _SECP256K1_ORDER:
        raise ValueError("invalid ECDSA private key")
    return ec.derive_private_key(scalar, ec.SECP256K1())


def _ecdsa_public_bytes(key) -> bytes:
    return key.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.CompressedPoint)


def new_wallet(algorithm: str = DEMO) -> dict:
    if algorithm == DEMO:
        key = Ed25519PrivateKey.generate()
        private = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                    serialization.NoEncryption())
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    elif algorithm == ECDSA:
        key = ec.generate_private_key(ec.SECP256K1())
        private = key.private_numbers().private_value.to_bytes(32, "big")
        public = _ecdsa_public_bytes(key.public_key())
    elif algorithm in _OPENSSL_ALGS:
        private, public = _new_pq_wallet(algorithm)
    else:
        raise ValueError("unsupported signature algorithm")
    return {"algorithm": algorithm, "public_key": public.hex(), "private_key": private.hex(),
            "address": address(algorithm, public.hex())}


def sign(algorithm: str, private_hex: str, message: bytes) -> str:
    private = bytes.fromhex(private_hex)
    if algorithm == DEMO:
        if len(private) != 32:
            raise ValueError("invalid Ed25519 private key")
        return Ed25519PrivateKey.from_private_bytes(private).sign(message).hex()
    if algorithm == ECDSA:
        key = _ecdsa_private_key(private)
        der = key.sign(message, ec.ECDSA(SHA256()))
        r, s = decode_dss_signature(der)
        if s > _SECP256K1_HALF_ORDER:
            s = _SECP256K1_ORDER - s
        return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()
    if algorithm in _OPENSSL_ALGS:
        return _pq_sign(algorithm, private, message).hex()
    raise ValueError("unsupported signature algorithm")


def verify(algorithm: str, public_hex: str, message: bytes, signature_hex: str) -> bool:
    try:
        public = bytes.fromhex(public_hex)
        signature = bytes.fromhex(signature_hex)
        if algorithm == DEMO:
            if len(public) != 32 or len(signature) != 64 or type(message) is not bytes or len(message) > 2_000_000:
                return False
            key, hit = _verified_before(algorithm, public, signature, message)
            if hit:
                return True
            Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            _remember_valid(key)
            return True
        if algorithm in _OPENSSL_ALGS:
            if len(public) > 8192 or len(signature) > 30_000 or type(message) is not bytes or len(message) > 2_000_000:
                return False
            key, hit = _verified_before(algorithm, public, signature, message)
            if hit:
                return True
            if not _pq_verify(algorithm, public, message, signature):
                return False
            _remember_valid(key)
            return True
        if algorithm == ECDSA:
            if len(public) != 33 or public[0] not in (0x02, 0x03) \
                    or len(signature) != 64 or type(message) is not bytes \
                    or len(message) > 2_000_000:
                return False
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            if r == 0 or r >= _SECP256K1_ORDER or s == 0 or s > _SECP256K1_HALF_ORDER:
                return False
            key, hit = _verified_before(algorithm, public, signature, message)
            if hit:
                return True
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public)
            pub.verify(encode_dss_signature(r, s), message, ec.ECDSA(SHA256()))
            _remember_valid(key)
            return True
    except (ValueError, TypeError, OverflowError, InvalidSignature, RuntimeError, OSError):
        return False
    return False
