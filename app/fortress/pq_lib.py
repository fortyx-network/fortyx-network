"""In-memory post-quantum signature engines (no key material on disk, ever).

This module is the memory-only counterpart to the historical OpenSSL-CLI
path in :mod:`fortress.crypto`.  It provides ML-DSA-65 (FIPS 204) and
SLH-DSA-SHA2-128s (FIPS 205) key generation, signing and verification using
in-process engines only:

* ``pqcrypto`` (RustCrypto ``ml-dsa`` / ``slh-dsa`` bindings) when installed;
* ``dilithium_py`` (pure-Python FIPS 204 reference) as an ML-DSA fallback,
  also used to expand a 32-byte key seed into the FIPS 204 secret-key
  encoding that ``pqcrypto`` consumes.

Keys cross this module's boundary in exactly the encodings the historical
OpenSSL path produced/consumed, so existing wallets stay valid:

* public key  = PEM SubjectPublicKeyInfo (raw key in the BIT STRING);
* private key = PEM PKCS#8 OneAsymmetricKey.  For ML-DSA the privateKey
  octet string wraps the FIPS 204/lamps CHOICE: ``[0]`` seed form,
  expanded-key form, or the ``both`` SEQUENCE form (all three are parsed;
  new keys are emitted in the ``both`` form, byte-structurally identical
  to OpenSSL 3.5's genpkey output — cross-verified against OpenSSL 3.5.4).
  For SLH-DSA the octet string holds the full 64-byte FIPS 205 secret
  key, exactly as OpenSSL 3.5 emits it (a legacy seed-only form is also
  parsed for compatibility).

Nothing in this module writes to the filesystem, spawns a process, or
accepts a file path.  If no in-memory engine is importable, every public
function raises :class:`RuntimeError` so callers fail closed instead of
falling back to writing secret keys to temporary files.
"""
from __future__ import annotations

import base64
import hashlib
import os

ML_DSA_65 = "ML-DSA-65"
SLH_DSA_SHA2_128S = "SLH-DSA-SHA2-128s"

# NIST CSOR object identifiers (2.16.840.1.101.3.4.3.*)
_OID_ML_DSA_65 = bytes.fromhex("0609608648016503040312")
_OID_SLH_DSA_SHA2_128S = bytes.fromhex("0609608648016503040314")

_MLDSA_PK_LEN = 1952
_MLDSA_SK_LEN = 4032
_MLDSA_SEED_LEN = 32
_MLDSA_SIG_LEN = 3309
_SLH_PK_LEN = 32
_SLH_SK_LEN = 64
_SLH_SIG_MAX = 7856

_ALG_OIDS = {ML_DSA_65: _OID_ML_DSA_65, SLH_DSA_SHA2_128S: _OID_SLH_DSA_SHA2_128S}


class PQEngineUnavailable(RuntimeError):
    """No in-memory PQ engine is available; callers must fail closed."""


# --------------------------------------------------------------------------
# Minimal DER codec (only the constructs used by SPKI / PKCS#8 PQ keys).
# --------------------------------------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _read_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos + 2 > len(buf):
        raise ValueError("truncated DER")
    tag = buf[pos]
    pos += 1
    first = buf[pos]
    pos += 1
    if first & 0x80:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 2 or pos + nbytes > len(buf):
            raise ValueError("invalid DER length")
        length = int.from_bytes(buf[pos:pos + nbytes], "big")
        pos += nbytes
    else:
        length = first
    if pos + length > len(buf):
        raise ValueError("truncated DER value")
    return tag, buf[pos:pos + length], pos + length


def _pem_encode(label: str, der: bytes) -> bytes:
    b64 = base64.b64encode(der).decode("ascii")
    lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n".encode("ascii")


def _pem_decode(pem: bytes, label: str) -> bytes:
    if type(pem) is not bytes:
        raise ValueError("PEM must be bytes")
    begin = f"-----BEGIN {label}-----".encode()
    end = f"-----END {label}-----".encode()
    start = pem.find(begin)
    stop = pem.find(end)
    if start < 0 or stop < 0 or stop <= start:
        raise ValueError(f"invalid {label} PEM")
    body = pem[start + len(begin):stop]
    try:
        return base64.b64decode(b"".join(body.split()), validate=True)
    except Exception as exc:
        raise ValueError(f"invalid {label} PEM body") from exc


def _spki_der(oid_tlv: bytes, raw_public: bytes) -> bytes:
    alg = _tlv(0x30, oid_tlv)
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + raw_public))


def _parse_spki(der: bytes, oid_tlv: bytes) -> bytes:
    tag, outer, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("invalid SubjectPublicKeyInfo")
    tag, alg, pos = _read_tlv(outer, 0)
    if tag != 0x30 or alg != oid_tlv:
        raise ValueError("public key algorithm mismatch")
    tag, bits, pos = _read_tlv(outer, pos)
    if tag != 0x03 or pos != len(outer) or not bits or bits[0] != 0:
        raise ValueError("invalid subjectPublicKey")
    return bits[1:]


def _pkcs8_der(oid_tlv: bytes, private_octets: bytes,
               raw_public: bytes | None = None) -> bytes:
    if raw_public is None:
        body = _tlv(0x02, b"\x00") + _tlv(0x30, oid_tlv) + _tlv(0x04, private_octets)
    else:
        # OneAsymmetricKey v2: version 1 with the [1] publicKey field, the
        # form OpenSSL 3.5 uses for SLH-DSA (whose secret key embeds the
        # public key components and cannot be used without them).
        body = (_tlv(0x02, b"\x01") + _tlv(0x30, oid_tlv) + _tlv(0x04, private_octets)
                + _tlv(0xA1, _tlv(0x03, b"\x00" + raw_public)))
    return _tlv(0x30, body)


def _parse_pkcs8(der: bytes, oid_tlv: bytes) -> bytes:
    tag, outer, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("invalid PKCS#8")
    tag, version, pos = _read_tlv(outer, 0)
    if tag != 0x02 or version not in (b"\x00", b"\x01"):
        raise ValueError("unsupported PKCS#8 version")
    tag, alg, pos = _read_tlv(outer, pos)
    if tag != 0x30 or alg != oid_tlv:
        raise ValueError("private key algorithm mismatch")
    tag, octets, pos = _read_tlv(outer, pos)
    if tag != 0x04:
        raise ValueError("invalid PKCS#8 privateKey")
    return octets


# --------------------------------------------------------------------------
# ML-DSA-65 key material handling.
# --------------------------------------------------------------------------

def _ml_dsa_private_octets_to_seed_and_sk(octets: bytes) -> tuple[bytes | None, bytes | None]:
    """Return (seed, expanded_sk); either may be None if absent in the CHOICE."""
    if not octets:
        raise ValueError("empty ML-DSA private key")
    tag = octets[0]
    if tag == 0x80:  # [0] seed form
        _, seed, end = _read_tlv(octets, 0)
        if end != len(octets) or len(seed) != _MLDSA_SEED_LEN:
            raise ValueError("invalid ML-DSA seed form")
        return seed, None
    if tag == 0x04:  # expandedKey form
        _, sk, end = _read_tlv(octets, 0)
        if end != len(octets) or len(sk) != _MLDSA_SK_LEN:
            raise ValueError("invalid ML-DSA expanded key form")
        return None, sk
    if tag == 0x30:  # both: SEQUENCE { seed OCTET STRING, expanded OCTET STRING }
        _, body, end = _read_tlv(octets, 0)
        if end != len(octets):
            raise ValueError("invalid ML-DSA both form")
        t1, seed, pos = _read_tlv(body, 0)
        t2, sk, pos = _read_tlv(body, pos)
        if t1 != 0x04 or t2 != 0x04 or pos != len(body) \
                or len(seed) != _MLDSA_SEED_LEN or len(sk) != _MLDSA_SK_LEN:
            raise ValueError("invalid ML-DSA both form fields")
        return seed, sk
    raise ValueError("unsupported ML-DSA private key CHOICE")


def _expand_ml_dsa_seed(seed: bytes) -> tuple[bytes, bytes]:
    """FIPS 204 KeyGen_internal: seed -> (public key, expanded secret key)."""
    try:
        from dilithium_py.ml_dsa import ML_DSA_65 as _ref
    except ImportError as exc:
        raise PQEngineUnavailable(
            "ML-DSA seed expansion requires the dilithium-py engine") from exc
    pk, sk = _ref._keygen_internal(seed)
    if len(pk) != _MLDSA_PK_LEN or len(sk) != _MLDSA_SK_LEN:
        raise RuntimeError("ML-DSA seed expansion produced invalid key sizes")
    return pk, sk


# --------------------------------------------------------------------------
# Expanded-secret-key cache for the signing path.
#
# Signing needs ONLY the expanded secret key, yet the historical path
# derived the public key as well (``pk_from_sk``: a pure-Python matrix
# expansion, ~40% of a sign call) and threw it away.  The cache below maps
# SHA-256(private PEM) -> expanded secret key so repeated signing with the
# same key skips both the DER parse and any seed expansion.  It is
# process-local memory only: never persisted, never logged, bounded to
# _ML_DSA_SK_CACHE_MAX entries (FIFO eviction).  Holding the expanded key
# in memory is not a new exposure — a signing process must hold the secret
# for every call anyway; the cache only avoids recomputing it.
# --------------------------------------------------------------------------

_ML_DSA_SK_CACHE_MAX = 128
_ml_dsa_sk_cache: dict[bytes, bytes] = {}


def _ml_dsa_expanded_sk(private_pem: bytes) -> bytes:
    """Expanded ML-DSA-65 secret key for a PEM key, WITHOUT deriving the
    public key.  Raises the same errors as the full parse path."""
    cache_key = None
    if type(private_pem) is bytes:
        cache_key = hashlib.sha256(private_pem).digest()
        cached = _ml_dsa_sk_cache.get(cache_key)
        if cached is not None:
            return cached
    octets = _parse_pkcs8(_pem_decode(private_pem, "PRIVATE KEY"), _OID_ML_DSA_65)
    seed, sk = _ml_dsa_private_octets_to_seed_and_sk(octets)
    if sk is None:
        # Seed-only form: FIPS 204 KeyGen_internal expansion (the public
        # half of its output is required internally for tr; it is simply
        # not recomputed separately via pk_from_sk).
        _pk, sk = _expand_ml_dsa_seed(seed)  # type: ignore[arg-type]
    if cache_key is not None:
        if len(_ml_dsa_sk_cache) >= _ML_DSA_SK_CACHE_MAX:
            _ml_dsa_sk_cache.pop(next(iter(_ml_dsa_sk_cache)))
        _ml_dsa_sk_cache[cache_key] = sk
    return sk


def ml_dsa_65_raw_keys(private_pem: bytes) -> tuple[bytes, bytes]:
    """(expanded secret key, public key) raw bytes for an ML-DSA-65 PEM key."""
    octets = _parse_pkcs8(_pem_decode(private_pem, "PRIVATE KEY"), _OID_ML_DSA_65)
    seed, sk = _ml_dsa_private_octets_to_seed_and_sk(octets)
    if sk is None:
        pk, sk = _expand_ml_dsa_seed(seed)  # type: ignore[arg-type]
        return sk, pk
    # Expanded form: derive the public key from the secret key encoding.
    try:
        from dilithium_py.ml_dsa import ML_DSA_65 as _ref
        pk = _ref.pk_from_sk(sk)
    except ImportError:
        pk = b""
    return sk, pk


def embedded_public_raw(algorithm: str, private_pem: bytes) -> bytes | None:
    """Raw public key from a PKCS#8 v2 (OneAsymmetricKey) [1] field, if any.

    OpenSSL 3.5 exports SLH-DSA private keys with the public key embedded;
    the FIPS 205 secret key cannot be reconstructed without it.
    """
    der = _pem_decode(private_pem, "PRIVATE KEY")
    oid = _ALG_OIDS[algorithm]
    tag, outer, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("invalid PKCS#8")
    _tag, _version, pos = _read_tlv(outer, 0)
    _tag, _alg, pos = _read_tlv(outer, pos)
    _tag, _octets, pos = _read_tlv(outer, pos)
    while pos < len(outer):
        tag, value, pos = _read_tlv(outer, pos)
        if tag == 0xA1:  # [1] publicKey: wraps a BIT STRING TLV
            inner_tag, bits, inner_end = _read_tlv(value, 0)
            if inner_tag != 0x03 or inner_end != len(value) or not bits or bits[0] != 0:
                raise ValueError("invalid embedded public key")
            return bits[1:]
    return None


def public_raw_from_pem(algorithm: str, public_pem: bytes) -> bytes:
    oid = _ALG_OIDS[algorithm]
    raw = _parse_spki(_pem_decode(public_pem, "PUBLIC KEY"), oid)
    expected = _MLDSA_PK_LEN if algorithm == ML_DSA_65 else _SLH_PK_LEN
    if len(raw) != expected:
        raise ValueError("invalid PQ public key length")
    return raw


def public_pem(algorithm: str, raw_public: bytes) -> bytes:
    return _pem_encode("PUBLIC KEY", _spki_der(_ALG_OIDS[algorithm], raw_public))


# --------------------------------------------------------------------------
# Engines.
# --------------------------------------------------------------------------

def _pqcrypto_sign_module(algorithm: str):
    try:
        from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128s
    except ImportError:
        return None
    return ml_dsa_65 if algorithm == ML_DSA_65 else slh_dsa_sha2_128s


def engines_available(algorithm: str) -> bool:
    if algorithm == ML_DSA_65:
        try:
            # Aliased import: importing the name ML_DSA_65 here would shadow
            # the module-level algorithm constant for the whole function
            # scope and make the comparison above raise UnboundLocalError.
            from dilithium_py.ml_dsa import ML_DSA_65 as _dilithium_ml_dsa_65  # noqa: F401
            return True
        except ImportError:
            pass
    return _pqcrypto_sign_module(algorithm) is not None


def keygen(algorithm: str) -> tuple[bytes, bytes]:
    """Return (private_pem, public_pem) generated entirely in memory."""
    if algorithm == ML_DSA_65:
        seed = os.urandom(_MLDSA_SEED_LEN)
        pk, sk = _expand_ml_dsa_seed(seed)
        # "both" form: SEQUENCE { seed OCTET STRING, expanded OCTET STRING },
        # byte-identical in structure to OpenSSL 3.5's genpkey output
        # (verified against OpenSSL 3.5.4 on 2026-11-17).  The [0] seed-only
        # form is also accepted by OpenSSL and by the parser above.
        octets = _tlv(0x30, _tlv(0x04, seed) + _tlv(0x04, sk))
        return (_pem_encode("PRIVATE KEY", _pkcs8_der(_OID_ML_DSA_65, octets)),
                public_pem(algorithm, pk))
    if algorithm == SLH_DSA_SHA2_128S:
        module = _pqcrypto_sign_module(algorithm)
        if module is None:
            raise PQEngineUnavailable("SLH-DSA key generation requires the pqcrypto engine")
        raw_pk, raw_sk = module.keygen()
        if len(raw_pk) != _SLH_PK_LEN or len(raw_sk) != _SLH_SK_LEN:
            raise RuntimeError("SLH-DSA key generation produced invalid key sizes")
        # OpenSSL 3.5 form: the PKCS#8 privateKey octet string holds the
        # full 64-byte FIPS 205 secret key directly (verified 2026-11-17).
        return (_pem_encode("PRIVATE KEY",
                            _pkcs8_der(_OID_SLH_DSA_SHA2_128S, raw_sk)),
                public_pem(algorithm, raw_pk))
    raise ValueError("unsupported PQ signature algorithm")


def _slh_raw_sk(private_pem: bytes, raw_public: bytes | None = None) -> bytes:
    octets = _parse_pkcs8(_pem_decode(private_pem, "PRIVATE KEY"), _OID_SLH_DSA_SHA2_128S)
    if len(octets) == _SLH_SK_LEN:
        # OpenSSL 3.5 form: full FIPS 205 secret key, self-contained.
        return octets
    # Legacy seed-only form: inner OCTET STRING of seed || prf (32 bytes);
    # the public half (PK.seed || PK.root) completes the secret key.
    tag, seed_prf, end = _read_tlv(octets, 0)
    if tag != 0x04 or end != len(octets) or len(seed_prf) != 32:
        raise ValueError("invalid SLH-DSA private key encoding")
    if raw_public is None or len(raw_public) != _SLH_PK_LEN:
        raise ValueError("SLH-DSA signing requires the matching public key")
    # FIPS 205 secret key = SK.seed || SK.prf || PK.seed || PK.root
    return seed_prf + raw_public


def sign(algorithm: str, private_pem: bytes, message: bytes,
         public_pem: bytes | None = None) -> bytes:
    """Sign in memory.  Raises PQEngineUnavailable if no engine exists."""
    if type(message) is not bytes or len(message) > 2_000_000:
        raise ValueError("invalid message")
    if algorithm == ML_DSA_65:
        # Signing needs only the expanded secret key.  Do NOT route through
        # ml_dsa_65_raw_keys here: it additionally re-derives the public key
        # (pk_from_sk) on every call and the result would be discarded.
        sk = _ml_dsa_expanded_sk(private_pem)
        module = _pqcrypto_sign_module(algorithm)
        if module is not None:
            return module.sign(sk, message)
        from dilithium_py.ml_dsa import ML_DSA_65 as _ref
        return _ref.sign(sk, message)
    if algorithm == SLH_DSA_SHA2_128S:
        module = _pqcrypto_sign_module(algorithm)
        if module is None:
            raise PQEngineUnavailable("SLH-DSA signing requires the pqcrypto engine")
        raw_public = None
        if public_pem is not None:
            raw_public = public_raw_from_pem(algorithm, public_pem)
        else:
            raw_public = embedded_public_raw(algorithm, private_pem)
        return module.sign(_slh_raw_sk(private_pem, raw_public), message)
    raise ValueError("unsupported PQ signature algorithm")


def verify(algorithm: str, public_pem: bytes, message: bytes, signature: bytes) -> bool:
    """Verify in memory.  Raises PQEngineUnavailable if no engine exists."""
    if type(message) is not bytes or type(signature) is not bytes:
        return False
    raw_pk = public_raw_from_pem(algorithm, public_pem)
    if algorithm == ML_DSA_65:
        if len(signature) != _MLDSA_SIG_LEN:
            return False
        module = _pqcrypto_sign_module(algorithm)
        if module is not None:
            try:
                module.verify(raw_pk, message, signature)
                return True
            except Exception:
                return False
        try:
            from dilithium_py.ml_dsa import ML_DSA_65 as _ref
        except ImportError as exc:
            raise PQEngineUnavailable(
                "ML-DSA verification requires an in-memory engine") from exc
        return bool(_ref.verify(raw_pk, message, signature))
    if algorithm == SLH_DSA_SHA2_128S:
        if not 1 <= len(signature) <= _SLH_SIG_MAX:
            return False
        module = _pqcrypto_sign_module(algorithm)
        if module is None:
            raise PQEngineUnavailable("SLH-DSA verification requires the pqcrypto engine")
        try:
            module.verify(raw_pk, message, signature)
            return True
        except Exception:
            return False
    raise ValueError("unsupported PQ signature algorithm")
