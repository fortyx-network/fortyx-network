"""In-process ML-DSA-65 signing/verification (never touches the filesystem).

Primary engine: OpenSSL >= 3.5 libcrypto via EVP (ctypes).  If the loaded
libcrypto has no ML-DSA-65 (e.g. OpenSSL 3.0), the functions fall back to the
in-memory library engines in :mod:`fortress.pq_lib` (pqcrypto / dilithium-py).
Both engines are FIPS 204 ML-DSA-65 and produce/accept identical keys and
signatures; the fallback changes performance, never semantics, and never
falls back to a classical signature scheme or to the OpenSSL CLI (which
historically wrote secret keys to temporary files).

This bridge is *not* audited, memory-hardening is not guaranteed, and
private keys remain in Python process memory. Do not use with real assets.
"""
from __future__ import annotations

import ctypes as C
from ctypes.util import find_library

_ALG = b'ML-DSA-65'
_lib = None


def _load():
    global _lib
    if _lib is None:
        path = find_library('crypto')
        if not path:
            raise RuntimeError('OpenSSL libcrypto is unavailable')
        lib = C.CDLL(path)
        P=C.c_void_p; S=C.c_size_t; I=C.c_int
        def bind(name, restype, argtypes):
            fn=getattr(lib,name)
            fn.restype=restype;fn.argtypes=argtypes
        bind('BIO_new_mem_buf',P,[P,I]);bind('BIO_free',I,[P])
        bind('PEM_read_bio_PrivateKey',P,[P,P,P,P])
        bind('PEM_read_bio_PUBKEY',P,[P,P,P,P])
        bind('EVP_PKEY_free',None,[P]);bind('EVP_PKEY_is_a',I,[P,C.c_char_p])
        bind('EVP_MD_CTX_new',P,[]);bind('EVP_MD_CTX_free',None,[P])
        bind('EVP_DigestSignInit_ex',I,[P,P,C.c_char_p,P,C.c_char_p,P,P])
        bind('EVP_DigestVerifyInit_ex',I,[P,P,C.c_char_p,P,C.c_char_p,P,P])
        bind('EVP_DigestSign',I,[P,P,C.POINTER(S),P,S])
        bind('EVP_DigestVerify',I,[P,P,S,P,S])
        _lib=lib
    return _lib


def _as_ptr(data: bytes):
    if type(data) is not bytes:
        raise ValueError('OpenSSL data must be bytes')
    # Data buffer must stay alive through the synchronous EVP call.
    buf=C.create_string_buffer(data, len(data)+1)
    return buf, C.cast(buf,C.c_void_p)


def _pkey(lib, pem:bytes, private:bool):
    if not pem or len(pem)>131072:
        raise ValueError('invalid key material length')
    buf, ptr=_as_ptr(pem)
    bio=lib.BIO_new_mem_buf(ptr,len(pem))
    if not bio:raise RuntimeError('OpenSSL BIO allocation failed')
    try:
        key=(lib.PEM_read_bio_PrivateKey(bio,None,None,None) if private
             else lib.PEM_read_bio_PUBKEY(bio,None,None,None))
    finally:lib.BIO_free(bio)
    if not key:raise ValueError('invalid PEM key')
    if lib.EVP_PKEY_is_a(key,_ALG)!=1:
        lib.EVP_PKEY_free(key)
        raise ValueError('OpenSSL key is not ML-DSA-65')
    return key


def _lib_sign(private_pem:bytes, message:bytes)->bytes:
    """In-memory library fallback (pq_lib engines) when EVP lacks ML-DSA."""
    from . import pq_lib
    return pq_lib.sign(pq_lib.ML_DSA_65, private_pem, message)


def _lib_verify(public_pem:bytes, message:bytes, signature:bytes)->bool:
    from . import pq_lib
    return pq_lib.verify(pq_lib.ML_DSA_65, public_pem, message, signature)


class _EVPUnavailable(RuntimeError):
    """libcrypto parsed the key but its provider cannot run ML-DSA-65."""


def sign_ml_dsa65(private_pem:bytes, message:bytes)->bytes:
    if type(message) is not bytes or len(message)>2_000_000:
        raise ValueError('invalid message')
    try:
        return _evp_sign_ml_dsa65(private_pem, message)
    except _EVPUnavailable:
        return _lib_sign(private_pem, message)


def _evp_sign_ml_dsa65(private_pem:bytes, message:bytes)->bytes:
    try:
        lib=_load();key=_pkey(lib,private_pem,True)
    except (RuntimeError,ValueError):
        return _lib_sign(private_pem, message)
    ctx=lib.EVP_MD_CTX_new()
    if not ctx:
        lib.EVP_PKEY_free(key);raise RuntimeError('OpenSSL signing context allocation failed')
    try:
        if lib.EVP_DigestSignInit_ex(ctx,None,None,None,None,key,None)!=1:
            # Provider has no ML-DSA-65 (e.g. libcrypto 3.0): signal fallback
            # via a sentinel RuntimeError handled by the wrapper below.
            raise _EVPUnavailable('ML-DSA signer init failed')
        input_buf,input_ptr=_as_ptr(message)
        count=C.c_size_t(0)
        if lib.EVP_DigestSign(ctx,None,C.byref(count),input_ptr,len(message))!=1:
            raise RuntimeError('ML-DSA size query failed')
        if not (1<=count.value<=30_000):raise RuntimeError('invalid ML-DSA signature length')
        output=(C.c_ubyte*count.value)()
        if lib.EVP_DigestSign(ctx,C.cast(output,C.c_void_p),C.byref(count),input_ptr,len(message))!=1:
            raise RuntimeError('ML-DSA signing failed')
        return bytes(output[:count.value])
    finally:
        lib.EVP_MD_CTX_free(ctx);lib.EVP_PKEY_free(key)


def verify_ml_dsa65(public_pem:bytes,message:bytes,signature:bytes)->bool:
    if (type(message) is not bytes or len(message)>2_000_000 or type(signature) is not bytes
            or not 1<=len(signature)<=30_000):
        return False
    try:
        lib=_load()
        key=_pkey(lib,public_pem,False)
    except (ValueError,RuntimeError):
        # libcrypto may not even parse an ML-DSA SPKI (e.g. 3.0): the
        # in-memory library engine decides validity instead.
        return _lib_verify(public_pem,message,signature)
    ctx=lib.EVP_MD_CTX_new()
    if not ctx:
        lib.EVP_PKEY_free(key);raise RuntimeError('OpenSSL verification context allocation failed')
    try:
        if lib.EVP_DigestVerifyInit_ex(ctx,None,None,None,None,key,None)!=1:
            lib.EVP_MD_CTX_free(ctx);lib.EVP_PKEY_free(key)
            ctx=None;key=None
            return _lib_verify(public_pem,message,signature)
        input_buf,input_ptr=_as_ptr(message)
        sig_buf,sig_ptr=_as_ptr(signature)
        return lib.EVP_DigestVerify(ctx,sig_ptr,len(signature),input_ptr,len(message))==1
    finally:
        if ctx is not None:lib.EVP_MD_CTX_free(ctx)
        if key is not None:lib.EVP_PKEY_free(key)
