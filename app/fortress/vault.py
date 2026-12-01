"""At-rest wallet encryption using scrypt and AES-256-GCM.

Dev tooling only; use real KMS/HSM for production validator keys.
"""
from __future__ import annotations
import argparse
import getpass
import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .crypto import canonical, address, sign, verify
from .storage import load, save

AAD = b"FORTRESS-DEVNET/WALLET-VAULT/V1"


def _kdf(passphrase: str, salt: bytes) -> bytes:
    if not passphrase or len(passphrase.encode()) < 12:
        raise ValueError("password must have 12 or more UTF-8 bytes")
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())


def _assert_keypair(wallet: dict) -> None:
    if wallet["address"] != address(wallet["algorithm"], wallet["public_key"]):
        raise ValueError("wallet identity mismatch")
    challenge = b"FORTRESS/DEVNET/VAULT/KEYPAIR-CHECK/V1\0"
    try:
        signature = sign(wallet["algorithm"], wallet["private_key"], challenge)
        valid = verify(wallet["algorithm"], wallet["public_key"], challenge, signature)
    except (RuntimeError, ValueError, TypeError) as exc:
        raise ValueError("wallet signing key invalid") from exc
    if not valid:
        raise ValueError("private key does not match wallet identity")


def lock(wallet: dict, passphrase: str) -> dict:
    if set(wallet) != {"algorithm", "public_key", "private_key", "address"}:
        raise ValueError("invalid plaintext wallet")
    _assert_keypair(wallet)
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _kdf(passphrase, salt)
    payload = canonical(wallet)
    cipher = AESGCM(key).encrypt(nonce, payload, AAD)
    return {"algorithm": wallet["algorithm"], "public_key": wallet["public_key"],
            "address": wallet["address"],
            "vault": {"format": "fortress-scrypt-aes256gcm-v1", "salt": salt.hex(),
                      "nonce": nonce.hex(), "ciphertext": cipher.hex()}}


def unlock(blob: dict, passphrase: str) -> dict:
    if set(blob) != {"algorithm", "public_key", "address", "vault"}:
        raise ValueError("invalid encrypted wallet")
    v = blob["vault"]
    if set(v) != {"format", "salt", "nonce", "ciphertext"} or v["format"] != "fortress-scrypt-aes256gcm-v1":
        raise ValueError("unknown vault format")
    from cryptography.exceptions import InvalidTag
    salt, nonce, ciphertext = bytes.fromhex(v["salt"]), bytes.fromhex(v["nonce"]), bytes.fromhex(v["ciphertext"])
    if len(salt) != 16 or len(nonce) != 12 or not 16 < len(ciphertext) < 100_000:
        raise ValueError("invalid vault parameters")
    try:
        clear = AESGCM(_kdf(passphrase, salt)).decrypt(nonce, ciphertext, AAD)
    except InvalidTag as exc:
        raise ValueError("wrong passphrase or tampered wallet") from exc
    import json
    w = json.loads(clear)
    if set(w) != {"algorithm", "public_key", "private_key", "address"}:
        raise ValueError("invalid decrypted wallet")
    if any(w.get(k) != blob[k] for k in ("algorithm", "public_key", "address")):
        raise ValueError("vault identity mismatch")
    _assert_keypair(w)
    return w


def load_signer(path: Path, passphrase: str | None = None) -> dict:
    data = load(path)
    if "vault" not in data:
        return data
    if passphrase is None:
        # Avoid command line arguments or environment password exposure.
        passphrase = getpass.getpass(f"Enter passphrase for {path}: ")
    return unlock(data, passphrase)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="FORTRESS wallet vault (local devnet)")
    ap.add_argument("action", choices=["lock", "verify", "info"])
    ap.add_argument("file")
    args = ap.parse_args(argv)
    path = Path(args.file)
    wallet = load(path)
    if args.action == "info":
        print({"address": wallet["address"], "algorithm": wallet["algorithm"],
               "encrypted": "vault" in wallet})
        return 0
    if args.action == "lock":
        if "vault" in wallet:
            raise SystemExit("Wallet already locked")
        a = getpass.getpass("New password (12+ bytes): ")
        b = getpass.getpass("Repeat password: ")
        if a != b:
            raise SystemExit("Passwords do not match")
        save(path, lock(wallet, a), secret=True)
        print("Encrypted wallet in place. Back up the passphrase separately; it cannot be recovered.")
    else:
        load_signer(path)
        print("Password OK; wallet identity verified. No plaintext file written.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
