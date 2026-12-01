"""Optional mTLS for local validator HTTP. Private local CA exists only in memory.

Mutual TLS authenticates transport peers; this is NOT gossip/P2P discovery and
should not be exposed on the public Internet. Separate identity per node/client.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
import ssl
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def generate_transport(home: Path, count: int, *, peer_hosts: list[str] | None = None) -> None:
    """Generate a per-devnet certificate authority and per-process credentials.

    CA private key never goes to disk; this is for a *single-machine* lab only.
    """
    target = home / 'tls'
    if target.exists():
        raise ValueError('TLS credentials already exist; will not overwrite')
    target.mkdir(parents=True, mode=0o700)
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'FORTRESS isolated devnet CA')])
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=14))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=False,
            decipher_only=False),critical=True)
        .sign(ca_key, hashes.SHA256()))
    def write(file: Path, content: bytes):
        file.write_bytes(content)
        file.chmod(0o600)
    write(target/'ca.pem', ca_cert.public_bytes(serialization.Encoding.PEM))
    for label in [*(f'node{i}' for i in range(count)), 'cli']:
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'fortress-{label}')])
        allowed_ips = [ip_address('127.0.0.1')]
        if label.startswith('node') and peer_hosts:
            allowed_ips.append(ip_address(peer_hosts[int(label[4:])]))
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=7))
          .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
               key_encipherment=False, data_encipherment=False, key_agreement=False,
               key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False),critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),
                *(x509.IPAddress(ip) for ip in dict.fromkeys(allowed_ips))]), critical=False)
          .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                 x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
          .sign(ca_key, hashes.SHA256()))
        write(target/f'{label}.pem', cert.public_bytes(serialization.Encoding.PEM))
        write(target/f'{label}.key', key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))


def server_context(home: Path, label: str) -> ssl.SSLContext:
    tls = home/'tls'
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(tls/'ca.pem'))
    ctx.load_cert_chain(certfile=str(tls/f'{label}.pem'),keyfile=str(tls/f'{label}.key'))
    return ctx


def client_context(home: Path) -> ssl.SSLContext:
    tls = home/'tls'
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(tls/'ca.pem'))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.load_cert_chain(certfile=str(tls/'cli.pem'),keyfile=str(tls/'cli.key'))
    return ctx
