//! mTLS contexts mirroring `fortress.transport`: a per-devnet CA
//! (tls/ca.pem), per-node certificates (tls/node{i}.pem/.key) and one
//! client credential (tls/cli.pem/.key).  TLS 1.3 only, mutual
//! authentication, EC P-256 certificates exactly as the Python
//! generator emits them.

use fortress_core::Reject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, Reject> {
    let bytes = std::fs::read(path)
        .map_err(|e| Reject::new(format!("cannot read {}: {e}", path.display())))?;
    let mut reader = BufReader::new(bytes.as_slice());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .map_err(|e| Reject::new(format!("cannot parse {}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(Reject::new(format!("no certificates in {}", path.display())));
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, Reject> {
    let bytes = std::fs::read(path)
        .map_err(|e| Reject::new(format!("cannot read {}: {e}", path.display())))?;
    let mut reader = BufReader::new(bytes.as_slice());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| Reject::new(format!("cannot parse {}: {e}", path.display())))?
        .ok_or_else(|| Reject::new(format!("no private key in {}", path.display())))
}

fn root_store(home: &Path) -> Result<RootCertStore, Reject> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(&home.join("tls").join("ca.pem"))? {
        roots
            .add(cert)
            .map_err(|e| Reject::new(format!("cannot trust devnet CA: {e}")))?;
    }
    Ok(roots)
}

/// `transport.server_context(home, label)`.
pub fn server_config(home: &Path, label: &str) -> Result<Arc<ServerConfig>, Reject> {
    let tls = home.join("tls");
    let roots = Arc::new(root_store(home)?);
    let verifier = rustls::server::WebPkiClientVerifier::builder(roots)
        .build()
        .map_err(|e| Reject::new(format!("cannot build client verifier: {e}")))?;
    let chain = load_certs(&tls.join(format!("{label}.pem")))?;
    let key = load_key(&tls.join(format!("{label}.key")))?;
    let config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| Reject::new(format!("cannot build TLS server config: {e}")))?;
    Ok(Arc::new(config))
}

/// Port of `transport.generate_transport`: an in-memory EC P-256 CA
/// (private key never persisted) issuing one server+client certificate
/// per node label plus the coordinator's `cli` certificate.
pub fn generate_transport(home: &Path, count: usize, peer_hosts: &[String]) -> Result<(), Reject> {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        Ia5String, IsCa, KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
    };
    let tls_dir = home.join("tls");
    std::fs::create_dir_all(&tls_dir)
        .map_err(|e| Reject::new(format!("cannot create tls dir: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tls_dir, std::fs::Permissions::from_mode(0o700));
    }
    let now = time::OffsetDateTime::now_utc();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name = {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "FORTRESS devnet CA");
        dn
    };
    ca_params.not_before = now - time::Duration::days(1);
    ca_params.not_after = now + time::Duration::days(3650);
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| Reject::new(format!("CA key generation failed: {e}")))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| Reject::new(format!("CA self-sign failed: {e}")))?;
    fortress_core::store::save_bytes_atomic(
        &tls_dir.join("ca.pem"),
        ca_cert.pem().as_bytes(),
        false,
    )?;
    let mut labels: Vec<String> = (0..count).map(|i| format!("node{}", i)).collect();
    labels.push("cli".to_string());
    for (index, label) in labels.iter().enumerate() {
        let mut sans = vec![
            SanType::DnsName(
                Ia5String::try_from("localhost")
                    .map_err(|e| Reject::new(format!("SAN error: {e}")))?,
            ),
            SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        ];
        if index < count {
            if let Some(host) = peer_hosts.get(index) {
                if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    if ip != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) {
                        sans.push(SanType::IpAddress(ip));
                    }
                }
            }
        }
        let mut params = CertificateParams::default();
        params.subject_alt_names = sans;
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, label.as_str());
            dn
        };
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(3650);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| Reject::new(format!("key generation failed: {e}")))?;
        let cert = params
            .signed_by(&key, &ca_cert, &ca_key)
            .map_err(|e| Reject::new(format!("certificate signing failed: {e}")))?;
        fortress_core::store::save_bytes_atomic(
            &tls_dir.join(format!("{label}.pem")),
            cert.pem().as_bytes(),
            false,
        )?;
        fortress_core::store::save_bytes_atomic(
            &tls_dir.join(format!("{label}.key")),
            key.serialize_pem().as_bytes(),
            true,
        )?;
    }
    Ok(())
}

/// `transport.client_context(home)`.
pub fn client_config(home: &Path) -> Result<Arc<ClientConfig>, Reject> {
    let tls = home.join("tls");
    let roots = root_store(home)?;
    let chain = load_certs(&tls.join("cli.pem"))?;
    let key = load_key(&tls.join("cli.key"))?;
    let config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|e| Reject::new(format!("cannot build TLS client config: {e}")))?;
    Ok(Arc::new(config))
}
