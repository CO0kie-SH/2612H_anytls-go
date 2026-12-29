use std::fs::OpenOptions;
use std::io::Write;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey};
use p256::pkcs8::EncodePrivateKey;
use rand::RngCore;
use rand::rngs::OsRng;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, RemoteKeyPair, SerialNumber, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, KeyLog, ServerConfig, SignatureScheme,
};

struct PureP256RemoteKey {
    signing_key: P256SigningKey,
    public_key_bytes: Vec<u8>,
}

impl RemoteKeyPair for PureP256RemoteKey {
    fn public_key(&self) -> &[u8] {
        &self.public_key_bytes
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let sig: DerSignature = self.signing_key.sign(msg);
        Ok(sig.as_bytes().to_vec())
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// Generate a self-signed ECDSA P-256 TLS certificate in pure Rust (no C/ring/aws-lc-rs dependency).
pub fn generate_self_signed_cert(
    server_name: &str,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let signing_key = P256SigningKey::random(&mut OsRng);
    let pkcs8_der = signing_key
        .to_pkcs8_der()
        .context("failed to encode P-256 key as PKCS#8 DER")?;
    let public_key_bytes = signing_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();

    let remote_key = PureP256RemoteKey {
        signing_key,
        public_key_bytes,
    };
    let key_pair = KeyPair::from_remote(Box::new(remote_key))
        .context("failed to wrap pure-Rust P-256 key pair")?;

    let mut params = CertificateParams::default();
    let mut serial = [0u8; 16];
    OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7F; // Ensure positive ASN.1 INTEGER
    params.serial_number = Some(SerialNumber::from(serial.to_vec()));
    let mut dn = DistinguishedName::new();
    if !server_name.is_empty() {
        dn.push(DnType::CommonName, server_name);
        params.subject_alt_names.push(rcgen::SanType::DnsName(
            server_name.to_string().try_into()?,
        ));
    }
    params.distinguished_name = dn;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let cert = params
        .self_signed(&key_pair)
        .context("failed to generate self-signed TLS certificate")?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.as_bytes().to_vec()));
    Ok((cert_der, key_der))
}

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[cfg(feature = "ring-crypto")]
    {
        #[allow(deprecated)]
        return Arc::new(rustls::crypto::ring::default_provider());
    }
    #[cfg(all(feature = "pure-rust", not(feature = "ring-crypto")))]
    {
        return Arc::new(rustls_rustcrypto::provider());
    }
    #[cfg(not(any(feature = "pure-rust", feature = "ring-crypto")))]
    {
        compile_error!("Enable either `pure-rust` or `ring-crypto` feature");
    }
}

pub fn build_server_config(server_name: &str) -> Result<Arc<ServerConfig>> {
    let (cert, key) = generate_self_signed_cert(server_name)?;
    let provider = crypto_provider();
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .context("failed to set server TLS certificate")?;
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

#[derive(Debug)]
struct FileKeyLog {
    file: Mutex<std::fs::File>,
}

impl FileKeyLog {
    fn open(path: &str) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("failed to open TLS_KEY_LOG file: {path}"))?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }
}

impl KeyLog for FileKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        if let Ok(mut f) = self.file.lock() {
            let _ = writeln!(
                f,
                "{label} {} {}",
                hex::encode(client_random),
                hex::encode(secret)
            );
        }
    }
}

/// Build an insecure sample TLS client config (matching anytls-go's InsecureSkipVerify: true).
pub fn build_client_config(key_log_path: Option<&str>) -> Result<Arc<ClientConfig>> {
    let provider = crypto_provider();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure client TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
        .with_no_client_auth();

    if let Some(path) = key_log_path.map(str::trim).filter(|p| !p.is_empty()) {
        if let Ok(key_log) = FileKeyLog::open(path) {
            config.key_log = Arc::new(key_log);
        }
    }

    Ok(Arc::new(config))
}

/// Convert SNI string into rustls ServerName; empty SNI uses 127.0.0.1 IP (disabling SNI extension).
pub fn make_server_name(sni: &str) -> Result<ServerName<'static>> {
    let target = if sni.trim().is_empty() {
        "127.0.0.1"
    } else {
        sni.trim()
    };
    ServerName::try_from(target.to_string())
        .map_err(|e| anyhow::anyhow!("invalid SNI '{target}': {e}"))
}
