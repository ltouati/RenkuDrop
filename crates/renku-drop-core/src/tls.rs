// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{
    atomic_write_private, is_valid_sha256_hex, read_private_file_capped,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::zeroize::Zeroize;
use p256::pkcs8::EncodePrivateKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, OnceLock};

const MAX_KEY_OR_CERT_BYTES: u64 = 16 * 1024;

#[derive(Clone)]
pub struct TlsIdentity {
    pub cert_der: Vec<u8>,
    pub key_pkcs8_der: Vec<u8>,
    pub fingerprint: String,
}

impl std::fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("cert_der_len", &self.cert_der.len())
            .field("key_pkcs8_der", &"<redacted>")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl Drop for TlsIdentity {
    fn drop(&mut self) {
        self.key_pkcs8_der.zeroize();
    }
}

impl TlsIdentity {
    pub fn load_or_generate(settings_dir: &Path) -> Result<Self, String> {
        let cert_path = settings_dir.join("cert.der");
        let key_path = settings_dir.join("key.pk8");
        if let (Ok(cert_der), Ok(key_pkcs8_der)) = (
            read_private_file_capped(&cert_path, MAX_KEY_OR_CERT_BYTES),
            read_private_file_capped(&key_path, MAX_KEY_OR_CERT_BYTES),
        ) {
            let fingerprint = sha256_fingerprint_hex(&cert_der);
            let ident = Self {
                cert_der,
                key_pkcs8_der,
                fingerprint,
            };
            if build_server_config(&ident).is_ok() {
                return Ok(ident);
            }
        }

        let generated = Self::generate_ephemeral()?;
        atomic_write_private(&cert_path, &generated.cert_der)?;
        atomic_write_private(&key_path, &generated.key_pkcs8_der)?;
        Ok(generated)
    }

    pub fn generate_ephemeral() -> Result<Self, String> {
        let mut secret_bytes = [0u8; 32];
        let mut serial_bytes = [0u8; 16];
        getrandom::getrandom(&mut secret_bytes).map_err(|e| format!("CSPRNG error: {e}"))?;
        getrandom::getrandom(&mut serial_bytes).map_err(|e| format!("CSPRNG error: {e}"))?;
        // Ensure positive ASN.1 INTEGER with non-zero MSB
        serial_bytes[0] = (serial_bytes[0] & 0x7F) | 0x01;

        let signing_key = SigningKey::from_bytes((&secret_bytes).into())
            .map_err(|e| format!("failed to create P-256 signing key: {e}"))?;
        secret_bytes.zeroize();
        let pkcs8_doc = signing_key
            .to_pkcs8_der()
            .map_err(|e| format!("failed to encode PKCS#8 key: {e}"))?;
        let key_pkcs8_der = pkcs8_doc.as_bytes().to_vec();

        let pub_point = signing_key.verifying_key().to_encoded_point(false);
        let cert_der = build_self_signed_p256_cert_der(&signing_key, pub_point.as_bytes(), &serial_bytes);
        let fingerprint = sha256_fingerprint_hex(&cert_der);
        Ok(Self {
            cert_der,
            key_pkcs8_der,
            fingerprint,
        })
    }
}

pub fn sha256_fingerprint_hex(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02X}");
    }
    hex
}

pub fn build_server_config(identity: &TlsIdentity) -> Result<Arc<ServerConfig>, String> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let cert = CertificateDer::from(identity.cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_pkcs8_der.clone()));
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| format!("invalid server certificate/key: {e}"))?;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct LocalSendCertVerifier {
    expected_fingerprint: Option<String>,
    observed_fingerprint: Arc<OnceLock<String>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for LocalSendCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = sha256_fingerprint_hex(end_entity.as_ref());
        let _ = self.observed_fingerprint.set(actual.clone());
        if let Some(expected) = &self.expected_fingerprint
            && (!is_valid_sha256_hex(expected) || !expected.eq_ignore_ascii_case(&actual))
        {
            return Err(TlsError::General(format!(
                "peer TLS fingerprint mismatch: expected {expected}, got {actual}"
            )));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_client_config(
    expected_fingerprint: Option<String>,
) -> Result<(Arc<ClientConfig>, Arc<OnceLock<String>>), String> {
    build_client_config_with_identity(expected_fingerprint, None)
}

pub fn build_client_config_with_identity(
    expected_fingerprint: Option<String>,
    client_identity: Option<&TlsIdentity>,
) -> Result<(Arc<ClientConfig>, Arc<OnceLock<String>>), String> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let observed = Arc::new(OnceLock::new());
    let verifier = Arc::new(LocalSendCertVerifier {
        expected_fingerprint,
        observed_fingerprint: Arc::clone(&observed),
        provider: Arc::clone(&provider),
    });
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to build client TLS config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let cfg = if let Some(ident) = client_identity {
        let cert = CertificateDer::from(ident.cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ident.key_pkcs8_der.clone()));
        builder
            .with_client_auth_cert(vec![cert], key)
            .map_err(|e| format!("invalid client certificate/key: {e}"))?
    } else {
        builder.with_no_client_auth()
    };
    Ok((Arc::new(cfg), observed))
}

// --- Pure-Rust ASN.1 DER X.509 v3 self-signed ECDSA P-256 certificate builder ---

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|s| s.len()).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|s| s.len()).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x31, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_int_positive(bytes: &[u8]) -> Vec<u8> {
    let trimmed = bytes
        .iter()
        .position(|&b| b != 0)
        .map(|i| &bytes[i..])
        .unwrap_or(&[0]);
    if trimmed[0] & 0x80 != 0 {
        let mut prefixed = Vec::with_capacity(1 + trimmed.len());
        prefixed.push(0x00);
        prefixed.extend_from_slice(trimmed);
        der_tlv(0x02, &prefixed)
    } else {
        der_tlv(0x02, trimmed)
    }
}

fn build_self_signed_p256_cert_der(
    signing_key: &SigningKey,
    pub_sec1_uncompressed: &[u8],
    serial: &[u8],
) -> Vec<u8> {
    // OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
    let oid_ecdsa_sha256 = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]);
    let sig_alg = der_seq(&[&oid_ecdsa_sha256]);

    // OID 1.2.840.10045.2.1 (id-ecPublicKey) & 1.2.840.10045.3.1.7 (prime256v1 / secp256r1)
    let oid_ec_pub = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
    let oid_p256 = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
    let spki_alg = der_seq(&[&oid_ec_pub, &oid_p256]);
    let spki_pub = der_bit_string(pub_sec1_uncompressed);
    let spki = der_seq(&[&spki_alg, &spki_pub]);

    // Subject / Issuer: CN=RenkuDrop
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0C, b"RenkuDrop");
    let atv = der_seq(&[&oid_cn, &cn_val]);
    let rdn = der_set(&[&atv]);
    let name = der_seq(&[&rdn]);

    // Validity: 2025-01-01T00:00:00Z to 2045-01-01T00:00:00Z (UTCTime)
    let not_before = der_tlv(0x17, b"250101000000Z");
    let not_after = der_tlv(0x17, b"450101000000Z");
    let validity = der_seq(&[&not_before, &not_after]);

    // Version v3: [0] EXPLICIT INTEGER 2
    let v3_int = der_tlv(0x02, &[0x02]);
    let version = der_tlv(0xA0, &v3_int);
    let serial_der = der_int_positive(serial);

    // Extensions: [3] EXPLICIT SEQUENCE { BasicConstraints, KeyUsage, SAN(localhost) }
    let oid_bc = der_tlv(0x06, &[0x55, 0x1D, 0x13]);
    let bc_val = der_tlv(0x04, &der_seq(&[]));
    let ext_bc = der_seq(&[&oid_bc, &bc_val]);

    let oid_san = der_tlv(0x06, &[0x55, 0x1D, 0x11]);
    let san_dns = der_tlv(0x82, b"localhost");
    let san_ip = der_tlv(0x87, &[127, 0, 0, 1]);
    let san_seq = der_seq(&[&san_dns, &san_ip]);
    let san_val = der_tlv(0x04, &san_seq);
    let ext_san = der_seq(&[&oid_san, &san_val]);

    let exts_seq = der_seq(&[&ext_bc, &ext_san]);
    let extensions = der_tlv(0xA3, &exts_seq);

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &sig_alg,
        &name,
        &validity,
        &name,
        &spki,
        &extensions,
    ]);

    let sig: DerSignature = signing_key.sign(&tbs);
    let sig_bits = der_bit_string(sig.as_bytes());
    der_seq(&[&tbs, &sig_alg, &sig_bits])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn pure_rust_p256_cert_completes_tls_handshake_and_enforces_fingerprint() {
        let ident = TlsIdentity::generate_ephemeral().unwrap();
        assert_eq!(ident.fingerprint.len(), 64);

        let srv_cfg = build_server_config(&ident).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let (sock, _) = listener.accept().unwrap();
                let conn = rustls::ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, sock);
                let mut buf = [0u8; 4];
                if stream.read_exact(&mut buf).is_ok() {
                    let _ = stream.write_all(b"pong");
                }
            }
        });

        // 1. Matching fingerprint succeeds
        let (cli_ok, observed) = build_client_config(Some(ident.fingerprint.clone())).unwrap();
        let sock = TcpStream::connect(addr).unwrap();
        let server_name = ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(cli_ok, server_name.clone()).unwrap();
        let mut stream = rustls::StreamOwned::new(conn, sock);
        stream.write_all(b"ping").unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");
        assert_eq!(observed.get().map(String::as_str), Some(ident.fingerprint.as_str()));

        // 2. Wrong or empty fingerprint fails closed
        let (cli_bad, _) = build_client_config(Some("0".repeat(64))).unwrap();
        let sock2 = TcpStream::connect(addr).unwrap();
        let conn2 = rustls::ClientConnection::new(cli_bad, server_name.clone()).unwrap();
        let mut stream2 = rustls::StreamOwned::new(conn2, sock2);
        assert!(stream2.write_all(b"ping").is_err() || stream2.read_exact(&mut reply).is_err());

        let (cli_empty, _) = build_client_config(Some(String::new())).unwrap();
        let sock3 = TcpStream::connect(addr).unwrap();
        let conn3 = rustls::ClientConnection::new(cli_empty, server_name).unwrap();
        let mut stream3 = rustls::StreamOwned::new(conn3, sock3);
        assert!(stream3.write_all(b"ping").is_err() || stream3.read_exact(&mut reply).is_err());

        let _ = srv_handle.join();
    }

    #[test]
    fn client_presents_self_signed_mtls_certificate_when_server_requests_cert() {
        use rustls::DistinguishedName;
        use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};

        #[derive(Debug)]
        struct RequireAnyClientCert {
            seen_fp: Arc<OnceLock<String>>,
            provider: Arc<CryptoProvider>,
        }

        impl ClientCertVerifier for RequireAnyClientCert {
            fn root_hint_subjects(&self) -> &[DistinguishedName] {
                &[]
            }

            fn verify_client_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _now: UnixTime,
            ) -> Result<ClientCertVerified, TlsError> {
                let _ = self.seen_fp.set(sha256_fingerprint_hex(end_entity.as_ref()));
                Ok(ClientCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, TlsError> {
                verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &self.provider.signature_verification_algorithms,
                )
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, TlsError> {
                verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &self.provider.signature_verification_algorithms,
                )
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.provider
                    .signature_verification_algorithms
                    .supported_schemes()
            }

            fn client_auth_mandatory(&self) -> bool {
                true
            }
        }

        let srv_ident = TlsIdentity::generate_ephemeral().unwrap();
        let cli_ident = TlsIdentity::generate_ephemeral().unwrap();
        let seen_client_fp = Arc::new(OnceLock::new());
        let provider = Arc::new(rustls_rustcrypto::provider());
        let verifier = Arc::new(RequireAnyClientCert {
            seen_fp: Arc::clone(&seen_client_fp),
            provider: Arc::clone(&provider),
        });
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    vec![CertificateDer::from(srv_ident.cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        srv_ident.key_pkcs8_der.clone(),
                    )),
                )
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let (sock, _) = listener.accept().unwrap();
                let conn = rustls::ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, sock);
                let mut buf = [0u8; 4];
                if stream.read_exact(&mut buf).is_ok() {
                    let _ = stream.write_all(b"mtls");
                }
            }
        });

        let server_name = ServerName::try_from("localhost").unwrap();

        // 1. Without client identity -> server rejects with CertificateRequired (reproduces iOS LocalSend)
        let (no_cert_cfg, _) = build_client_config_with_identity(None, None).unwrap();
        let sock1 = TcpStream::connect(addr).unwrap();
        let conn1 = rustls::ClientConnection::new(no_cert_cfg, server_name.clone()).unwrap();
        let mut s1 = rustls::StreamOwned::new(conn1, sock1);
        let mut reply = [0u8; 4];
        let _ = s1.write_all(b"ping");
        assert!(s1.read_exact(&mut reply).is_err());

        // 2. With client identity -> mTLS handshake succeeds and server observes exact client fingerprint
        let (mtls_cfg, observed_srv) =
            build_client_config_with_identity(Some(srv_ident.fingerprint.clone()), Some(&cli_ident))
                .unwrap();
        let sock2 = TcpStream::connect(addr).unwrap();
        let conn2 = rustls::ClientConnection::new(mtls_cfg, server_name).unwrap();
        let mut s2 = rustls::StreamOwned::new(conn2, sock2);
        s2.write_all(b"ping").unwrap();
        s2.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"mtls");
        assert_eq!(
            observed_srv.get().map(String::as_str),
            Some(srv_ident.fingerprint.as_str())
        );
        assert_eq!(
            seen_client_fp.get().map(String::as_str),
            Some(cli_ident.fingerprint.as_str())
        );

        let _ = srv_handle.join();
    }
}
