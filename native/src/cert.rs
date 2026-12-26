//! The device certificate ("MLS End-to-End Encryption", section 7.1).

use openmls::prelude::*;
use openmls_traits::crypto::OpenMlsCrypto;
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};
use tls_codec::{Deserialize as _, Serialize as _, TlsDeserialize, TlsSerialize, TlsSize, VLBytes};

pub const EXT_CONVERSATION: u16 = 0xF5A0;
pub const EXT_CERTIFICATE: u16 = 0xF5A1;

/// Wire format, see the specification. Encoding is left to tls_codec.
#[derive(TlsSize, TlsSerialize, TlsDeserialize)]
struct CertificateTbs {
    version: u8,
    account: VLBytes,
    device_id: [u8; 16],
    signature_scheme: u16,
    signature_key: VLBytes,
    identity_key: [u8; 32],
    not_before: u64,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize)]
struct SignedCertificate {
    tbs: CertificateTbs,
    signature: [u8; 64],
}

#[derive(Clone, PartialEq, Debug)]
pub struct Certificate {
    pub account: String,
    pub device: String,
    pub scheme: u16,
    pub signature_key: Vec<u8>,
    pub identity_key: Vec<u8>,
    pub not_before: u64,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

impl Certificate {
    pub fn verify(crypto: &impl OpenMlsCrypto, data: &[u8]) -> Result<Self, String> {
        let SignedCertificate { tbs, signature } =
            SignedCertificate::tls_deserialize_exact(data).map_err(|e| format!("malformed certificate: {e:?}"))?;
        if tbs.version != 1 {
            return Err("unknown certificate version".into());
        }
        let mut signed = b"XMPP-MLS DeviceCertificate v1\0".to_vec();
        signed.extend(tbs.tls_serialize_detached().map_err(|e| format!("certificate: {e:?}"))?);
        crypto
            .verify_signature(SignatureScheme::ED25519, &signed, &tbs.identity_key, &signature)
            .map_err(|_| "certificate signature does not verify")?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if tbs.not_before > now + 86400 {
            return Err("certificate is not valid yet".into());
        }
        Ok(Certificate {
            account: String::from_utf8(tbs.account.as_slice().to_vec()).map_err(|_| "malformed certificate")?,
            device: hex(&tbs.device_id),
            scheme: tbs.signature_scheme,
            signature_key: tbs.signature_key.as_slice().to_vec(),
            identity_key: tbs.identity_key.to_vec(),
            not_before: tbs.not_before,
        })
    }
}

/// Rules 1 to 3 for a single leaf.
pub fn check_leaf(crypto: &impl OpenMlsCrypto, suite: Ciphersuite, leaf: &LeafNode) -> Result<Certificate, String> {
    let ext = leaf
        .extensions()
        .iter()
        .find_map(|e| match e {
            Extension::Unknown(EXT_CERTIFICATE, UnknownExtension(data)) => Some(data),
            _ => None,
        })
        .ok_or("leaf has no device certificate")?;
    let cert = Certificate::verify(crypto, ext)?;
    let credential = BasicCredential::try_from(leaf.credential().clone())
        .map_err(|_| "leaf credential is not a basic credential")?;
    if credential.identity() != cert.account.as_bytes() {
        return Err("certificate is for another account".into());
    }
    if leaf.signature_key().as_slice() != cert.signature_key
        || suite.signature_algorithm() as u16 != cert.scheme
    {
        return Err("certificate is for another signature key".into());
    }
    let caps = leaf.capabilities();
    for t in [EXT_CONVERSATION, EXT_CERTIFICATE] {
        if !caps.extensions().contains(&ExtensionType::Unknown(t)) {
            return Err("leaf lacks a required capability".into());
        }
    }
    Ok(cert)
}

/// Rules 4 and 5, for all leaves of a tree.
pub fn check_set<'a>(certs: impl Iterator<Item = &'a Certificate>) -> Result<(), String> {
    let mut identities = HashMap::new();
    let mut devices = HashSet::new();
    for c in certs {
        if *identities.entry(&c.account).or_insert(&c.identity_key) != &c.identity_key {
            return Err("leaves of one account have different identity keys".into());
        }
        if !devices.insert((&c.account, &c.device)) {
            return Err("device has more than one leaf".into());
        }
    }
    Ok(())
}
