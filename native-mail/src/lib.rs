//! Lua binding with the few OpenPGP operations that a mail service needs
//! ("Mail Topics", sections 6.1 and 8.1): it creates its own key, signs the
//! records of its topics, and checks its own signatures.
//!
//! All of OpenPGP is done by rPGP. What is implemented here is only which
//! versions and algorithms are accepted. No letter is ever decrypted.
//!
//! Functions return `nil, message` when the input is at fault.

use mlua::prelude::*;
use pgp::composed::{
    Deserializable, DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey,
    SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm};
use pgp::packet::{SignatureType, SignatureVersion};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, Password};

type Res<T> = Result<T, String>;

fn err<E: std::fmt::Display>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e}")
}

/// A new key in the format of section 6.1: version 6, Ed25519 for signatures,
/// an X25519 subkey, and one User ID. Returns the secret key and the certificate.
pub fn generate(user_id: &str) -> Res<(Vec<u8>, Vec<u8>)> {
    let subkey = SubkeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::X25519)
        .can_encrypt(EncryptionCaps::All)
        .build()
        .map_err(err("subkey"))?;
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(user_id.into())
        .subkey(subkey)
        .build()
        .map_err(err("key"))?
        .generate(&mut rand::rng())
        .map_err(err("key"))?;
    Ok((
        key.to_bytes().map_err(err("key"))?,
        key.to_public_key().to_bytes().map_err(err("certificate"))?,
    ))
}

/// A detached signature over binary data
pub fn sign(secret: &[u8], data: &[u8]) -> Res<Vec<u8>> {
    let key = SignedSecretKey::from_bytes(secret).map_err(err("malformed key"))?;
    DetachedSignature::sign_binary_data(&mut rand::rng(), &key.primary_key, &Password::empty(), HashAlgorithm::Sha256, data)
        .and_then(|s| s.to_bytes())
        .map_err(err("signing"))
}

fn certificate(data: &[u8]) -> Res<SignedPublicKey> {
    let cert = SignedPublicKey::from_bytes(data).map_err(err("malformed certificate"))?;
    if cert.primary_key.version() != KeyVersion::V6 || cert.primary_key.algorithm() != PublicKeyAlgorithm::Ed25519 {
        return Err("unsupported kind of key".into());
    }
    Ok(cert)
}

/// Whether the signature over the data was made with the primary key of this certificate
pub fn verify(cert: &[u8], data: &[u8], signature: &[u8]) -> Res<()> {
    let cert = certificate(cert)?;
    let sig = DetachedSignature::from_bytes(signature).map_err(err("malformed signature"))?;
    if sig.signature.version() != SignatureVersion::V6
        || sig.signature.typ() != Some(SignatureType::Binary)
        || !matches!(sig.signature.hash_alg(), Some(HashAlgorithm::Sha256 | HashAlgorithm::Sha512))
    {
        return Err("unsupported kind of signature".into());
    }
    sig.verify(&cert.primary_key, data).map_err(err("signature"))
}

/// The fingerprint of a certificate in lowercase hexadecimal
pub fn fingerprint(cert: &[u8]) -> Res<String> {
    Ok(certificate(cert)?.primary_key.fingerprint().to_string().to_lowercase())
}

/// `value` or `nil, message`
fn ret<T: IntoLua>(lua: &Lua, r: Res<T>) -> LuaResult<(LuaValue, Option<String>)> {
    Ok(match r {
        Ok(v) => (v.into_lua(lua)?, None),
        Err(e) => (LuaValue::Nil, Some(e)),
    })
}

#[mlua::lua_module]
fn xmpp_mail(lua: &Lua) -> LuaResult<LuaTable> {
    let t = lua.create_table()?;
    t.set("generate", lua.create_function(|lua, user_id: String| {
        ret(lua, generate(&user_id).and_then(|(secret, cert)| {
            let t = lua.create_table().map_err(err("table"))?;
            t.set("secret", lua.create_string(secret).map_err(err("table"))?).map_err(err("table"))?;
            t.set("certificate", lua.create_string(cert).map_err(err("table"))?).map_err(err("table"))?;
            Ok(t)
        }))
    })?)?;
    t.set("sign", lua.create_function(|lua, (secret, data): (LuaString, LuaString)| {
        let r = sign(&secret.as_bytes(), &data.as_bytes());
        ret(lua, r.and_then(|s| lua.create_string(s).map_err(err("string"))))
    })?)?;
    t.set("verify", lua.create_function(|lua, (cert, data, sig): (LuaString, LuaString, LuaString)| {
        ret(lua, verify(&cert.as_bytes(), &data.as_bytes(), &sig.as_bytes()).map(|_| true))
    })?)?;
    t.set("fingerprint", lua.create_function(|lua, cert: LuaString| ret(lua, fingerprint(&cert.as_bytes())))?)?;
    Ok(t)
}
