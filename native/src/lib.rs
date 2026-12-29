//! Lua binding with the MLS operations that a Delivery Service and an account
//! server need. It only ever sees public group data; there is nothing in here
//! that could decrypt a message.
//!
//! All MLS processing is done by OpenMLS, all cryptography by the RustCrypto
//! crates behind it, and all encoding by tls_codec. What is implemented here are
//! the rules that the XMPP specification adds on top.
//!
//! Functions return `nil, message` when the input is at fault.

mod cert;

use cert::{check_leaf, check_set, hex, Certificate, EXT_CERTIFICATE, EXT_CONVERSATION};
use mlua::prelude::*;
use openmls::group::{LeafNodeLifetimePolicy, ProposalStore, PublicGroup};
use openmls::messages::group_info::VerifiableGroupInfo;
use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{crypto::OpenMlsCrypto, types::HashType, OpenMlsProvider};
use std::collections::{BTreeMap, HashSet};

type Res<T> = std::result::Result<T, String>;

fn err<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
}

/// `value` or `nil, message`
fn ret<T: IntoLua>(lua: &Lua, r: Res<T>) -> LuaResult<(LuaValue, Option<String>)> {
    Ok(match r {
        Ok(v) => (v.into_lua(lua)?, None),
        Err(e) => (LuaValue::Nil, Some(e)),
    })
}

fn bytes(lua: &Lua, b: impl AsRef<[u8]>) -> LuaResult<LuaString> {
    lua.create_string(b)
}

fn message(data: &[u8]) -> Res<MlsMessageBodyIn> {
    Ok(MlsMessageIn::tls_deserialize_exact(data).map_err(err("malformed MLSMessage"))?.extract())
}

fn group_info(data: &[u8]) -> Res<VerifiableGroupInfo> {
    match message(data)? {
        MlsMessageBodyIn::GroupInfo(gi) => Ok(gi),
        _ => Err("not a GroupInfo".into()),
    }
}

fn public_message(data: &[u8]) -> Res<PublicMessageIn> {
    match message(data)? {
        MlsMessageBodyIn::PublicMessage(m) => Ok(m),
        _ => Err("not a PublicMessage".into()),
    }
}

fn suite_id(s: Ciphersuite) -> String {
    format!("0x{:04x}", u16::from(s))
}

fn cert_table(lua: &Lua, c: &Certificate) -> LuaResult<LuaTable> {
    let t = lua.create_table()?;
    t.set("account", c.account.as_str())?;
    t.set("device", c.device.as_str())?;
    t.set("scheme", format!("0x{:04x}", c.scheme))?;
    t.set("signature_key", bytes(lua, &c.signature_key)?)?;
    t.set("identity_key", bytes(lua, &c.identity_key)?)?;
    t.set("not_before", c.not_before)?;
    Ok(t)
}

struct Kp {
    kp: KeyPackage,
    cert: Certificate,
    reference: Vec<u8>,
}

fn key_package(crypto: &impl OpenMlsCrypto, data: &[u8]) -> Res<Kp> {
    let MlsMessageBodyIn::KeyPackage(kp) = message(data)? else {
        return Err("not a KeyPackage".into());
    };
    let kp = kp.validate(crypto, ProtocolVersion::Mls10).map_err(err("invalid KeyPackage"))?;
    let cert = check_leaf(crypto, kp.ciphersuite(), kp.leaf_node())?;
    let reference = kp.hash_ref(crypto).map_err(err("KeyPackage"))?.as_slice().to_vec();
    Ok(Kp { kp, cert, reference })
}

/// An MLSMessage with a Welcome. OpenMLS has no way to build a Welcome from
/// parts, so its fields are listed here; the entries are the library's type.
#[derive(TlsSize, TlsSerialize, TlsDeserialize)]
struct WelcomeMessage {
    version: u16,
    wire_format: u16,
    suite: u16,
    secrets: Vec<EncryptedGroupSecrets>,
    encrypted_group_info: VLBytes,
}

fn split_welcome(data: &[u8], refs: &HashSet<Vec<u8>>) -> Res<Vec<u8>> {
    let mut w = WelcomeMessage::tls_deserialize_exact(data).map_err(err("malformed Welcome"))?;
    w.secrets.retain(|s| refs.contains(s.new_member().as_slice()));
    let out = w.tls_serialize_detached().map_err(err("Welcome"))?;
    match message(&out)? {
        MlsMessageBodyIn::Welcome(w) if w.secrets().len() == refs.len() => Ok(out),
        _ => Err("Welcome lacks a device".into()),
    }
}

/// The 'xmpp_conversation' extension
#[derive(TlsSize, TlsSerialize)]
struct Conversation {
    version: u8,
    kind: u8,
    addresses: Vec<VLBytes>,
}

#[derive(Clone)]
struct CommitInfo {
    external: bool,
    committer: Certificate,
    leaf: u32,
    epoch: u64,
    added: Vec<(Certificate, Vec<u8>)>,
    removed: Vec<Certificate>,
}

struct Group {
    provider: OpenMlsRustCrypto,
    inner: Option<PublicGroup>,
    leaves: BTreeMap<u32, Certificate>,
    /// Leaves with a pending Remove. Rules 4 and 5 disregard them.
    leaving: HashSet<u32>,
}

impl Group {
    /// Without `tree`, this is a new group. Otherwise it is one whose leaves have been
    /// checked against each other when the commit that led to it was accepted.
    fn open(gi: &[u8], tree: Option<&[u8]>) -> Res<Group> {
        let vgi = group_info(gi)?;
        let is_new = tree.is_none();
        let tree = match tree {
            Some(t) => RatchetTreeIn::tls_deserialize_exact(t).map_err(err("malformed tree"))?,
            None => vgi.extensions().ratchet_tree().ok_or("GroupInfo has no tree")?.ratchet_tree().clone(),
        };
        if vgi.extensions().external_pub().is_none() {
            return Err("GroupInfo has no external_pub".into());
        }
        let provider = OpenMlsRustCrypto::default();
        let (pg, _) = PublicGroup::from_external_with_lifetime_policy(
            provider.crypto(),
            provider.storage(),
            tree,
            vgi,
            ProposalStore::new(),
            LeafNodeLifetimePolicy::Skip,
        )
        .map_err(err("invalid group"))?;
        let mut leaves = BTreeMap::new();
        for (i, leaf) in pg.treesync().full_leaves() {
            leaves.insert(i.u32(), check_leaf(provider.crypto(), pg.ciphersuite(), leaf)?);
        }
        if is_new {
            check_set(leaves.values())?;
        }
        Ok(Group { provider, inner: Some(pg), leaves, leaving: HashSet::new() })
    }

    fn pg(&self) -> Res<&PublicGroup> {
        self.inner.as_ref().ok_or_else(|| "group has to be reopened".into())
    }

    /// Verifies one of our own proposals and makes it pending.
    fn add_pending(&mut self, data: &[u8]) -> Res<Vec<u8>> {
        let pm = self
            .pg()?
            .process_message(self.provider.crypto(), public_message(data)?)
            .map_err(err("invalid proposal"))?;
        if !matches!(pm.sender(), Sender::External(_)) {
            return Err("proposal is not from the Delivery Service".into());
        }
        let ProcessedMessageContent::ProposalMessage(p) = pm.into_content() else {
            return Err("not a proposal".into());
        };
        let reference = p.proposal_reference_ref().as_slice().to_vec();
        if let Proposal::Remove(r) = p.proposal() {
            self.leaving.insert(r.removed().u32());
        }
        let storage = self.provider.storage();
        self.inner.as_mut().unwrap().add_proposal(storage, *p).map_err(err("storage"))?;
        Ok(reference)
    }

    fn signer(&self, private: &[u8], public: &[u8]) -> Res<SignatureKeyPair> {
        Ok(SignatureKeyPair::from_raw(self.pg()?.ciphersuite().signature_algorithm(), private.to_vec(), public.to_vec()))
    }

    fn propose(&mut self, out: std::result::Result<MlsMessageOut, String>) -> Res<(Vec<u8>, Vec<u8>)> {
        let data = out?.tls_serialize_detached().map_err(err("proposal"))?;
        let reference = self.add_pending(&data)?;
        Ok((data, reference))
    }

    /// Everything about a commit that can be checked before it is applied.
    /// `optional` holds the references of pending proposals it may lack.
    fn stage(&self, data: &[u8], optional: &HashSet<Vec<u8>>, pending: &HashSet<Vec<u8>>) -> Res<(StagedCommit, CommitInfo)> {
        let pg = self.pg()?;
        let crypto = self.provider.crypto();
        let msg = public_message(data)?;
        let epoch = ProtocolMessage::from(msg.clone()).epoch().as_u64();
        let pm = pg.process_message(crypto, msg).map_err(err("invalid commit"))?;
        let sender = pm.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(sc) = pm.into_content() else {
            return Err("not a commit".into());
        };
        let leaf = sc.update_path_leaf_node().ok_or("commit has no UpdatePath")?;
        let committer = check_leaf(crypto, pg.ciphersuite(), leaf)?;
        let (external, index) = match sender {
            Sender::Member(i) => {
                let old = self.leaves.get(&i.u32()).ok_or("unknown committer")?;
                if (&old.account, &old.device, &old.identity_key) != (&committer.account, &committer.device, &committer.identity_key) {
                    return Err("commit changes the identity of its leaf".into());
                }
                (false, i.u32())
            }
            Sender::NewMemberCommit => (true, pg.ext_commit_sender_index(&sc).map_err(err("invalid commit"))?.u32()),
            _ => return Err("commit from an unexpected sender".into()),
        };

        let (mut added, mut removed) = (Vec::new(), Vec::new());
        let mut after = self.leaves.clone();
        let mut covered = HashSet::new();
        for q in sc.queued_proposals() {
            let by_ref = q.proposal_or_ref_type() == ProposalOrRefType::Reference;
            if external {
                match q.proposal() {
                    Proposal::ExternalInit(_) => {}
                    Proposal::Remove(r) if !by_ref => {
                        let old = after.remove(&r.removed().u32()).ok_or("removal of an unknown leaf")?;
                        if (&old.account, &old.device) != (&committer.account, &committer.device) {
                            return Err("external commit removes another device".into());
                        }
                        removed.push(old);
                    }
                    _ => return Err("proposal not allowed in an external commit".into()),
                }
                continue;
            }
            if !by_ref || !matches!(q.sender(), Sender::External(_)) {
                return Err("commit contains a proposal that is not from the Delivery Service".into());
            }
            covered.insert(q.proposal_reference_ref().as_slice().to_vec());
            match q.proposal() {
                Proposal::Add(a) => {
                    let kp = a.key_package();
                    let cert = check_leaf(crypto, pg.ciphersuite(), kp.leaf_node())?;
                    added.push((cert, kp.hash_ref(crypto).map_err(err("KeyPackage"))?.as_slice().to_vec()));
                }
                Proposal::Remove(r) => {
                    removed.push(after.remove(&r.removed().u32()).ok_or("removal of an unknown leaf")?);
                }
                _ => return Err("unexpected proposal".into()),
            }
        }
        if !external && pending.iter().any(|p| !covered.contains(p) && !optional.contains(p)) {
            return Err("proposals-pending".into());
        }
        if external && after.values().any(|c| (&c.account, &c.device) == (&committer.account, &committer.device)) {
            return Err("external commit does not remove the old leaf of its device".into());
        }
        after.retain(|i, _| !self.leaving.contains(i));
        after.insert(index, committer.clone());
        check_set(after.values().chain(added.iter().map(|(c, _)| c)))?;
        Ok((*sc, CommitInfo { external, committer, leaf: index, epoch, added, removed }))
    }

    fn commit(&mut self, data: &[u8], gi: &[u8], welcome: Option<&[u8]>, optional: &HashSet<Vec<u8>>, pending: &HashSet<Vec<u8>>) -> Res<CommitInfo> {
        let (sc, info) = self.stage(data, optional, pending)?;

        let refs: HashSet<Vec<u8>> = match welcome {
            Some(w) => {
                let MlsMessageBodyIn::Welcome(w) = message(w)? else {
                    return Err("not a Welcome".into());
                };
                if w.ciphersuite() != self.pg()?.ciphersuite() {
                    return Err("Welcome has another cipher suite".into());
                }
                w.secrets().iter().map(|s| s.new_member().as_slice().to_vec()).collect()
            }
            None => HashSet::new(),
        };
        if info.added.iter().any(|(_, r)| !refs.contains(r)) {
            return Err("Welcome lacks an added device".into());
        }

        let vgi = group_info(gi)?;
        if vgi.group_context() != sc.group_context() {
            return Err("GroupInfo does not match the new epoch".into());
        }
        if vgi.signer().u32() != info.leaf {
            return Err("GroupInfo is not signed by the committer".into());
        }

        // Apply the commit, then have the library open the result from the
        // GroupInfo, as a joining device would. This verifies its signature and
        // tree. If anything is wrong, the old state is gone, and the caller has
        // to reopen the group from storage.
        let mut pg = self.inner.take().ok_or("group has to be reopened")?;
        pg.merge_commit(self.provider.storage(), sc).map_err(err("merge"))?;
        let tree = pg.export_ratchet_tree().tls_serialize_detached().map_err(err("tree"))?;
        let opened = Group::open(gi, Some(&tree))?;
        let new = opened.pg()?;
        if new.group_context() != pg.group_context() || new.confirmation_tag() != pg.confirmation_tag() {
            return Err("GroupInfo does not match the commit".into());
        }
        *self = opened;
        Ok(info)
    }
}

fn string_set(t: Option<LuaTable>) -> LuaResult<HashSet<Vec<u8>>> {
    match t {
        Some(t) => t.sequence_values::<LuaString>().map(|s| Ok(s?.as_bytes().to_vec())).collect(),
        None => Ok(HashSet::new()),
    }
}

fn info_table(lua: &Lua, i: &CommitInfo) -> LuaResult<LuaTable> {
    let t = lua.create_table()?;
    t.set("external", i.external)?;
    t.set("epoch", i.epoch)?;
    t.set("committer", cert_table(lua, &i.committer)?)?;
    let added = lua.create_table()?;
    for (c, r) in &i.added {
        let a = cert_table(lua, c)?;
        a.set("ref", bytes(lua, r)?)?;
        added.push(a)?;
    }
    t.set("added", added)?;
    let removed = lua.create_table()?;
    for c in &i.removed {
        removed.push(cert_table(lua, c)?)?;
    }
    t.set("removed", removed)?;
    Ok(t)
}

impl LuaUserData for Group {
    fn add_methods<M: LuaUserDataMethods<Self>>(m: &mut M) {
        m.add_method("epoch", |lua, g, ()| ret(lua, g.pg().map(|p| p.group_context().epoch().as_u64())));
        m.add_method("suite", |lua, g, ()| ret(lua, g.pg().map(|p| suite_id(p.ciphersuite()))));
        m.add_method("group_id", |lua, g, ()| {
            let id = g.pg().map(|p| p.group_id().as_slice().to_vec());
            ret(lua, id.map(LuaBytes))
        });
        m.add_method("extensions", |lua, g, ()| {
            let e = g.pg().and_then(|p| p.group_context().extensions().tls_serialize_detached().map_err(err("extensions")));
            ret(lua, e.map(LuaBytes))
        });
        m.add_method("tree", |lua, g, ()| {
            let t = g.pg().and_then(|p| p.export_ratchet_tree().tls_serialize_detached().map_err(err("tree")));
            ret(lua, t.map(LuaBytes))
        });
        m.add_method("leaves", |lua, g, ()| {
            let t = lua.create_table()?;
            for (i, c) in &g.leaves {
                let l = cert_table(lua, c)?;
                l.set("index", *i)?;
                t.push(l)?;
            }
            Ok(t)
        });
        m.add_method_mut("add_pending", |lua, g, data: LuaString| {
            ret(lua, g.add_pending(&data.as_bytes()).map(LuaBytes))
        });
        m.add_method_mut("propose_add", |lua, g, (kp, private, public): (LuaString, LuaString, LuaString)| {
            let r = (|| {
                let k = key_package(g.provider.crypto(), &kp.as_bytes())?;
                let signer = g.signer(&private.as_bytes(), &public.as_bytes())?;
                let pg = g.pg()?;
                if k.kp.ciphersuite() != pg.ciphersuite() {
                    return Err("KeyPackage has another cipher suite".into());
                }
                let out = ExternalProposal::new_add::<OpenMlsRustCrypto>(
                    k.kp, pg.group_id().clone(), pg.group_context().epoch(), &signer, SenderExtensionIndex::new(0),
                ).map_err(err("proposal"));
                g.propose(out)
            })();
            pair(lua, r)
        });
        m.add_method_mut("propose_remove", |lua, g, (leaf, private, public): (u32, LuaString, LuaString)| {
            let r = (|| {
                let signer = g.signer(&private.as_bytes(), &public.as_bytes())?;
                let pg = g.pg()?;
                let out = ExternalProposal::new_remove::<OpenMlsRustCrypto>(
                    LeafNodeIndex::new(leaf), pg.group_id().clone(), pg.group_context().epoch(), &signer, SenderExtensionIndex::new(0),
                ).map_err(err("proposal"));
                g.propose(out)
            })();
            pair(lua, r)
        });
        // inspect(handshake) -> who commits, without applying anything
        m.add_method("inspect", |lua, g, data: LuaString| {
            let none = HashSet::new();
            match g.stage(&data.as_bytes(), &none, &none) {
                Ok((_, i)) => ret(lua, Ok(info_table(lua, &i)?)),
                Err(e) => ret::<LuaValue>(lua, Err(e)),
            }
        });
        // commit(handshake, group_info, welcome, pending refs, optional refs)
        m.add_method_mut("commit", |lua, g, (data, gi, welcome, pending, optional): (LuaString, LuaString, Option<LuaString>, LuaTable, Option<LuaTable>)| {
            let (pending, optional) = (string_set(Some(pending))?, string_set(optional)?);
            let welcome = welcome.map(|w| w.as_bytes().to_vec());
            match g.commit(&data.as_bytes(), &gi.as_bytes(), welcome.as_deref(), &optional, &pending) {
                Ok(i) => ret(lua, Ok(info_table(lua, &i)?)),
                Err(e) => ret::<LuaValue>(lua, Err(e)),
            }
        });
    }
}

struct LuaBytes(Vec<u8>);
impl IntoLua for LuaBytes {
    fn into_lua(self, lua: &Lua) -> LuaResult<LuaValue> {
        Ok(LuaValue::String(lua.create_string(self.0)?))
    }
}

/// `data, reference` or `nil, message`
fn pair(lua: &Lua, r: Res<(Vec<u8>, Vec<u8>)>) -> LuaResult<(LuaValue, LuaString)> {
    Ok(match r {
        Ok((a, b)) => (LuaBytes(a).into_lua(lua)?, bytes(lua, b)?),
        Err(e) => (LuaValue::Nil, bytes(lua, e)?),
    })
}

fn parameters(ds: &str, public: &[u8], kind: u8, addresses: Vec<String>) -> Res<Vec<u8>> {
    let addresses = addresses.iter().map(|a| a.as_bytes().to_vec().into()).collect();
    let conversation = Conversation { version: 1, kind, addresses };
    let conversation = conversation.tls_serialize_detached().map_err(err("extension"))?;
    let sender = ExternalSender::new(public.to_vec().into(), BasicCredential::new(ds.as_bytes().to_vec()).into());
    let ext: Extensions<GroupContext> = Extensions::from_vec(vec![
        Extension::ExternalSenders(vec![sender]),
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(EXT_CONVERSATION), ExtensionType::Unknown(EXT_CERTIFICATE)],
            &[],
            &[CredentialType::Basic],
        )),
        Extension::Unknown(EXT_CONVERSATION, UnknownExtension(conversation)),
    ])
    .map_err(err("extensions"))?;
    ext.tls_serialize_detached().map_err(err("extensions"))
}

#[mlua::lua_module]
fn xmpp_mls(lua: &Lua) -> LuaResult<LuaTable> {
    let m = lua.create_table()?;
    m.set("version", env!("CARGO_PKG_VERSION"))?;

    // generate_key() -> private, public (Ed25519)
    m.set("generate_key", lua.create_function(|lua, ()| {
        let (private, public) = OpenMlsRustCrypto::default()
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .map_err(|e| LuaError::runtime(format!("{e:?}")))?;
        Ok((bytes(lua, private)?, bytes(lua, public)?))
    })?)?;

    m.set("certificate", lua.create_function(|lua, data: LuaString| {
        match Certificate::verify(OpenMlsRustCrypto::default().crypto(), &data.as_bytes()) {
            Ok(c) => ret(lua, Ok(cert_table(lua, &c)?)),
            Err(e) => ret::<LuaValue>(lua, Err(e)),
        }
    })?)?;

    m.set("key_package", lua.create_function(|lua, data: LuaString| {
        match key_package(OpenMlsRustCrypto::default().crypto(), &data.as_bytes()) {
            Ok(k) => {
                let t = cert_table(lua, &k.cert)?;
                t.set("suite", suite_id(k.kp.ciphersuite()))?;
                t.set("not_after", k.kp.life_time().not_after())?;
                t.set("ref", bytes(lua, &k.reference)?)?;
                ret(lua, Ok(t))
            }
            Err(e) => ret::<LuaValue>(lua, Err(e)),
        }
    })?)?;

    // parameters(ds_jid, ds_public_key, "direct"|"group", { jid, ... }) -> encoded extension list
    m.set("parameters", lua.create_function(|lua, (ds, public, kind, addresses): (String, LuaString, String, Vec<String>)| {
        ret(lua, parameters(&ds, &public.as_bytes(), if kind == "group" { 2 } else { 1 }, addresses).map(LuaBytes))
    })?)?;

    // propose_first_add(group_id, key_package, private, public) -> Add proposal for epoch 0 of a group
    // that its creator hasn't shown to us yet. It has no reference: that comes with add_pending.
    m.set("propose_first_add", lua.create_function(|lua, (id, kp, private, public): (LuaString, LuaString, LuaString, LuaString)| {
        let r = (|| {
            let k = key_package(OpenMlsRustCrypto::default().crypto(), &kp.as_bytes())?;
            let signer = SignatureKeyPair::from_raw(k.kp.ciphersuite().signature_algorithm(), private.as_bytes().to_vec(), public.as_bytes().to_vec());
            ExternalProposal::new_add::<OpenMlsRustCrypto>(
                k.kp, GroupId::from_slice(&id.as_bytes()), GroupEpoch::from(0), &signer, SenderExtensionIndex::new(0),
            ).map_err(err("proposal"))?.tls_serialize_detached().map_err(err("proposal"))
        })();
        ret(lua, r.map(LuaBytes))
    })?)?;

    // sign(private, data) -> Ed25519 signature
    m.set("sign", lua.create_function(|lua, (private, data): (LuaString, LuaString)| {
        let r = OpenMlsRustCrypto::default().crypto().sign(SignatureScheme::ED25519, &data.as_bytes(), &private.as_bytes());
        ret(lua, r.map(LuaBytes).map_err(err("signature")))
    })?)?;

    // open(group_info, tree or nil) -> group
    m.set("open", lua.create_function(|lua, (gi, tree): (LuaString, Option<LuaString>)| {
        let tree = tree.map(|t| t.as_bytes().to_vec());
        ret(lua, Group::open(&gi.as_bytes(), tree.as_deref()))
    })?)?;

    // split_welcome(welcome, { ref, ... }) -> Welcome with only these entries
    m.set("split_welcome", lua.create_function(|lua, (data, refs): (LuaString, LuaTable)| {
        let refs = string_set(Some(refs))?;
        ret(lua, split_welcome(&data.as_bytes(), &refs).map(LuaBytes))
    })?)?;

    // handshake_group(data) -> ID of the group that a commit is for
    m.set("handshake_group", lua.create_function(|lua, data: LuaString| {
        let id = public_message(&data.as_bytes()).map(|m| ProtocolMessage::from(m).group_id().as_slice().to_vec());
        ret(lua, id.map(LuaBytes))
    })?)?;

    // private_message(data) -> { group_id, epoch } of an application message
    m.set("private_message", lua.create_function(|lua, data: LuaString| {
        match message(&data.as_bytes()) {
            Ok(MlsMessageBodyIn::PrivateMessage(m)) => {
                let m = ProtocolMessage::from(m);
                if m.content_type() != ContentType::Application {
                    return ret::<LuaValue>(lua, Err("not an application message".into()));
                }
                let t = lua.create_table()?;
                t.set("group_id", bytes(lua, m.group_id().as_slice())?)?;
                t.set("epoch", m.epoch().as_u64())?;
                ret(lua, Ok(t))
            }
            _ => ret::<LuaValue>(lua, Err("not a PrivateMessage".into())),
        }
    })?)?;

    m.set("sha256", lua.create_function(|lua, data: LuaString| {
        let h = OpenMlsRustCrypto::default().crypto().hash(HashType::Sha2_256, &data.as_bytes());
        bytes(lua, h.map_err(|e| LuaError::runtime(format!("{e:?}")))?.as_slice())
    })?)?;
    m.set("hex", lua.create_function(|_, data: LuaString| Ok(hex(&data.as_bytes())))?)?;
    Ok(m)
}
