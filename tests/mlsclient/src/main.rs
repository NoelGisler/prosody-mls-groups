//! The MLS half of a test client, driven by JSON lines on stdin.
//! For tests only: keys live in memory and nothing is checked that a real
//! client MUST check.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::Signer;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, Write};

const CS: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const CONV: u16 = 0xF5A0;
const CERT: u16 = 0xF5A1;
type E = String;
fn e<T: std::fmt::Debug>(x: T) -> E { format!("{x:?}") }

struct Dev { p: OpenMlsRustCrypto, s: SignatureKeyPair, c: CredentialWithKey, cert: Vec<u8>, groups: HashMap<String, MlsGroup> }

fn caps() -> Capabilities {
    Capabilities::new(None, Some(&[CS]), Some(&[ExtensionType::Unknown(CERT), ExtensionType::Unknown(CONV)]), None, Some(&[CredentialType::Basic]))
}
fn put(o: &mut Vec<u8>, d: &[u8]) { VLBytes::new(d.to_vec()).tls_serialize(o).unwrap(); }
fn cfg() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder().wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY).max_past_epochs(5).build()
}
fn out(m: &MlsMessageOut) -> Value { json!(B64.encode(m.tls_serialize_detached().unwrap())) }

impl Dev {
    fn ext(&self) -> Extensions<LeafNode> { Extensions::single(Extension::Unknown(CERT, UnknownExtension(self.cert.clone()))).unwrap() }
    fn params(&self) -> LeafNodeParameters { LeafNodeParameters::builder().with_capabilities(caps()).with_extensions(self.ext()).build() }
}

struct App { ids: HashMap<String, SignatureKeyPair>, devs: HashMap<String, Dev> }

impl App {
    fn run(&mut self, q: &Value) -> Result<Value, E> {
        let s = |k: &str| q[k].as_str().unwrap_or("").to_string();
        let b = |k: &str| B64.decode(q[k].as_str().unwrap_or("")).map_err(e);
        let list = |k: &str| -> Vec<Vec<u8>> { q[k].as_array().map(|a| a.iter().map(|x| B64.decode(x.as_str().unwrap()).unwrap()).collect()).unwrap_or_default() };
        let msg = |d: Vec<u8>| MlsMessageIn::tls_deserialize_exact(d).map_err(e);
        let op = s("op");
        if op == "identity" {
            let k = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(e)?;
            let r = json!({ "public": B64.encode(k.public()) });
            self.ids.insert(s("name"), k);
            return Ok(r);
        }
        if op == "device" {
            let p = OpenMlsRustCrypto::default();
            let k = SignatureKeyPair::new(CS.signature_algorithm()).map_err(e)?;
            k.store(p.storage()).map_err(e)?;
            let c = CredentialWithKey { credential: BasicCredential::new(s("account").into_bytes()).into(), signature_key: k.to_public_vec().into() };
            let r = json!({ "key": B64.encode(k.public()) });
            self.devs.insert(s("name"), Dev { p, s: k, c, cert: vec![], groups: HashMap::new() });
            return Ok(r);
        }
        let d = self.devs.get_mut(&s("name")).ok_or("no device")?;
        let conv = s("conv");
        match op.as_str() {
            "certify" => {
                let id = &self.ids[&s("identity")];
                let mut t = vec![1u8];
                put(&mut t, s("account").as_bytes());
                let hex = s("device");
                t.extend((0..16).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()));
                t.extend(0x0807u16.to_be_bytes());
                put(&mut t, d.s.public());
                t.extend(id.public());
                t.extend(1_700_000_000u64.to_be_bytes());
                let mut m = b"XMPP-MLS DeviceCertificate v1\0".to_vec();
                m.extend(&t);
                t.extend(id.sign(&m).map_err(e)?);
                d.cert = t;
                Ok(json!({ "certificate": B64.encode(&d.cert) }))
            }
            "key_packages" => {
                let mut v = vec![];
                for _ in 0..q["n"].as_u64().unwrap() {
                    let k = KeyPackage::builder().leaf_node_capabilities(caps()).leaf_node_extensions(d.ext()).build(CS, &d.p, &d.s, d.c.clone()).map_err(e)?;
                    v.push(out(&MlsMessageOut::from(k.key_package().clone())));
                }
                Ok(json!({ "list": v }))
            }
            "create" => {
                let x = Extensions::<GroupContext>::tls_deserialize_exact(b("extensions")?).map_err(e)?;
                let g = MlsGroup::builder().ciphersuite(CS).with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY).max_past_epochs(5)
                    .with_capabilities(caps()).with_leaf_node_extensions(d.ext()).map_err(e)?.with_group_context_extensions(x)
                    .with_group_id(GroupId::from_slice(&b("group_id")?)).build(&d.p, &d.s, d.c.clone()).map_err(e)?;
                let gi = g.export_group_info(d.p.crypto(), &d.s, true).map_err(e)?;
                d.groups.insert(conv, g);
                Ok(json!({ "group_info": out(&gi) }))
            }
            "join" => {
                let MlsMessageBodyIn::Welcome(w) = msg(b("welcome")?)?.extract() else { return Err("no welcome".into()) };
                let t = RatchetTreeIn::tls_deserialize_exact(b("tree")?).map_err(e)?;
                let g = StagedWelcome::new_from_welcome(&d.p, &cfg(), w, Some(t)).map_err(e)?.into_group(&d.p).map_err(e)?;
                let ep = g.epoch().as_u64();
                d.groups.insert(conv, g);
                Ok(json!({ "epoch": ep }))
            }
            "external" => {
                let MlsMessageBodyIn::GroupInfo(gi) = msg(b("group_info")?)?.extract() else { return Err("no group info".into()) };
                let t = RatchetTreeIn::tls_deserialize_exact(b("tree")?).map_err(e)?;
                d.groups.remove(&conv).map(|mut g| g.delete(d.p.storage()));
                let mut bld = MlsGroup::external_commit_builder().with_ratchet_tree(t).with_config(cfg())
                    .build_group(&d.p, gi, d.c.clone()).map_err(e)?.leaf_node_parameters(d.params()).load_psks(d.p.storage()).map_err(e)?;
                bld = bld.create_group_info(true).use_ratchet_tree_extension(false);
                let (g, bun) = bld.build(d.p.rand(), d.p.crypto(), &d.s, |_| true).map_err(e)?.finalize(&d.p).map_err(e)?;
                let (cm, _, gi) = bun.into_messages();
                d.groups.insert(conv, g);
                Ok(json!({ "handshake": out(&cm), "group_info": gi.map(|g| out(&g)) }))
            }
            // with the signature key of the device, as for letters
            "sign_identity" => Ok(json!({ "signature": B64.encode(self.ids[&s("identity")].sign(&b("data")?).map_err(e)?) })),
            "sign" => Ok(json!({ "signature": B64.encode(d.s.sign(&b("data")?).map_err(e)?) })),
            "forget" => { d.groups.remove(&conv).map(|mut g| g.delete(d.p.storage())); Ok(json!({})) }
            "epoch" => {
                let g = d.groups.get(&conv);
                Ok(json!({ "epoch": g.map(|g| g.epoch().as_u64()), "group_id": g.map(|g| B64.encode(g.group_id().as_slice())), "pending": g.map(|g| g.pending_proposals().count()) }))
            }
            _ => {
                let g = d.groups.get_mut(&conv).ok_or("no group")?;
                match op.as_str() {
                    "proposals" => {
                        for x in list("list") {
                            let pm = g.process_message(&d.p, msg(x)?.try_into_protocol_message().map_err(e)?).map_err(e)?;
                            if let ProcessedMessageContent::ProposalMessage(p) = pm.into_content() {
                                // the DS repeats proposals in the result and in the message about a commit
                                if g.pending_proposals().any(|q| q.proposal_reference_ref() == p.proposal_reference_ref()) { continue; }
                                g.store_pending_proposal(d.p.storage(), *p).map_err(e)?; } else { return Err("not a proposal".into()) }
                        }
                        Ok(json!({ "pending": g.pending_proposals().count() }))
                    }
                    "commit" => {
                        let mut bl = g.commit_builder();
                        // misbehaviour for the tests
                        if let Some(i) = q["rogue_remove"].as_u64() { bl = bl.propose_removals([LeafNodeIndex::new(i as u32)]); }
                        if q["skip_pending"] == true { bl = bl.consume_proposal_store(false); }
                        let bun = bl.force_self_update(true).load_psks(d.p.storage()).map_err(e)?.create_group_info(true).use_ratchet_tree_extension(false)
                            .build(d.p.rand(), d.p.crypto(), &d.s, |_| true).map_err(e)?.stage_commit(&d.p).map_err(e)?;
                        let (cm, w, gi) = bun.into_messages();
                        // the exporter of the epoch that begins if the commit is accepted
                        let secret = match q["label"].as_str() {
                            Some(l) => Some(B64.encode(g.pending_commit().ok_or("no pending commit")?.export_secret(d.p.crypto(), l, &[], 32).map_err(e)?)),
                            None => None,
                        };
                        Ok(json!({ "handshake": out(&cm), "welcome": w.map(|w| out(&w)), "group_info": gi.map(|g| out(&g)), "secret": secret }))
                    }
                    "merge" => { g.merge_pending_commit(&d.p).map_err(e)?; Ok(json!({ "epoch": g.epoch().as_u64() })) }
                    "clear" => { g.clear_pending_commit(d.p.storage()).map_err(e)?; Ok(json!({})) }
                    "abandon" => { g.clear_pending_commit(d.p.storage()).map_err(e)?; g.clear_pending_proposals(d.p.storage()).map_err(e)?; Ok(json!({})) }
                    "process" => {
                        let pm = g.process_message(&d.p, msg(b("handshake")?)?.try_into_protocol_message().map_err(e)?).map_err(e)?;
                        if let ProcessedMessageContent::StagedCommitMessage(c) = pm.into_content() { g.merge_staged_commit(&d.p, *c).map_err(e)?; } else { return Err("not a commit".into()) }
                        Ok(json!({ "epoch": g.epoch().as_u64(), "active": g.is_active() }))
                    }
                    "encrypt" => {
                        g.set_aad(b("aad")?);
                        let m = g.create_message(&d.p, &d.s, s("text").as_bytes()).map_err(e)?;
                        Ok(json!({ "data": out(&m) }))
                    }
                    "decrypt" => {
                        let pm = g.process_message(&d.p, msg(b("data")?)?.try_into_protocol_message().map_err(e)?).map_err(e)?;
                        let aad = B64.encode(pm.aad());
                        if let ProcessedMessageContent::ApplicationMessage(m) = pm.into_content() { Ok(json!({ "text": String::from_utf8(m.into_bytes()).unwrap(), "aad": aad })) } else { Err("not a message".into()) }
                    }
                    "export" => Ok(json!({ "secret": B64.encode(g.export_secret(d.p.crypto(), &s("label"), &b("context")?, q["length"].as_u64().unwrap() as usize).map_err(e)?), "epoch": g.epoch().as_u64() })),
                    "members" => Ok(json!({ "list": g.members().map(|m| json!([m.index.u32(), String::from_utf8_lossy(m.credential.serialized_content()), B64.encode(&m.signature_key)])).collect::<Vec<_>>() })),
                    _ => Err(format!("unknown op {op}")),
                }
            }
        }
    }
}

fn main() {
    let mut app = App { ids: HashMap::new(), devs: HashMap::new() };
    let mut o = std::io::stdout();
    for line in std::io::stdin().lock().lines() {
        let q: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let r = match app.run(&q) { Ok(v) => v, Err(x) => json!({ "error": x }) };
        writeln!(o, "{r}").unwrap();
        o.flush().unwrap();
    }
}
