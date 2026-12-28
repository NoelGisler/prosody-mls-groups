// The OpenPGP half of a test client for Mail Topics, driven by JSON lines on stdin. It uses
// OpenPGP.js, so that the signatures of the server, made with rPGP, are checked by another library.
// For tests only: keys live in memory, and letters are not padded.
import * as pgp from 'openpgp';
import { createHash, randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline';

const config = {
  v6Keys: true, aeadProtect: true, preferredAEADAlgorithm: pgp.enums.aead.ocb,
  preferredSymmetricAlgorithm: pgp.enums.symmetric.aes256, preferredHashAlgorithm: pgp.enums.hash.sha256,
};
const b64 = x => Buffer.from(x).toString('base64');
const bin = x => new Uint8Array(Buffer.from(x, 'base64'));
const sha = x => createHash('sha256').update(x).digest('base64');
const keys = new Map(); // name: private key
const certificate = x => pgp.readKey({ binaryKey: bin(x) });
const sessionKey = data => ({ data: new Uint8Array(data), algorithm: 'aes256', aeadAlgorithm: 'ocb' });

const signed = async (key, xml) => pgp.sign({ message: await pgp.createMessage({ binary: Buffer.from(xml) }), signingKeys: key, format: 'binary', config });
const verified = async (key, bytes) => {
  const r = await pgp.verify({ message: await pgp.readMessage({ binaryMessage: bytes }), verificationKeys: key, format: 'binary', config });
  if (r.signatures.length !== 1) throw Error('no signature');
  await r.signatures[0].verified;
  return Buffer.from(r.data).toString();
};
const wrap = async (sk, cert) => b64(await pgp.encryptSessionKey({ ...sessionKey(sk), encryptionKeys: await certificate(cert), format: 'binary', config }));
const seal = async (sk, bytes, signer) => b64(await pgp.encrypt({ message: await pgp.createMessage({ binary: bytes }), sessionKey: sessionKey(sk), signingKeys: signer, format: 'binary', config }));

const ops = {
  async key({ name, jid }) {
    const { privateKey } = await pgp.generateKey({ type: 'curve25519', userIDs: [{ name: `xmpp:${jid}` }], format: 'object', config });
    keys.set(name, privateKey);
    return { certificate: b64(privateKey.toPublic().write()), fingerprint: privateKey.getFingerprint() };
  },
  fingerprint: async ({ certificate: c }) => ({ fingerprint: (await certificate(c)).getFingerprint() }),
  // 'content' is signed separately and put in place of CONTENT in 'letter'
  async letter({ name, letter, content, to }) {
    const key = keys.get(name), sk = randomBytes(32);
    const inner = content ? `<content>${b64(await signed(key, content))}</content>` : '';
    const data = await seal(sk, Buffer.from(letter.replace('CONTENT', inner)), key);
    return { data, 'key-hash': sha(sk), keys: await Promise.all(to.map(c => c ? wrap(sk, c) : '')) };
  },
  async file({ data }) {
    const sk = randomBytes(32);
    return { data: await seal(sk, bin(data)), key: b64(sk) };
  },
  async open({ name, key, data, author, 'key-hash': hash }) {
    const message = await pgp.readMessage({ binaryMessage: Buffer.concat([bin(key), bin(data)]) });
    const [sk] = await pgp.decryptSessionKeys({ message, decryptionKeys: keys.get(name), config });
    if (sha(sk.data) !== hash) throw Error('key hash is wrong');
    const from = await certificate(author);
    const r = await pgp.decrypt({ message: await pgp.readMessage({ binaryMessage: bin(data) }), sessionKeys: sessionKey(sk.data), verificationKeys: from, format: 'binary', config });
    await r.signatures[0].verified;
    const letter = Buffer.from(r.data).toString();
    const inner = /<content>([^<]+)<\/content>/.exec(letter)?.[1];
    return { letter, content: inner && await verified(from, bin(inner)) };
  },
  async reseal({ name, key, to }) {
    const [sk] = await pgp.decryptSessionKeys({ message: await pgp.readMessage({ binaryMessage: bin(key) }), decryptionKeys: keys.get(name), config });
    return { key: await wrap(sk.data, to) };
  },
  async sign({ name, data }) {
    return { signature: b64(await pgp.sign({ message: await pgp.createMessage({ binary: bin(data) }), signingKeys: keys.get(name), detached: true, format: 'binary', config })) };
  },
  async verify({ certificate: c, data, signature }) {
    const r = await pgp.verify({ message: await pgp.createMessage({ binary: bin(data) }), signature: await pgp.readSignature({ binarySignature: bin(signature) }), verificationKeys: await certificate(c), config });
    await r.signatures[0].verified;
    return {};
  },
};

for await (const line of createInterface({ input: process.stdin })) {
  const q = JSON.parse(line);
  let r;
  try { r = await ops[q.op](q); } catch (e) { r = { error: String(e) }; }
  console.log(JSON.stringify(r));
}
