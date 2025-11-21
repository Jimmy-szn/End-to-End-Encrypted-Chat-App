// /api/send.js
import supabase from '../supabase.js';
import jwt from 'jsonwebtoken';
const JWT_SECRET = process.env.JWT_SECRET || 'supersecretkey';

function getToken(req) {
  const authHeader = req.headers['authorization'] || req.headers['Authorization'];
  if (!authHeader) return null;
  const parts = authHeader.split(' ');
  return parts.length === 2 ? parts[1] : null;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });
  const token = getToken(req);
  if (!token) return res.status(401).json({ error: 'Missing token' });
  let user;
  try {
    user = jwt.verify(token, JWT_SECRET);
  } catch {
    return res.status(403).json({ error: 'Invalid token' });
  }
  const { sender, receiver, content } = req.body;
  if (!sender || !receiver || !content) {
    return res.status(400).json({ error: 'Missing sender, receiver, or content' });
  }
  if (user.username !== sender) {
    return res.status(403).json({ error: 'Sender does not match authenticated user' });
  }
  try {
    const { subtle } = (await import('crypto')).webcrypto;
    const lib = await import('../lib.js');
    function parseKey(key) {
      if (typeof key === 'string') {
        try { return JSON.parse(key); } catch { return key; }
      }
      return key;
    }
    const senderRes = await supabase.from('user_test').select('*').eq('username', sender).single();
    const receiverRes = await supabase.from('user_test').select('*').eq('username', receiver).single();
    if (senderRes.error || receiverRes.error || !senderRes.data || !receiverRes.data) {
      return res.status(404).json({ error: 'Sender or receiver not found' });
    }
    const senderPubJwk = parseKey(senderRes.data.publickey);
    const senderSecJwk = parseKey(senderRes.data.privatekey);
    const receiverPubJwk = parseKey(receiverRes.data.publickey);
    const senderPub = await subtle.importKey('jwk', senderPubJwk, { name: 'ECDH', namedCurve: 'P-384' }, true, []);
    const senderSec = await subtle.importKey('jwk', senderSecJwk, { name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveKey', 'deriveBits']);
    const receiverPub = await subtle.importKey('jwk', receiverPubJwk, { name: 'ECDH', namedCurve: 'P-384' }, true, []);
    // Certificate verification
    const caRes = await supabase.from('user_test').select('*').eq('username', 'ca').single();
    if (!caRes.data || !caRes.data.publickey) {
      return res.status(500).json({ error: 'CA public key not found in DB' });
    }
    const caPubJwk = typeof caRes.data.publickey === 'string' ? JSON.parse(caRes.data.publickey) : caRes.data.publickey;
    const caPubKey = await subtle.importKey('jwk', caPubJwk, { name: 'ECDSA', namedCurve: 'P-384' }, true, ['verify']);
    const receiverCertRaw = receiverRes.data.certificate;
    const receiverCert = typeof receiverCertRaw === 'string' ? JSON.parse(receiverCertRaw) : receiverCertRaw;
    let signature = receiverCert.signature;
    if (typeof signature === 'string') {
      signature = Buffer.from(signature, 'base64');
    } else if (signature instanceof Uint8Array) {
      signature = Buffer.from(signature);
    }
    let certString = receiverCert.username && receiverCert.pub_key ? JSON.stringify({ username: receiverCert.username, pub_key: receiverCert.pub_key }) : '';
    if (typeof certString !== 'string') {
      certString = String(certString);
    }
    const valid = await subtle.verify({ name: 'ECDSA', hash: { name: 'SHA-384' } }, caPubKey, signature, Buffer.from(certString));
    if (!valid) {
      console.error('Certificate verification failed: invalid signature');
      return res.status(400).json({ error: 'Certificate verification failed', details: 'invalid signature' });
    }
    // Encrypt message using lib.js primitives
    const fresh_pair = await lib.generateEG();
    const shared_secret = await lib.computeDH(fresh_pair.sec, receiverPub);
    const [root_key, chain_key] = await lib.HKDF(shared_secret, shared_secret, "ratchet-salt");
    const mk = await lib.HMACtoAESKey(chain_key, "mk-str");
    const receiver_iv = lib.genRandomSalt();
    const header = {
      sender: sender,
      receiver: receiver,
      sender_ephemeral_pub: await lib.cryptoKeyToJSON(fresh_pair.pub),
      receiver_pub: await lib.cryptoKeyToJSON(receiverPub),
      iv: Buffer.from(receiver_iv).toString('base64')
    };
    const ciphertext = await lib.encryptWithGCM(mk, content, receiver_iv, JSON.stringify(header));
    const result = await supabase.from('message_test').insert({ sender, receiver, content: JSON.stringify({ header, ciphertext: Buffer.from(ciphertext).toString('base64') }) });
    if (result.error) {
      return res.status(500).json({ error: result.error.message });
    }
    return res.status(200).json({ success: true, message: 'Encrypted message sent', data: result.data });
  } catch (err) {
    console.error('Encryption/store error:', err);
    return res.status(500).json({ error: 'Failed to encrypt/store message', details: err.toString() });
  }
}
