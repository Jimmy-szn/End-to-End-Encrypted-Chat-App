// /api/receive.js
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
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });
  const token = getToken(req);
  if (!token) return res.status(401).json({ error: 'Missing token' });
  let user;
  try {
    user = jwt.verify(token, JWT_SECRET);
  } catch {
    return res.status(403).json({ error: 'Invalid token' });
  }
  const username = req.query.username || (req.url.split('/receive/')[1] || '').split('?')[0];
  if (user.username !== username) {
    return res.status(403).json({ error: 'You are not authorized to view these messages' });
  }
  const result = await supabase.from('message_test').select('*').eq('receiver', username);
  if (result.error) {
    return res.status(500).json({ error: result.error.message });
  }
  try {
    const lib = await import('../lib.js');
    const { subtle } = (await import('crypto')).webcrypto;
    const receiverRes = await supabase.from('user_test').select('*').eq('username', username).single();
    if (!receiverRes.data || !receiverRes.data.privatekey) {
      return res.status(404).json({ error: 'Receiver private key not found' });
    }
    const receiverSecJwk = typeof receiverRes.data.privatekey === 'string' ? JSON.parse(receiverRes.data.privatekey) : receiverRes.data.privatekey;
    const receiverSec = await subtle.importKey('jwk', receiverSecJwk, { name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveKey', 'deriveBits']);
    const decryptedMessages = await Promise.all(result.data.map(async msg => {
      try {
        const { header, ciphertext } = typeof msg.content === 'string' ? JSON.parse(msg.content) : msg.content;
        const senderEphemeralPubJwk = header.sender_ephemeral_pub;
        const senderEphemeralPub = await subtle.importKey('jwk', senderEphemeralPubJwk, { name: 'ECDH', namedCurve: 'P-384' }, true, []);
        const shared_secret = await lib.computeDH(receiverSec, senderEphemeralPub);
        const [root_key, chain_key] = await lib.HKDF(shared_secret, shared_secret, "ratchet-salt");
        const mk = await lib.HMACtoAESKey(chain_key, "mk-str");
        const iv = Buffer.from(header.iv, 'base64');
        const ciphertextBuf = Buffer.from(ciphertext, 'base64');
        const plaintextBuf = await lib.decryptWithGCM(mk, ciphertextBuf, iv, JSON.stringify(header));
        const plaintext = lib.byteArrayToString(plaintextBuf);
        return { ...msg, decrypted: plaintext };
      } catch (err) {
        return { ...msg, decrypted: null, error: err.toString() };
      }
    }));
    return res.status(200).json({ messages: decryptedMessages });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to decrypt messages', details: err.toString() });
  }
}
