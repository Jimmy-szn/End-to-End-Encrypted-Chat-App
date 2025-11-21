import supabase from '../supabase.js';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

const JWT_SECRET = process.env.JWT_SECRET || 'supersecretkey';

function getToken(req) {
  const authHeader = req.headers['authorization'] || req.headers['Authorization'];
  if (!authHeader) return null;
  const parts = authHeader.split(' ');
  return parts.length === 2 ? parts[1] : null;
}

export default async function handler(req, res) {
  const { method, url } = req;

  // /api/login
  if (method === 'POST' && url.endsWith('/login')) {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Missing username or password' });
    }
    const userRes = await supabase.from('user_test').select('*').eq('username', username).single();
    if (userRes.error || !userRes.data) {
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    const passwordHash = userRes.data.password;
    const validPassword = await bcrypt.compare(password, passwordHash);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    const token = jwt.sign({ username: userRes.data.username, email: userRes.data.email }, JWT_SECRET, { expiresIn: '2h' });
    return res.status(200).json({ token });
  }

  // /api/send
  if (method === 'POST' && url.endsWith('/send')) {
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

    // Fetch sender and receiver from user_test
    const senderRes = await supabase.from('user_test').select('*').eq('username', sender).single();
    const receiverRes = await supabase.from('user_test').select('*').eq('username', receiver).single();
    if (senderRes.error || receiverRes.error || !senderRes.data || !receiverRes.data) {
      return res.status(404).json({ error: 'Sender or receiver not found' });
    }

    // Encrypt message on backend and store
    try {
      const { subtle } = (await import('crypto')).webcrypto;
      const lib = await import('../lib.js');
      // Key import
      function parseKey(key) {
        if (typeof key === 'string') {
          try { return JSON.parse(key); } catch { return key; }
        }
        return key;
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
      // 1. Generate fresh EG key pair for sender
      const fresh_pair = await lib.generateEG();
      // 2. Perform ECDH (ephemeral sender private, receiver public)
      const shared_secret = await lib.computeDH(fresh_pair.sec, receiverPub);
      // 3. DH ratchet (use same shared secret)
      const [root_key, chain_key] = await lib.HKDF(shared_secret, shared_secret, "ratchet-salt");
      // 4. Derive message key
      const mk = await lib.HMACtoAESKey(chain_key, "mk-str");
      // 5. Generate IV
      const receiver_iv = lib.genRandomSalt();
      // 6. Encrypt message
      const header = {
        sender: sender,
        receiver: receiver,
        sender_ephemeral_pub: await lib.cryptoKeyToJSON(fresh_pair.pub),
        receiver_pub: await lib.cryptoKeyToJSON(receiverPub),
        iv: Buffer.from(receiver_iv).toString('base64')
      };
      const ciphertext = await lib.encryptWithGCM(mk, content, receiver_iv, JSON.stringify(header));
      // Store encrypted message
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

  // /api/receive/:username
  if (method === 'GET' && url.includes('/receive/')) {
    const token = getToken(req);
    if (!token) return res.status(401).json({ error: 'Missing token' });
    let user;
    try {
      user = jwt.verify(token, JWT_SECRET);
    } catch {
      return res.status(403).json({ error: 'Invalid token' });
    }
    const username = url.split('/receive/')[1];
    if (user.username !== username) {
      return res.status(403).json({ error: 'You are not authorized to view these messages' });
    }
    const result = await supabase.from('message_test').select('*').eq('receiver', username);
    if (result.error) {
      return res.status(500).json({ error: result.error.message });
    }
    // Decrypt messages
    try {
      const lib = await import('../lib.js');
      const { subtle } = (await import('crypto')).webcrypto;
      // Fetch receiver's private key
      const receiverRes = await supabase.from('user_test').select('*').eq('username', username).single();
      if (!receiverRes.data || !receiverRes.data.privatekey) {
        return res.status(404).json({ error: 'Receiver private key not found' });
      }
      const receiverSecJwk = typeof receiverRes.data.privatekey === 'string' ? JSON.parse(receiverRes.data.privatekey) : receiverRes.data.privatekey;
      const receiverSec = await subtle.importKey('jwk', receiverSecJwk, { name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveKey', 'deriveBits']);
      // Decrypt each message
      const decryptedMessages = await Promise.all(result.data.map(async msg => {
        try {
          const { header, ciphertext } = typeof msg.content === 'string' ? JSON.parse(msg.content) : msg.content;
          // Import sender's ephemeral public key
          const senderEphemeralPubJwk = header.sender_ephemeral_pub;
          const senderEphemeralPub = await subtle.importKey('jwk', senderEphemeralPubJwk, { name: 'ECDH', namedCurve: 'P-384' }, true, []);
          // Derive shared secret (receiver private, sender ephemeral public)
          const shared_secret = await lib.computeDH(receiverSec, senderEphemeralPub);
          // DH ratchet (use same shared secret)
          const [root_key, chain_key] = await lib.HKDF(shared_secret, shared_secret, "ratchet-salt");
          // Derive message key
          const mk = await lib.HMACtoAESKey(chain_key, "mk-str");
          // Decode IV
          const iv = Buffer.from(header.iv, 'base64');
          // Decode ciphertext
          const ciphertextBuf = Buffer.from(ciphertext, 'base64');
          // Decrypt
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

  // /api/users
  if (method === 'GET' && url.endsWith('/users')) {
    const result = await supabase.from('user_test').select('username, email');
    if (result.error) {
      return res.status(500).json({ error: result.error.message });
    }
    return res.status(200).json({ users: result.data });
  }

  // Default: Not found
  return res.status(404).json({ error: 'Not found' });
}
