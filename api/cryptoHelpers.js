async function getUserByUsername(username) {
  const { data, error } = await supabase
    .from('users')
    .select('id, username, certificate, publickey, email, privatekey')
    .eq('username', username)
    .single();
  if (error || !data) throw new Error('User not found: ' + username);
  return data;
}
const supabase = require('../supabase');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const { MessengerClient } = require('../messenger');

const JWT_SECRET = process.env.JWT_SECRET || 'your_jwt_secret';

async function getUserByEmail(email) {
  const { data, error } = await supabase
    .from('users')
    .select('id, username, certificate, publickey, email, privatekey')
    .eq('email', email)
    .single();
  if (error || !data) throw new Error('User not found: ' + email);
  return data;
}

async function getUserById(id) {
  const { data, error } = await supabase
    .from('users')
    .select('id, username, certificate, publickey, email, privatekey')
    .eq('id', id)
    .single();
  if (error || !data) throw new Error('User not found: ' + id);
  return data;
}

async function importKey(jwk, usage) {
  return await require('node:crypto').webcrypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDH', namedCurve: 'P-384' },
    true,
    usage
  );
}

async function getCAPublicKey() {
  const caPublicPath = path.join(__dirname, '../ca-public.json');
  const caPublicJson = fs.readFileSync(caPublicPath, 'utf8');
  const caJwk = JSON.parse(caPublicJson);
  return await require('node:crypto').webcrypto.subtle.importKey(
    'jwk',
    caJwk,
    { name: 'ECDSA', namedCurve: 'P-384' },
    true,
    ['verify']
  );
}

async function setupMessengerClient(sender, recipient) {
  const caPublicKey = await getCAPublicKey();
  const messenger = new MessengerClient(caPublicKey, null);
  // Import sender keys
  const senderPrivateKeyJwk = typeof sender.privatekey === 'string' ? JSON.parse(sender.privatekey) : sender.privatekey;
  const senderPublicKeyJwk = typeof sender.publickey === 'string' ? JSON.parse(sender.publickey) : sender.publickey;
  const senderPrivateKey = await importKey(senderPrivateKeyJwk, ['deriveKey', 'deriveBits']);
  const senderPublicKey = await importKey(senderPublicKeyJwk, []);
  messenger.EGKeyPair = { sec: senderPrivateKey, pub: senderPublicKey };
  messenger.govECDHKey = senderPrivateKey;
  // Import recipient cert
  const recipientCert = typeof recipient.certificate === 'string' ? JSON.parse(recipient.certificate) : recipient.certificate;
  let recipientSignature = recipientCert.signature || null;
  if (typeof recipientSignature === 'string') {
    try {
      recipientSignature = Buffer.from(recipientSignature, 'base64');
    } catch {
      recipientSignature = Buffer.from(recipientSignature, 'utf8');
    }
  }
  await messenger.receiveCertificate(recipientCert, recipientSignature);
  return messenger;
}

function verifyJWT(authHeader) {
  if (!authHeader) throw new Error('No token provided');
  const token = authHeader.split(' ')[1];
  return jwt.verify(token, JWT_SECRET);
}

module.exports = {
  getUserByEmail,
  getUserById,
  getUserByUsername,
  importKey,
  getCAPublicKey,
  setupMessengerClient,
  verifyJWT
};
