// Helper to canonicalize object keys (recursively, for nested objects)
function canonicalizeKeys(obj) {
  if (Array.isArray(obj)) return obj.map(canonicalizeKeys);
  if (obj && typeof obj === 'object') {
    const sorted = {};
    Object.keys(obj).sort().forEach(k => {
      sorted[k] = canonicalizeKeys(obj[k]);
    });
    return sorted;
  }
  return obj;
}
const supabase = require('../supabase');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');

const JWT_SECRET = process.env.JWT_SECRET || 'your_jwt_secret';
const SALT_ROUNDS = 10;


module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }
  const { action, email, password, username } = req.body;
  if (action === 'signup') {
    if (!username || !email || !password) {
      return res.status(400).json({ error: 'Missing username, email, or password' });
    }
    const { data: existing, error: findError } = await supabase
      .from('users')
      .select('id')
      .eq('email', email)
      .single();
    if (findError && findError.code !== 'PGRST116') return res.status(500).json({ error: findError });
    if (existing) return res.status(400).json({ error: 'User already exists' });
    const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

    // --- Begin: Generate EC key pair and certificate ---
    const crypto = require('crypto').webcrypto;
    const jwkToPem = require('jwk-to-pem');
    const { createSign } = require('crypto');
    // Generate EC key pair (P-384) for ECDSA signing
    // Generate ECDH key pair (P-384) for secure messaging
const keyPair = await crypto.subtle.generateKey(
  { name: 'ECDH', namedCurve: 'P-384' },
  true,
  ['deriveKey', 'deriveBits']
);
const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
    // Always load CA private key from ca-private.json
    const fs = require('fs');
    let caPrivateKeyJwk = null;
    try {
      const caPrivatePath = require('path').join(__dirname, '../ca-private.json');
      const caPrivateJson = fs.readFileSync(caPrivatePath, 'utf8');
      caPrivateKeyJwk = JSON.parse(caPrivateJson);
      if (!caPrivateKeyJwk) throw new Error('CA private key not found in ca-private.json');
    } catch (err) {
      console.error('Failed to load CA private key from ca-private.json:', err);
      return res.status(500).json({ error: 'CA private key file load failed', details: err.message });
    }
    // fs already required above
    // Create certificate data with EGPublicKey for consistency
    const canonicalEG = canonicalizeKeys(publicKeyJwk);
    const certData = { username, email, issuedAt: Date.now(), EGPublicKey: canonicalEG };
    const canonicalCertData = canonicalizeKeys(certData);
    const certString = JSON.stringify(canonicalCertData);
    // Debug output for signing
    console.log('--- Certificate Signing Debug ---');
    console.log('Certificate data for signing:', certData);
    console.log('Stringified certificate data:', certString);
   // Convert CA private JWK to CryptoKey for WebCrypto signing
const caPrivateKey = await crypto.subtle.importKey(
  'jwk',
  caPrivateKeyJwk,
  { name: 'ECDSA', namedCurve: 'P-384' },
  true,
  ['sign']
);

// Sign using WebCrypto (produces raw signature compatible with verifyWithECDSA)
const signatureBuffer = await crypto.subtle.sign(
  { name: 'ECDSA', hash: 'SHA-384' },
  caPrivateKey,
  Buffer.from(certString)
);
const signature = Buffer.from(signatureBuffer).toString('base64');
    console.log('CA private key JWK:', caPrivateKeyJwk);
    console.log('----------------------------------');
    // Save certString and signature to file for testing
    try {
      fs.writeFileSync(
        require('path').join(__dirname, '../test/last-cert-sign-debug.json'),
        JSON.stringify({ certString, signature }, null, 2)
      );
    } catch (e) {
      console.error('Failed to write cert debug file:', e);
    }
    const certificate = { ...certData, signature };
    // --- End: Generate EC key pair and certificate ---

    // Store user with certificate and keys
    const { data, error } = await supabase
      .from('users')
      .insert([{ email, password: hashedPassword, username, certificate, publickey: publicKeyJwk, privatekey: privateKeyJwk }])
      .select();
    if (error) return res.status(400).json({ error });
    const user = data && data[0];
    if (!user) return res.status(500).json({ error: 'User creation failed' });
    const token = jwt.sign({ id: user.id, email: user.email, username: user.username }, JWT_SECRET, { expiresIn: '1h' });
    return res.status(200).json({ user, token, certificate });
  }
  if (action === 'signin') {
    const { data, error } = await supabase
      .from('users')
      .select('id, email, password, username')
      .eq('email', email)
      .single();
    if (error || !data) return res.status(401).json({ error: 'Invalid credentials' });
    const valid = await bcrypt.compare(password, data.password);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });
    const token = jwt.sign({ id: data.id, email: data.email, username: data.username }, JWT_SECRET, { expiresIn: '1h' });
    const { password: _, ...userWithoutPassword } = data;
    return res.status(200).json({ user: userWithoutPassword, token });
  }
  res.status(400).json({ error: 'Invalid action' });
};
