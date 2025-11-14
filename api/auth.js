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
    // Generate EC key pair (P-384)
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-384' },
      true,
      ['deriveKey', 'deriveBits']
    );
    const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
    const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
    // Create certificate data
    const certData = { username, email, publicKey: publicKeyJwk, issuedAt: Date.now() };
    const certString = JSON.stringify(certData);
    // Convert JWK to PEM for signing
    const pemKey = jwkToPem(privateKeyJwk, { private: true });
    const sign = createSign('SHA384');
    sign.update(certString);
    sign.end();
    const signature = sign.sign(pemKey, 'base64');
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
