import supabase from '../supabase.js';
import { webcrypto } from 'crypto';
const { subtle } = webcrypto;

async function importKey(jwk, usage) {
  return await subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-384' }, true, usage);
}

async function verifyCertificate(username) {
  // Fetch user and CA public key
  const userRes = await supabase.from('user_test').select('*').eq('username', username).single();
  const caRes = await supabase.from('user_test').select('*').eq('username', 'ca').single();
  if (!userRes.data || !userRes.data.certificate) throw new Error('User or certificate not found');
  if (!caRes.data || !caRes.data.publickey) throw new Error('CA public key not found');
  const caPubJwk = typeof caRes.data.publickey === 'string' ? JSON.parse(caRes.data.publickey) : caRes.data.publickey;
  const caPubKey = await importKey(caPubJwk, ['verify']);
  const certObj = typeof userRes.data.certificate === 'string' ? JSON.parse(userRes.data.certificate) : userRes.data.certificate;
  const signature = typeof certObj.signature === 'string' ? Buffer.from(certObj.signature, 'base64') : certObj.signature;
  const certString = JSON.stringify({ username: certObj.username, pub_key: certObj.pub_key });
  const valid = await subtle.verify({ name: 'ECDSA', hash: { name: 'SHA-384' } }, caPubKey, signature, Buffer.from(certString));
  console.log(`Certificate verification for ${username}:`, valid);
}

async function main() {
  await verifyCertificate('bob');
  await verifyCertificate('alice');
  await verifyCertificate('eve');
}

main().catch(console.error);
