import supabase from '../supabase.js';
import { webcrypto } from 'crypto';
const { subtle } = webcrypto;

async function importKey(jwk, usage) {
  return await subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-384' }, true, usage);
}

async function regenerateCertificates() {
  // Fetch CA private key
  const caRes = await supabase.from('user_test').select('*').eq('username', 'ca').single();
  if (!caRes.data || !caRes.data.privatekey) throw new Error('CA private key not found');
  const caPrivJwk = typeof caRes.data.privatekey === 'string' ? JSON.parse(caRes.data.privatekey) : caRes.data.privatekey;
  const caPrivKey = await importKey(caPrivJwk, ['sign']);

  // Fetch all users except CA
  const { data: users, error } = await supabase.from('user_test').select('*');
  if (error) throw error;
  for (const user of users) {
    if (user.username === 'ca') continue;
    const pubJwk = typeof user.publickey === 'string' ? JSON.parse(user.publickey) : user.publickey;
    const certObj = {
      username: user.username,
      pub_key: pubJwk
    };
    const certString = JSON.stringify(certObj);
    const signatureBuffer = await subtle.sign({ name: 'ECDSA', hash: { name: 'SHA-384' } }, caPrivKey, Buffer.from(certString));
    const signatureBase64 = Buffer.from(signatureBuffer).toString('base64');
    certObj.signature = signatureBase64;
    // Update certificate in DB
    await supabase.from('user_test').update({ certificate: JSON.stringify(certObj) }).eq('username', user.username);
    console.log(`Updated certificate for ${user.username}`);
  }
  console.log('All certificates regenerated and updated.');
}

regenerateCertificates().catch(console.error);
