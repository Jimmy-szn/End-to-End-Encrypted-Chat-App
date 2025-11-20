// Script to check if CA public and private keys match
const { webcrypto } = require('crypto');
const fs = require('fs');

// Load CA public and private JWKs from files (update paths if needed)
const caPublicJwk = JSON.parse(fs.readFileSync('ca-public.json', 'utf-8'));
const caPrivateJwk = JSON.parse(fs.readFileSync('ca-private.json', 'utf-8'));

const testMessage = Buffer.from('test message', 'utf-8');

(async () => {
  try {
    const caPublicKey = await webcrypto.subtle.importKey(
      'jwk',
      caPublicJwk,
      { name: 'ECDSA', namedCurve: 'P-384' },
      true,
      ['verify']
    );
    const caPrivateKey = await webcrypto.subtle.importKey(
      'jwk',
      caPrivateJwk,
      { name: 'ECDSA', namedCurve: 'P-384' },
      true,
      ['sign']
    );
    // Sign the message
    const signature = await webcrypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-384' },
      caPrivateKey,
      testMessage
    );
    // Verify the signature
    const verified = await webcrypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-384' },
      caPublicKey,
      signature,
      testMessage
    );
    console.log('CA key pair match:', verified); // Should print true if they match
  } catch (err) {
    console.error('Error checking CA key pair:', err);
  }
})();
