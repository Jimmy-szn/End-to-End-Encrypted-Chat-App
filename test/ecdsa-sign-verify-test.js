// Minimal ECDSA sign/verify test using your CA keys and certificate data
const { webcrypto } = require('crypto');
const subtle = webcrypto.subtle;

// CA private JWK
const caPrivateJwk = {
  d: 'eXnYrnkgrE67kWanJ4BkcVQ-Nt-1lrE2GBOWEJRrlN6YT1OucXyvvM6cHme80xYV',
  x: '1nbqwtb0f0e9lS7CGkNG-z_pBE1cGzWTZdH0AUVZVOOJ_u21MXd3UGW9Q7OApV2z',
  y: 'Qblgh-zAxg8TYMdqMV8scBwHCWjJNQE5nnbNPm9ClHIsOQboEwX38fqSok_dOOYv',
  crv: 'P-384',
  ext: true,
  kty: 'EC',
  key_ops: ['sign']
};

// CA public JWK
const caPublicJwk = {
  x: '1nbqwtb0f0e9lS7CGkNG-z_pBE1cGzWTZdH0AUVZVOOJ_u21MXd3UGW9Q7OApV2z',
  y: 'Qblgh-zAxg8TYMdqMV8scBwHCWjJNQE5nnbNPm9ClHIsOQboEwX38fqSok_dOOYv',
  crv: 'P-384',
  ext: true,
  kty: 'EC',
  key_ops: ['verify']
};

// Certificate data string
const certString = '{"username":"alice","email":"alice@gmail.com","EGPublicKey":{"key_ops":["verify"],"ext":true,"kty":"EC","x":"pNon0HMEvTinnXzOJcE3A6fBtu3FxmSpKWboXKBlpnA7EWC-dVdYCNmLtVHMyfT3","y":"B7SsYqAundF_JucxXzHxBCwRdssmCgcGfT-rk7ia4Zn-oTpiMW7_mn9Px_Msv9Zh","crv":"P-384"},"issuedAt":1763556333253}';

// Signature from your latest debug output
const signatureBase64 = 'MGYCMQCGbmmzIqQUyfKSc8JoI9jyAyi1X2qX2DJN3mzc4O624M4EIUF6YVBK6iOlHvhTg9ECMQDpB5wgX5HJ7Ju5uOfbJm/xCNCQGtE8ZxpEvymCpcNazFxN6DihbX5e4VBAaUhGl9o=';
const signature = Buffer.from(signatureBase64, 'base64');

async function main() {
  // Import keys
  const caPrivateKey = await subtle.importKey('jwk', caPrivateJwk, { name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign']);
  const caPublicKey = await subtle.importKey('jwk', caPublicJwk, { name: 'ECDSA', namedCurve: 'P-384' }, true, ['verify']);

  // Sign the certString
  const encoder = new TextEncoder();
  const data = encoder.encode(certString);
  const newSignature = await subtle.sign({ name: 'ECDSA', hash: { name: 'SHA-384' } }, caPrivateKey, data);
  console.log('New signature (base64):', Buffer.from(newSignature).toString('base64'));

  // Verify the provided signature
  const verified = await subtle.verify({ name: 'ECDSA', hash: { name: 'SHA-384' } }, caPublicKey, signature, data);
  console.log('Verification result for provided signature:', verified);
}

main().catch(console.error);
