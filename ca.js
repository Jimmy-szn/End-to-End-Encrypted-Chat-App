
const { generateECDSA, cryptoKeyToJSON, signWithECDSA } = require('./lib.js');
const fs = require('fs');
const bcrypt = require('bcrypt');


(async () => {
  const caKeyPair = await generateECDSA(); // Generate CA key pair
  const caPublicJwk = await cryptoKeyToJSON(caKeyPair.pub); // Export public key to JWK
  const caPrivateJwk = await cryptoKeyToJSON(caKeyPair.sec); // Export private key to JWK
  console.log('CA Public JWK:', caPublicJwk);
  console.log('CA Private JWK:', caPrivateJwk);
  fs.writeFileSync('ca-public.json', JSON.stringify(caPublicJwk, null, 2));
  fs.writeFileSync('ca-private.json', JSON.stringify(caPrivateJwk, null, 2));

  // Prompt for password or set a default
  const password = 'yourpassword'; // Change this to your desired password
  const SALT_ROUNDS = 10;
  const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

  // Create CA certificate object
  const caCert = {
    username: 'ca',
    email: 'ca@example.com',
    issuedAt: Date.now(),
    EGPublicKey: caPublicJwk,
    password: hashedPassword
  };
  // Stringify and sign the certificate with CA private key
  const certString = JSON.stringify(caCert);
  const signatureBuffer = await signWithECDSA(caKeyPair.sec, certString);
  caCert.signature = Buffer.from(signatureBuffer).toString('base64');
  // Save CA certificate
  fs.writeFileSync('ca-certificate.json', JSON.stringify(caCert, null, 2));
  console.log('CA Certificate:', caCert);
})();