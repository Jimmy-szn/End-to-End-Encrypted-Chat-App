

const express = require('express');
const router = express.Router();

router.get('/', async (req, res) => {
  try {
    const crypto = require('crypto').webcrypto;
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-384' },
      true,
      ['deriveKey', 'deriveBits']
    );
    const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
    const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
    res.status(200).json({ publicKey: publicKeyJwk, privateKey: privateKeyJwk });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;