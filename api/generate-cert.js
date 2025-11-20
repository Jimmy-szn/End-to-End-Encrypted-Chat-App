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
const express = require('express');
const router = express.Router();

router.post('/', async (req, res) => {
	try {
		const { publicKey, username, email } = req.body;
		if (!publicKey || !username || !email) {
			return res.status(400).json({ error: 'Missing required fields' });
		}
		// Always load CA private key from ca-private.json
		const fs = require('fs');
		let caPrivateKeyJwk = null;
		try {
			const caPrivatePath = require('path').join(__dirname, '../ca-private.json');
			const caPrivateJson = fs.readFileSync(caPrivatePath, 'utf8');
			caPrivateKeyJwk = JSON.parse(caPrivateJson);
			if (!caPrivateKeyJwk) throw new Error('CA private key not found in ca-private.json');
		} catch (err) {
			return res.status(500).json({ error: 'CA private key file load failed', details: err.message });
		}
// Use EGPublicKey in the certificate schema
const canonicalEG = canonicalizeKeys(publicKey);
const certData = { username, email, issuedAt: Date.now(), EGPublicKey: canonicalEG };
const canonicalCertData = canonicalizeKeys(certData);
const certString = JSON.stringify(canonicalCertData);
		// Import CA private key as CryptoKey
const crypto = require('crypto').webcrypto;
const caPrivateKey = await crypto.subtle.importKey(
  'jwk',
  caPrivateKeyJwk,
  { name: 'ECDSA', namedCurve: 'P-384' },
  true,
  ['sign']
);

// Sign using WebCrypto
const signatureBuffer = await crypto.subtle.sign(
  { name: 'ECDSA', hash: 'SHA-384' },
  caPrivateKey,
  Buffer.from(certString)
);
const signature = Buffer.from(signatureBuffer).toString('base64');
		const certificate = { ...certData, signature };
		res.status(200).json({ certificate });
	} catch (err) {
		res.status(500).json({ error: err.message });
	}
});

module.exports = router;
 