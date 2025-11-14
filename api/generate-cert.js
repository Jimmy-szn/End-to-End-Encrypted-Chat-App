const express = require('express');
const { createSign } = require('crypto');
const router = express.Router();

router.post('/', async (req, res) => {
	try {
		const { publicKey, privateKey, username, email } = req.body;
		if (!publicKey || !privateKey || !username || !email) {
			return res.status(400).json({ error: 'Missing required fields' });
		}
		// If privateKey is a JWK object, convert to PEM
		let pemKey = privateKey;
		if (typeof privateKey === 'object' && privateKey.kty) {
			try {
				const jwkToPem = require('jwk-to-pem');
				pemKey = jwkToPem(privateKey, { private: true });
			} catch (err) {
				return res.status(400).json({ error: 'Failed to convert JWK to PEM: ' + err.message });
			}
		}
		const certData = { username, email, publicKey, issuedAt: Date.now() };
		const certString = JSON.stringify(certData);
		const sign = createSign('SHA384');
		sign.update(certString);
		sign.end();
		const signature = sign.sign(pemKey, 'base64');
		const certificate = { ...certData, signature };
		res.status(200).json({ certificate });
	} catch (err) {
		res.status(500).json({ error: err.message });
	}
});

module.exports = router;
 