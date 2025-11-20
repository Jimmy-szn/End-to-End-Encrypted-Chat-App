const { getUserByEmail, getUserById, setupMessengerClient, verifyJWT } = require('./cryptoHelpers');

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }
  const { to_email, content } = req.body;
  try {
    const decoded = verifyJWT(req.headers.authorization);
    const from_id = decoded.id;
    const from_username = decoded.username;
    if (!to_email || !content) return res.status(400).json({ error: 'Missing to_email or content' });
    // Fetch users
    const toUser = await getUserByEmail(to_email);
    const fromUser = await getUserById(from_id);
    // Setup MessengerClient
    const messenger = await setupMessengerClient(fromUser, toUser);
    let encryptedMsg;
    try {
      const result = await messenger.sendMessage(toUser.username, content);
      // Convert ArrayBuffer to Uint8Array if needed
      let ciphertext = result[1];
      if (!(ciphertext instanceof Uint8Array)) {
        ciphertext = new Uint8Array(ciphertext);
      }
      // Debug: log ciphertext type and length
      console.log('Ciphertext type:', Object.prototype.toString.call(ciphertext));
      console.log('Ciphertext instanceof Uint8Array:', ciphertext instanceof Uint8Array);
      console.log('Ciphertext length:', ciphertext.length);
      console.log('Ciphertext (first 10 bytes):', Array.from(ciphertext).slice(0, 10));
      // Store ciphertext as Array for correct serialization
      encryptedMsg = [result[0], Array.from(ciphertext)];
      console.log('EncryptedMsg to store:', JSON.stringify(encryptedMsg));
      return res.status(200).json({ encryptedMsg });
    } catch (err) {
      return res.status(500).json({ error: 'Encryption failed: ' + (err && err.message ? err.message : JSON.stringify(err)) });
    }
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
};
