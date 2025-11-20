const { getUserByUsername, setupMessengerClient } = require('./cryptoHelpers');

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }
  const { message_id } = req.body;
  if (!message_id) {
    return res.status(400).json({ error: 'Missing message_id' });
  }
  try {
    // Fetch message from DB
    const { data: messages, error: msgError } = await require('../supabase')
      .from('messages')
      .select('*')
      .eq('id', message_id);
    if (msgError || !messages || messages.length === 0) {
      return res.status(404).json({ error: 'Message not found' });
    }
    const message = messages[0];
    // Fetch sender and recipient users
    const sender = await getUserByUsername(message.from_username || message.sender);
    const recipient = await getUserByUsername(message.to_username || message.recipient);
    // Debug: print sender/recipient info
    console.log('Decrypt: sender.username:', sender.username);
    console.log('Decrypt: recipient.username:', recipient.username);
    console.log('Decrypt: sender keys:', sender);
    console.log('Decrypt: recipient keys:', recipient);
    // Setup MessengerClient
    const messenger = await setupMessengerClient(sender, recipient);
    // Ensure sender certificate is loaded
    let senderCert = typeof sender.certificate === 'string' ? JSON.parse(sender.certificate) : sender.certificate;
    let senderSignature = senderCert.signature || null;
    if (typeof senderSignature === 'string') {
      try {
        senderSignature = Buffer.from(senderSignature, 'base64');
      } catch {
        senderSignature = Buffer.from(senderSignature, 'utf8');
      }
    }
    await messenger.receiveCertificate(senderCert, senderSignature);
    let plaintext;
    try {
      let parsedContent = message.content;
      if (typeof parsedContent === 'string') {
        parsedContent = JSON.parse(parsedContent);
      }
      // Debug: print parsed content
      console.log('Decrypt: parsedContent:', parsedContent);
      // Ensure ciphertext is a Uint8Array if it's an array or convert from Buffer-like object
      if (Array.isArray(parsedContent) && parsedContent[1]) {
        if (Array.isArray(parsedContent[1])) {
          parsedContent[1] = new Uint8Array(parsedContent[1]);
        } else if (typeof parsedContent[1] === 'object' && parsedContent[1] !== null) {
          if (parsedContent[1].type === 'Buffer' && Array.isArray(parsedContent[1].data)) {
            parsedContent[1] = new Uint8Array(parsedContent[1].data);
          } else {
            // Fallback: try to convert object values to Uint8Array
            parsedContent[1] = new Uint8Array(Object.values(parsedContent[1]));
          }
        }
      }
      // Debug: print ciphertext after conversion
      console.log('Decrypt: ciphertext after conversion:', parsedContent[1]);
      // Extra debug: print header, keys, and attempt manual DH and AES
      try {
        const header = parsedContent[0];
        console.log('Decrypt: header:', header);
        // Import sender and recipient public keys
        const senderPubJwk = typeof sender.publickey === 'string' ? JSON.parse(sender.publickey) : sender.publickey;
        const recipientPubJwk = typeof recipient.publickey === 'string' ? JSON.parse(recipient.publickey) : recipient.publickey;
        console.log('Decrypt: senderPubJwk:', senderPubJwk);
        console.log('Decrypt: recipientPubJwk:', recipientPubJwk);
        // Print IV
        console.log('Decrypt: IV:', header.iv);
      } catch (debugErr) {
        console.error('Decrypt: error in extra debug:', debugErr);
      }
      // Use recipient.username as the cert name for receiveMessage
      plaintext = await messenger.receiveMessage(recipient.username, parsedContent);
    } catch (err) {
      console.error('Decrypt: error during decryption:', err);
      return res.status(500).json({ error: 'Failed to decrypt message', details: err.message });
    }
    return res.json({ plaintext });
  } catch (err) {
    return res.status(500).json({ error: 'Internal server error', details: err.message });
  }
};
