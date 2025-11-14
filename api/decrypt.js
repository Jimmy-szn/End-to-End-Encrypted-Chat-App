import { MessengerClient } from '../messenger.js';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed' });
    return;
  }
  try {
    const { encryptedMsg, receiverKeys } = req.body;
    // You must provide receiverKeys and any required certs for MessengerClient
    const messenger = new MessengerClient(receiverKeys);
    const plaintext = await messenger.receiveMessage(encryptedMsg);
    res.status(200).json({ plaintext });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
}
