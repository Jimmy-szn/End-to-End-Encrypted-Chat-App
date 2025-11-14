import { MessengerClient } from '../messenger.js';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed' });
    return;
  }
  try {
    const { recipientCert, message, senderKeys } = req.body;
    // You must provide senderKeys and any required certs for MessengerClient
    const messenger = new MessengerClient(senderKeys);
    const encryptedMsg = await messenger.sendMessage(recipientCert, message);
    res.status(200).json({ encryptedMsg });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
}
