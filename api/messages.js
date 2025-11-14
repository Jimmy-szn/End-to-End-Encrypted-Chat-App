const supabase = require('../supabase');
const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET || 'your_jwt_secret';


module.exports = async (req, res) => {
  if (req.method === 'POST') {
    const { action, to_email, content } = req.body;
    const authHeader = req.headers.authorization;
    if (!authHeader) return res.status(401).json({ error: 'No token provided' });
    const token = authHeader.split(' ')[1];
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      const from_id = decoded.id;
      const from_username = decoded.username;
      if (action === 'send') {
        if (!to_email || !content) return res.status(400).json({ error: 'Missing to_email or content' });
        // Get recipient's certificate and public key
        const { data: toUser, error: toUserError } = await supabase
          .from('users')
          .select('id, username, certificate, publicKey')
          .eq('email', to_email)
          .single();
        if (toUserError || !toUser) return res.status(400).json({ error: 'Recipient not found' });
        const to_id = toUser.id;
        const to_username = toUser.username;
        const recipientCert = toUser.certificate;
        // Get sender's private key and certificate
        const { data: fromUser, error: fromUserError } = await supabase
          .from('users')
          .select('privateKey, certificate')
          .eq('id', from_id)
          .single();
        if (fromUserError || !fromUser) return res.status(400).json({ error: 'Sender not found' });
        const myPrivateKey = fromUser.privateKey;
        const myCertificate = fromUser.certificate;
        // Encrypt message using MessengerClient
        const { MessengerClient } = require('../messenger.js');
        const messenger = new MessengerClient({ privateKey: myPrivateKey, certificate: myCertificate });
        let encryptedMsg;
        try {
          encryptedMsg = await messenger.sendMessage(recipientCert, content);
        } catch (err) {
          return res.status(500).json({ error: 'Encryption failed: ' + err.message });
        }
        // Store encrypted message
        const { data, error } = await supabase
          .from('messages')
          .insert([{ from_id, to_id, content: JSON.stringify(encryptedMsg), from_username, to_username }])
          .select();
        if (error) return res.status(400).json({ error });
        return res.status(200).json(data);
      }
      return res.status(400).json({ error: 'Invalid action' });
    } catch (err) {
      return res.status(401).json({ error: 'Invalid token' });
    }
  }
  if (req.method === 'GET') {
    const { from_id, to_id } = req.query;
  let query = supabase.from('messages').select('id, from_id, to_id, content, created_at, from_username, to_username').order('created_at', { ascending: false });
    if (from_id) query = query.eq('from_id', from_id);
    if (to_id) query = query.eq('to_id', to_id);
    const { data, error } = await query;
    if (error) return res.status(400).json({ error });
    return res.status(200).json(data);
  }
  res.status(404).json({ error: 'Not found' });
};
