const supabase = require('../supabase');
const {
  getUserByEmail,
  getUserById,
  setupMessengerClient,
  verifyJWT
} = require('./cryptoHelpers');


module.exports = async (req, res) => {
  if (req.method === 'POST') {
    const { action, to_email, content } = req.body;
    try {
      const decoded = verifyJWT(req.headers.authorization);
      const from_id = decoded.id;
      const from_username = decoded.username;
      if (action === 'send') {
        if (!to_email || !content) return res.status(400).json({ error: 'Missing to_email or content' });
        // Delegate encryption to encrypt.js handler
        const encryptHandler = require('./encrypt');
        // Mock req/res for internal call
        let encryptResult;
        const mockReq = {
          method: 'POST',
          body: { to_email, content },
          headers: req.headers
        };
        const mockRes = {
          status: (code) => {
            mockRes.statusCode = code;
            return mockRes;
          },
          json: (data) => {
            encryptResult = data;
            return mockRes;
          }
        };
        await encryptHandler(mockReq, mockRes);
        if (!encryptResult || !encryptResult.encryptedMsg) {
          return res.status(500).json({ error: 'Encryption failed', details: encryptResult });
        }
        // Fetch users for DB fields
        const toUser = await getUserByEmail(to_email);
        const to_id = toUser.id;
        const to_username = toUser.username;
        // Store encrypted message
        const { data, error } = await require('../supabase')
          .from('messages')
          .insert([{ from_id, to_id, content: JSON.stringify(encryptResult.encryptedMsg), from_username, to_username }])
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
