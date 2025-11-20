const supabase = require('../supabase');

module.exports = async (req, res) => {
  if (req.method === 'GET') {
    // Load CA public key from ca-public.json
    const fs = require('fs');
    try {
      const caPublicPath = require('path').join(__dirname, '../ca-public.json');
      const caPublicJson = fs.readFileSync(caPublicPath, 'utf8');
      const caJwk = JSON.parse(caPublicJson);
      return res.status(200).json({ ca_publickey: caJwk });
    } catch (err) {
      // If CA not found, list all users and their public keys
      const { data: allUsers, error: allError } = await supabase
        .from('users')
        .select('id, email, username, publickey');
      if (allError) return res.status(400).json({ error: allError });
      return res.status(200).json({ users: allUsers });
    }
  }
  res.status(405).json({ error: 'Method not allowed' });
};
