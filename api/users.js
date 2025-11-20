const supabase = require('../supabase');


module.exports = async (req, res) => {
  if (req.method === 'GET') {
    // Always return all users
    const { data: allUsers, error: allError } = await supabase
      .from('users')
      .select('id, email, username, publickey');
    if (allError) return res.status(400).json({ error: allError });
    return res.status(200).json(allUsers);
  }
  res.status(405).json({ error: 'Method not allowed' });
};
