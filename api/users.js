const supabase = require('../supabase');

module.exports = async (req, res) => {
  if (req.method === 'GET') {
    const { data, error } = await supabase
      .from('users')
      .select('id, email, username');
    if (error) return res.status(400).json({ error });
    return res.status(200).json(data);
  }
  res.status(405).json({ error: 'Method not allowed' });
};
