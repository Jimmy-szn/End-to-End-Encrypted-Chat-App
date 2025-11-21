// /api/users.js
import supabase from '../supabase.js';

export default async function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });
const result = await supabase.from('user_test').select('id, username, email').neq('username', 'ca');  if (result.error) {
    return res.status(500).json({ error: result.error.message });
  }
  return res.status(200).json({ users: result.data });
}
