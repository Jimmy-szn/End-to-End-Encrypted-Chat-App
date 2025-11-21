// /api/login.js
import supabase from '../supabase.js';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

const JWT_SECRET = process.env.JWT_SECRET || 'supersecretkey';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Missing username or password' });
  }
  const userRes = await supabase.from('user_test').select('*').eq('username', username).single();
  if (userRes.error || !userRes.data) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  const passwordHash = userRes.data.password;
  const validPassword = await bcrypt.compare(password, passwordHash);
  if (!validPassword) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  const token = jwt.sign({ username: userRes.data.username, email: userRes.data.email }, JWT_SECRET, { expiresIn: '2h' });
  return res.status(200).json({ token });
}
