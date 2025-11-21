import express from 'express';
import login from './api/login.js';
import send from './api/send.js';
import receive from './api/receive.js';

const app = express();
app.use(express.json());

app.post('/api/login', (req, res) => login(req, res));
app.post('/api/send', (req, res) => send(req, res));
app.get('/api/receive', (req, res) => receive(req, res));
app.get('/api/users', async (req, res) => {
  const supabase = (await import('./supabase.js')).default;
  const result = await supabase.from('user_test').select('username, email');
  if (result.error) {
    return res.status(500).json({ error: result.error.message });
  }
  res.json({ users: result.data });
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
