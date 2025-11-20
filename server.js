require('dotenv').config();
const express = require('express');

const supabase = require('./supabase');
const authRoutes = require('./api/auth');
const messageRoutes = require('./api/messages');
const userRoutes = require('./api/users');

const app = express();
app.use(express.json());

app.use('/api/auth', authRoutes);
app.use('/api/users', userRoutes);
app.use('/api/messages', messageRoutes);
app.use('/api/generate-keys', require('./api/generate-keys'));
app.use('/api/generate-cert', require('./api/generate-cert'));
app.use('/api/decrypt', require('./api/decrypt'));

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
});
