import { randomBytes } from 'node:crypto';
import { Router } from 'express';
import { createUser, findUserByEmail, findUserById } from '../database/queries.js';
import { hashPassword, verifyPassword } from '../database/passwords.js';
import { endSession, requireAuth, startSession } from '../middleware/auth.js';

const router = Router();

router.post('/login', (req, res) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Email and password are required' });
  }
  const account = findUserByEmail(email.trim().toLowerCase());
  if (!account || !verifyPassword(password, account.passwordHash)) {
    return res.status(401).json({ error: 'That email and password do not match' });
  }
  startSession(res, account.id);
  const user = findUserById(account.id);
  res.json({ user });
});

router.post('/register', (req, res) => {
  const { name, email, password } = req.body ?? {};
  if (typeof name !== 'string' || typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Name, email and password are required' });
  }
  const address = email.trim().toLowerCase();
  if (!name.trim() || name.length > 80 || address.length > 120 || !/^[^@ ]+@[^@ ]+[.][^@ ]+$/.test(address) || password.length < 8 || password.length > 200) {
    return res.status(400).json({ error: 'Enter your name, a valid email and a password of at least 8 characters' });
  }
  if (findUserByEmail(address)) {
    return res.status(409).json({ error: 'An account with that email already exists' });
  }
  const userId = `user_${randomBytes(6).toString('hex')}`;
  createUser(userId, name.trim(), address, hashPassword(password));
  startSession(res, userId);
  const user = findUserById(userId);
  res.status(201).json({ user });
});

router.post('/logout', (req, res) => {
  endSession(req, res);
  res.json({ ok: true });
});

router.get('/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

export default router;
