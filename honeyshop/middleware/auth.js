import { randomBytes } from 'node:crypto';
import { findUserById } from '../database/queries.js';

export const SESSION_COOKIE = 'honeyshop_session';
const sessions = new Map();

function readCookie(req, name) {
  const pair = (req.headers.cookie || '').split('; ').find((part) => part.startsWith(`${name}=`));
  return pair ? pair.slice(name.length + 1) : undefined;
}

export function startSession(res, userId) {
  const token = randomBytes(24).toString('hex');
  sessions.set(token, userId);
  res.cookie(SESSION_COOKIE, token, { httpOnly: true, sameSite: 'strict', path: '/' });
}

export function endSession(req, res) {
  sessions.delete(readCookie(req, SESSION_COOKIE));
  res.clearCookie(SESSION_COOKIE);
}

export function requireAuth(req, res, next) {
  const userId = sessions.get(readCookie(req, SESSION_COOKIE));
  const user = userId && findUserById(userId);
  if (!user) return res.status(401).json({ error: 'Please sign in to continue' });
  req.user = user;
  next();
}

export function requireRole(role) {
  return (req, res, next) => {
    if (req.user.role !== role) return res.status(403).json({ error: 'You do not have access to this area' });
    next();
  };
}
