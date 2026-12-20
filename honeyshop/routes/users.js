import { Router } from 'express';
import { findUserById } from '../database/queries.js';

const router = Router();

router.get('/:userId', (req, res) => {
  if (req.params.userId !== req.user.id) {
    return res.status(403).json({ error: 'You can only view your own profile' });
  }
  const profile = findUserById(req.params.userId);
  res.json({ profile });
});

export default router;
