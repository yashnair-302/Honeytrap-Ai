import { Router } from 'express';
import { findUserById, updateUserSettings } from '../database/queries.js';

const router = Router();

router.put('/settings', (req, res) => {
  const { phone, address, marketingOptIn } = req.body ?? {};
  if (typeof phone !== 'string' || typeof address !== 'string' || phone.length > 40 || address.length > 200) {
    return res.status(400).json({ error: 'Enter a phone number and address' });
  }
  updateUserSettings(req.user.id, { phone, address, marketingOptIn });
  const user = findUserById(req.user.id);
  res.json({ user });
});

export default router;
