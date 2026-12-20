import { Router } from 'express';
import { countOrders } from '../database/queries.js';

const router = Router();

router.get('/summary', (req, res) => {
  res.json({ summary: countOrders() });
});

export default router;
