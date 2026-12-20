import { Router } from 'express';
import { listCustomers } from '../database/queries.js';

const router = Router();

router.get('/customers', (req, res) => {
  res.json({ customers: listCustomers() });
});

export default router;
