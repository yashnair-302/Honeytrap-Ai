import express from 'express';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { requireAuth, requireRole } from '../middleware/auth.js';
import accountRoutes from '../routes/account.js';
import adminRoutes from '../routes/admin.js';
import authRoutes from '../routes/auth.js';
import guideRoutes from '../routes/guides.js';
import orderRoutes from '../routes/orders.js';
import productRoutes from '../routes/products.js';
import reportRoutes from '../routes/reports.js';
import userRoutes from '../routes/users.js';

const dist = join(dirname(fileURLToPath(import.meta.url)), '../frontend/dist');

export const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '20kb' }));

app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});
app.use('/api/auth', authRoutes);
app.use('/api/products', productRoutes);
app.use('/api/guides', guideRoutes);
app.use('/api/orders', requireAuth, orderRoutes);
app.use('/api/users', requireAuth, userRoutes);
app.use('/api/account', requireAuth, accountRoutes);
app.use('/api/reports', requireAuth, reportRoutes);
app.use('/api/admin', requireAuth, requireRole('admin'), adminRoutes);
app.use('/api', (req, res) => {
  res.status(404).json({ error: 'Not found' });
});

if (existsSync(dist)) {
  app.use(express.static(dist));
  app.use((req, res) => res.sendFile(join(dist, 'index.html')));
}
