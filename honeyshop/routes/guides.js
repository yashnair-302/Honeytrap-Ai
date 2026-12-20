import { Router } from 'express';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const router = Router();
const guides = join(dirname(fileURLToPath(import.meta.url)), '../guides');

router.get('/:name', (req, res) => {
  res.sendFile(join(guides, req.params.name));
});

export default router;
