import { Router } from 'express';
import { findProductById, listProducts, searchProducts } from '../database/queries.js';

const router = Router();

router.get('/', (req, res) => {
  res.json({ products: req.query.search ? searchProducts(req.query.search) : listProducts() });
});

router.get('/:productId', (req, res) => {
  const product = findProductById(req.params.productId);
  if (!product) return res.status(404).json({ error: 'Product not found' });
  res.json({ product });
});

export default router;
