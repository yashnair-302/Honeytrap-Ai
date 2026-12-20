import { Router } from 'express';
import { findOrderById, listOrderItems, listOrdersForUser, updateDeliveryAddress } from '../database/queries.js';

const router = Router();

function listMyOrders(req, res) {
  res.json({ orders: listOrdersForUser(req.user.id) });
}

function getOrderById(req, res) {
  const order = findOrderById(req.params.orderId);
  if (!order) {
    return res.status(404).json({ error: 'Order not found' });
  }
  const items = listOrderItems(order.id);
  res.json({ order, items });
}

function changeDeliveryAddress(req, res) {
  const { address } = req.body ?? {};
  if (typeof address !== 'string' || !address.trim() || address.length > 200) {
    return res.status(400).json({ error: 'Enter a delivery address' });
  }
  updateDeliveryAddress(req.params.orderId, address.trim());
  res.json({ order: findOrderById(req.params.orderId) });
}

router.get('/', listMyOrders);
router.get('/:orderId', getOrderById);
router.put('/:orderId/address', changeDeliveryAddress);

export default router;
