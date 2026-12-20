import { Link, useParams } from 'react-router-dom';
import { useApi } from '../api.js';
import Jar from '../components/Jar.js';
import Notice from '../components/Notice.js';
import Status from '../components/Status.js';
import { money, shortDate } from '../format.js';

export default function OrderDetails() {
  const { orderId } = useParams();
  const { data, error, loading } = useApi(`/api/orders/${orderId}`);

  if (loading) return <p className="loading">Loading order</p>;
  if (error) return <Notice title="This order cannot be shown">{error}</Notice>;

  const { order, items } = data;

  return (
    <section className="section">
      <Link to="/orders">My orders</Link>
      <div className="section-head">
        <h1>{order.id}</h1>
        <Status value={order.status} />
      </div>
      <dl className="facts-list wide">
        <div><dt>Placed</dt><dd>{shortDate(order.createdAt)}</dd></div>
        <div><dt>Customer</dt><dd>{order.userId}</dd></div>
        <div><dt>Delivering to</dt><dd>{order.shippingAddress}</dd></div>
      </dl>
      <ul className="lines">
        {items.map((item) => (
          <li key={item.productId}>
            <Jar tone={item.tone} size={64} />
            <Link to={`/products/${item.productId}`}>{item.name}</Link>
            <span className="muted">{item.quantity} x {money(item.unitPrice)}</span>
            <strong>{money(item.quantity * item.unitPrice)}</strong>
          </li>
        ))}
      </ul>
      <p className="total">Total <strong>{money(order.total)}</strong></p>
    </section>
  );
}
