import { Link } from 'react-router-dom';
import { useApi } from '../api.js';
import Notice from '../components/Notice.js';
import Status from '../components/Status.js';
import { money, shortDate } from '../format.js';

export default function Orders() {
  const { data, error, loading } = useApi('/api/orders');

  if (loading) return <p className="loading">Loading orders</p>;
  if (error) return <Notice title="Your orders are unavailable">{error}</Notice>;

  return (
    <section className="section">
      <h1>My orders</h1>
      {data.orders.length === 0 && <p className="muted">You have not ordered anything yet.</p>}
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr><th>Order</th><th>Placed</th><th>Status</th><th className="number">Total</th></tr>
          </thead>
          <tbody>
            {data.orders.map((order) => (
              <tr key={order.id}>
                <td><Link to={`/orders/${order.id}`}>{order.id}</Link></td>
                <td>{shortDate(order.createdAt)}</td>
                <td><Status value={order.status} /></td>
                <td className="number">{money(order.total)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
