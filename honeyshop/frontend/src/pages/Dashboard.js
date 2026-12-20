import { Link } from 'react-router-dom';
import { useApi } from '../api.js';
import { useAuth } from '../auth.js';
import Notice from '../components/Notice.js';
import Status from '../components/Status.js';
import { money, shortDate } from '../format.js';

export default function Dashboard() {
  const { user } = useAuth();
  const { data, error, loading } = useApi('/api/orders');

  if (loading) return <p className="loading">Loading your dashboard</p>;
  if (error) return <Notice title="Your dashboard is unavailable">{error}</Notice>;

  const orders = data.orders;
  const spent = orders.reduce((sum, order) => sum + order.total, 0);

  return (
    <section className="section">
      <h1>Hello, {user.name}</h1>
      <div className="figures">
        <div className="figure"><strong>{orders.length}</strong><span>Orders placed</span></div>
        <div className="figure"><strong>{money(spent)}</strong><span>Spent on honey</span></div>
        <div className="figure"><strong>{shortDate(user.createdAt)}</strong><span>Customer since</span></div>
      </div>
      <div className="section-head">
        <h2>Recent orders</h2>
        <Link to="/orders">See all orders</Link>
      </div>
      <ul className="rows">
        {orders.slice(0, 3).map((order) => (
          <li key={order.id}>
            <Link to={`/orders/${order.id}`} className="row">
              <span>{order.id}</span>
              <span className="muted">{shortDate(order.createdAt)}</span>
              <Status value={order.status} />
              <strong>{money(order.total)}</strong>
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}
