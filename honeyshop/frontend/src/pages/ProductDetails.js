import { Link, useParams } from 'react-router-dom';
import { useApi } from '../api.js';
import Jar from '../components/Jar.js';
import Notice from '../components/Notice.js';
import { money } from '../format.js';

export default function ProductDetails() {
  const { productId } = useParams();
  const { data, error, loading } = useApi(`/api/products/${productId}`);

  if (loading) return <p className="loading">Loading product</p>;
  if (error) return <Notice title="We could not find that jar">{error}</Notice>;

  const { product } = data;

  return (
    <section className="detail">
      <div className="detail-art">
        <Jar tone={product.tone} size={340} />
      </div>
      <div className="detail-copy">
        <Link to="/products">All honey</Link>
        <h1>{product.name}</h1>
        <p className="lead">{product.description}</p>
        <p className="price">{money(product.price)}</p>
        <dl className="facts-list">
          <div><dt>Origin</dt><dd>{product.origin}</dd></div>
          <div><dt>Type</dt><dd>{product.category}</dd></div>
          <div><dt>Weight</dt><dd>{product.weightGrams} g</dd></div>
          <div><dt>Availability</dt><dd>{product.stock > 10 ? 'In stock' : `Only ${product.stock} left`}</dd></div>
        </dl>
      </div>
    </section>
  );
}
