import { Link } from 'react-router-dom';
import { money } from '../format.js';
import Jar from './Jar.js';

export default function ProductCard({ product }) {
  return (
    <Link to={`/products/${product.id}`} className="product">
      <div className="product-art">
        <Jar tone={product.tone} />
      </div>
      <h3>{product.name}</h3>
      <p className="muted">{product.origin}</p>
      <p className="product-price">{money(product.price)} <span className="muted">/ {product.weightGrams} g</span></p>
    </Link>
  );
}
