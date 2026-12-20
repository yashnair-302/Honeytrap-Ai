import { useState } from 'react';
import { useApi } from '../api.js';
import Notice from '../components/Notice.js';
import ProductCard from '../components/ProductCard.js';

const CATEGORIES = ['All', 'Raw', 'Single origin', 'Infused', 'Everyday'];

export default function Products() {
  const [category, setCategory] = useState('All');
  const { data, error, loading } = useApi('/api/products');

  if (loading) return <p className="loading">Loading products</p>;
  if (error) return <Notice title="Products are unavailable">{error}</Notice>;

  const visible = data.products.filter((product) => category === 'All' || product.category === category);

  return (
    <section className="section">
      <h1>All honey</h1>
      <div className="filters">
        {CATEGORIES.map((name) => (
          <button key={name} type="button" className={name === category ? 'filter active' : 'filter'} onClick={() => setCategory(name)}>{name}</button>
        ))}
      </div>
      <div className="grid">
        {visible.map((product) => <ProductCard key={product.id} product={product} />)}
      </div>
    </section>
  );
}
