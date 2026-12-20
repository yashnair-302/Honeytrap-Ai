import { Link } from 'react-router-dom';
import { useApi } from '../api.js';
import Jar from '../components/Jar.js';
import ProductCard from '../components/ProductCard.js';

export default function Home() {
  const { data } = useApi('/api/products');
  const featured = data ? data.products.slice(0, 4) : [];

  return (
    <>
      <section className="hero">
        <div className="hero-copy">
          <h1>Honey that tastes of where it was made</h1>
          <p>Eight honeys from eight places in India, jarred by the people who keep the bees.</p>
          <Link to="/products" className="button large">Shop all honey</Link>
        </div>
        <div className="hero-jars">
          <Jar tone="#F6E3A1" size={190} />
          <Jar tone="#E8A317" size={250} />
          <Jar tone="#8A4B14" size={190} />
        </div>
      </section>
      <section className="section">
        <div className="section-head">
          <h2>In season now</h2>
          <Link to="/products">See all products</Link>
        </div>
        <div className="grid">
          {featured.map((product) => <ProductCard key={product.id} product={product} />)}
        </div>
      </section>
      <section className="facts">
        <div>
          <h3>Traced to the apiary</h3>
          <p>Every jar names the district its bees foraged in.</p>
        </div>
        <div>
          <h3>Never overheated</h3>
          <p>Raw honeys are kept below hive temperature from comb to jar.</p>
        </div>
        <div>
          <h3>Delivered in four days</h3>
          <p>Packed in paper, shipped across India from Pune.</p>
        </div>
      </section>
    </>
  );
}
