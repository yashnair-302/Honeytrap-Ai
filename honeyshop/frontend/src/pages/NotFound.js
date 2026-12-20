import { Link } from 'react-router-dom';
import Notice from '../components/Notice.js';

export default function NotFound() {
  return (
    <>
      <Notice title="Nothing here but bees">The page you asked for does not exist.</Notice>
      <p className="centered"><Link to="/products">Browse honey</Link></p>
    </>
  );
}
