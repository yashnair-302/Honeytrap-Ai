import { Link } from 'react-router-dom';
import { useApi } from '../api.js';
import { useAuth } from '../auth.js';
import Notice from '../components/Notice.js';
import { shortDate, titleCase } from '../format.js';

export default function Profile() {
  const { user } = useAuth();
  const { data, error, loading } = useApi(`/api/users/${user.id}`);

  if (loading) return <p className="loading">Loading profile</p>;
  if (error) return <Notice title="Your profile is unavailable">{error}</Notice>;

  const { profile } = data;

  return (
    <section className="section narrow">
      <div className="section-head">
        <h1>{profile.name}</h1>
        <Link to="/settings" className="button quiet">Edit settings</Link>
      </div>
      <dl className="facts-list">
        <div><dt>Customer ID</dt><dd>{profile.id}</dd></div>
        <div><dt>Email</dt><dd>{profile.email}</dd></div>
        <div><dt>Phone</dt><dd>{profile.phone}</dd></div>
        <div><dt>Address</dt><dd>{profile.address}</dd></div>
        <div><dt>Account type</dt><dd>{titleCase(profile.role)}</dd></div>
        <div><dt>Joined</dt><dd>{shortDate(profile.createdAt)}</dd></div>
      </dl>
    </section>
  );
}
