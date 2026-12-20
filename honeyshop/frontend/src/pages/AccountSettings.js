import { useState } from 'react';
import { api } from '../api.js';
import { useAuth } from '../auth.js';

export default function AccountSettings() {
  const { user, setUser } = useAuth();
  const [message, setMessage] = useState('');

  async function save(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      const data = await api.put('/api/account/settings', {
        phone: form.get('phone'),
        address: form.get('address'),
        marketingOptIn: form.get('marketingOptIn') === 'on',
      });
      setUser(data.user);
      setMessage('Settings saved');
    } catch (failure) {
      setMessage(failure.message);
    }
  }

  return (
    <section className="form-page">
      <h1>Account settings</h1>
      <p className="muted">These details are used for deliveries.</p>
      <form className="form" onSubmit={save}>
        <label>Phone<input name="phone" type="tel" defaultValue={user.phone} required /></label>
        <label>Delivery address<textarea name="address" rows="3" defaultValue={user.address} required /></label>
        <label className="check"><input name="marketingOptIn" type="checkbox" defaultChecked={user.marketingOptIn === 1} />Email me about new harvests</label>
        {message && <p className="form-note" role="status">{message}</p>}
        <button type="submit" className="button large">Save settings</button>
      </form>
    </section>
  );
}
