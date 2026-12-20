import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, test } from 'vitest';
import App from '../src/App.js';

// These run in order against one live backend, like a person using the dashboard.
afterEach(cleanup);
const open = (path) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const long = { timeout: 90_000, interval: 250 };

test('signing in on this computer needs no password', async () => {
  open('/');
  fireEvent.click(await screen.findByRole('button', { name: 'Continue on this computer' }));
  await screen.findByRole('heading', { name: 'Security overview' });
  expect(screen.getByText('No requests yet. They appear here as soon as a decoy is live and someone visits it.')).toBeTruthy();
});

test('the sample website runs the complete demo from its page', async () => {
  open('/');
  fireEvent.click(await screen.findByRole('button', { name: /Launch Demo Sample Website/ }));
  await screen.findByRole('heading', { name: 'HoneyShop' });
  await screen.findByText('alice@honeyshop.demo');
  fireEvent.click(await screen.findByRole('button', { name: 'Run the complete demo' }));
  await waitFor(() => {
    if (!screen.queryByText('A person must review this change. Nothing is merged or deployed automatically.')) throw new Error(document.querySelector('main').textContent.slice(0, 3000));
  }, long);
  const result = screen.getByRole('heading', { name: 'Result' }).closest('section');
  expect(within(result).getByText('Confirmed')).toBeTruthy();
  expect(within(result).getByText('routes/orders.js:10')).toBeTruthy();
});

test('monitoring lists the attack and filters it', async () => {
  open('/monitoring');
  const table = (await screen.findByRole('heading', { name: 'Requests' })).closest('section');
  await waitFor(() => within(table).getByText('GET /api/orders/order_202'));
  expect(within(table).queryByText('GET /api/orders/order_101')).toBeNull();
  fireEvent.change(screen.getByLabelText('Activity'), { target: { value: 'all' } });
  expect(within(table).getByText('GET /api/orders/order_101')).toBeTruthy();
  fireEvent.change(screen.getByLabelText('Search requests'), { target: { value: 'nothing-like-this' } });
  screen.getByText('No requests match these filters.');
});

test('the investigation shows evidence from every agent', async () => {
  open('/vulnerabilities');
  fireEvent.click(await screen.findByRole('link', { name: 'Insecure direct object reference' }));
  for (const heading of ['What the Detective saw', 'What the Auditor found in the source', 'The code behind it', 'Attack on an isolated copy', 'What published guidance says', 'Workflow timeline'])
    await screen.findByRole('heading', { name: heading });
  expect(screen.getAllByText(/Cheat Sheet: Insecure Direct Object Reference Prevention/).length).toBeGreaterThan(0);
});

test('verification shows the attack before and after the patch', async () => {
  open('/verification');
  await screen.findByRole('heading', { name: '21 of 21 tests passed on the patched copy' });
  expect(screen.getByText('The same attack fails after the patch')).toBeTruthy();
});

test('a person approves the patch, which is never merged automatically', async () => {
  open('/remediation');
  await screen.findByText(/if \(order\.userId !== req\.user\.id\)/);
  fireEvent.click(await screen.findByRole('button', { name: 'Approve patch' }));
  await screen.findByText(/^Approved by you, on this computer/);
  expect(screen.queryByRole('button', { name: 'Open pull request' })).toBeNull();
});

test('an administrator can tell an agent to work without the model', async () => {
  open('/settings');
  const row = () => screen.getByText('Auditor', { selector: 'td' }).closest('tr');
  await screen.findByText('Auditor', { selector: 'td' });
  fireEvent.click(within(row()).getByRole('checkbox'));
  await waitFor(() => within(row()).getByText('Built-in rules only'));
  fireEvent.click(within(row()).getByRole('checkbox'));
  await waitFor(() => within(row()).getByText('Used when connected'));
});

test('settings list only the integrations this deployment really uses', async () => {
  open('/settings');
  await screen.findByText('Database', { selector: 'td' });
  // Services that are switched off, and Cognito, are not offered as if they worked.
  expect(screen.queryByText('Amazon Bedrock', { selector: 'td' })).toBeNull();
  expect(screen.queryByText('AWS Step Functions and Lambda', { selector: 'td' })).toBeNull();
  expect(screen.queryByText('Amazon Cognito', { selector: 'td' })).toBeNull();
  expect(document.body.textContent).not.toMatch(/ghp_|AKIA/);
});

test('reset returns the sample website to a clean start', async () => {
  open('/applications');
  fireEvent.click(await screen.findByRole('link', { name: 'HoneyShop' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Reset demo' }));
  await waitFor(() => expect(window.location).toBeTruthy());
  open('/twins');
  await screen.findByText(/No decoy has been generated yet/, undefined, long);
});
