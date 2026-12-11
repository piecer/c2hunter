import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import App from '../src/App';
import * as auth from '../src/authentication';
const json = (body: unknown) => new Response(JSON.stringify(body));
const legacy = { id: 's2', created_at: 1700000000, last_seen_at: 1700000010, expires_at: 1700043200, current: true };
const metadata = { idle_timeout_seconds: 1800, absolute_timeout_seconds: 43200, idle_expires_at: 1700001810 };
async function mount(session: unknown) {
  vi.stubGlobal('fetch', vi.fn(async (path: string) => json(path.endsWith('/csrf') ? { csrf_token: 'pre', account_login_enabled: true, setup_required: false, dev_login_enabled: false } : path.endsWith('/me') ? { user: { id: 'a', username: 'a', role: 'VIEWER', active: true, must_change_password: false }, csrf_token: 'csrf', session_id: 's2', identity_scope: 'user:a', audit_available: true, auth_kind: 'session' } : { items: [session], total: 1 })));
  await auth.initializeAccountAuthentication();
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/account']}><App /></MemoryRouter></QueryClientProvider>);
}
beforeEach(() => {
  auth.setAuthentication(null); localStorage.setItem('c2hunter-report-language', 'en');
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
});
it('legacy session listings retain known absolute expiry and report missing metadata honestly', async () => {
  await mount(legacy);
  const row = (await screen.findByRole('button', { name: 'Revoke session s2' })).closest('li')!;
  expect(within(row).getAllByText('Not reported')).toHaveLength(3);
  expect(within(row).getByText(new Date(legacy.expires_at * 1000).toLocaleString())).toBeVisible();
  expect(within(row).queryByText('1800 seconds')).toBeNull();
});
it('partial metadata never hides a reported idle value behind missing companion fields', async () => {
  await mount({ ...legacy, idle_timeout_seconds: 1234 });
  const row = (await screen.findByRole('button', { name: 'Revoke session s2' })).closest('li')!;
  expect(within(row).getByText('1234 seconds')).toBeVisible();
  expect(within(row).getAllByText('Not reported')).toHaveLength(2);
});
it.each([
  { idle_timeout_seconds: null }, { idle_timeout_seconds: true }, { idle_timeout_seconds: 0 }, { idle_timeout_seconds: '1800' }, { idle_timeout_seconds: 1.5 },
  { absolute_timeout_seconds: null }, { absolute_timeout_seconds: -1 }, { absolute_timeout_seconds: '43200' }, { absolute_timeout_seconds: 1.5 },
  { idle_expires_at: null }, { idle_expires_at: 'tomorrow' }, { idle_expires_at: -1 }, { idle_expires_at: 1e20 },
  { idle_timeout_seconds: 7200, absolute_timeout_seconds: 3600 },
])('rejects malformed present metadata %j instead of silently dropping it', async invalid => {
  await mount({ ...legacy, ...metadata, ...invalid });
  expect(await screen.findByRole('alert')).toHaveTextContent('SECURITY_UNAVAILABLE');
  expect(screen.queryByRole('button', { name: 'Revoke session s2' })).toBeNull();
  expect(screen.queryByText('Not reported')).toBeNull();
});
it('shows issued-session idle and absolute policies with separately labelled server deadlines', async () => {
  await mount({ ...legacy, ...metadata });
  const row = (await screen.findByRole('button', { name: 'Revoke session s2' })).closest('li')!;
  expect(within(row).getByText('Absolute expiry')).toBeVisible();
  expect(within(row).getByText('Inactivity deadline (server snapshot)')).toBeVisible();
  expect(within(row).getByText('1800 seconds')).toBeVisible();
  expect(within(row).getByText('43200 seconds')).toBeVisible();
  expect(within(row).getByText(new Date(metadata.idle_expires_at * 1000).toLocaleString())).toBeVisible();
  expect(within(row).getByText(new Date(legacy.expires_at * 1000).toLocaleString())).toBeVisible();
  expect(screen.getByText(/Automatic API polling counts as activity/)).toBeVisible();
});
