import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import App from '../src/App';
import * as auth from '../src/authentication';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const initial = { revision: 1, idle_timeout_seconds: 1800, absolute_timeout_seconds: 43200, source: 'bootstrap', applies_to: 'new_sessions' };
const me = (role = 'ADMIN', id = 'alice') => ({ user: { id, username: id, role, active: true, must_change_password: false }, csrf_token: 'private-csrf', session_id: 's-' + id, identity_scope: 'user:' + id, audit_available: true, auth_kind: 'session' });
const csrf = { csrf_token: 'pre', account_login_enabled: true, setup_required: false, dev_login_enabled: false };
const invalidPolicies = [null, [], { ...initial, revision: 0 }, { ...initial, revision: true }, { ...initial, revision: 1.5 }, { ...initial, idle_timeout_seconds: 899 }, { ...initial, idle_timeout_seconds: 28801 }, { ...initial, idle_timeout_seconds: '1800' }, { ...initial, idle_timeout_seconds: 1800.5 }, { ...initial, idle_timeout_seconds: true }, { ...initial, absolute_timeout_seconds: 3599 }, { ...initial, absolute_timeout_seconds: 172801 }, { ...initial, absolute_timeout_seconds: 43200.5 }, { ...initial, idle_timeout_seconds: 7200, absolute_timeout_seconds: 3600 }, { ...initial, source: 'default' }, { ...initial, applies_to: 'all_sessions' }, { ...initial, unexpected: 1 }];
function mount(path = '/admin/session-policy') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return { ...render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><App /></MemoryRouter></QueryClientProvider>), client };
}
async function setup(handler: (init?: RequestInit) => Response | Promise<Response> = () => json(initial), role = 'ADMIN') {
  const fetcher = vi.fn(async (path: string, init?: RequestInit) => path.endsWith('/csrf') ? json(csrf) : path.endsWith('/me') ? json(me(role)) : path.endsWith('/admin/session-policy') ? handler(init) : json({ items: [], total: 0 }));
  vi.stubGlobal('fetch', fetcher);
  await auth.initializeAccountAuthentication();
  return fetcher;
}
beforeEach(() => {
  auth.setAuthentication(null); localStorage.setItem('c2hunter-report-language', 'en');
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
});
it.each(invalidPolicies)('fails closed on malformed policy %j without presenting invented defaults', async policy => {
  await setup(() => json(policy)); mount();
  expect(await screen.findByRole('alert')).toHaveTextContent('SECURITY_UNAVAILABLE');
  expect(screen.queryByLabelText('Idle timeout')).toBeNull();
  expect(screen.queryByRole('heading', { name: 'Applied policy' })).toBeNull();
});
it('does not publish a malformed successful PUT response or claim a save', async () => {
  await setup(init => json(init?.method === 'PUT' ? { ...initial, revision: 2, idle_timeout_seconds: 0 } : initial)); mount();
  await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('SECURITY_UNAVAILABLE');
  expect(screen.queryByText('Policy saved for new logins.')).toBeNull();
  expect(screen.getByLabelText('Idle timeout')).toHaveValue('7200');
});
it.each([[900, 3600], [28800, 172800], [1234, 5678]])('preserves valid custom values %i/%i instead of coercing to presets', async (idle, absolute) => {
  await setup(() => json({ ...initial, idle_timeout_seconds: idle, absolute_timeout_seconds: absolute })); mount();
  expect(await screen.findByLabelText('Idle timeout')).toHaveValue(String(idle));
  expect(screen.getByLabelText('Absolute login lifetime')).toHaveValue(String(absolute));
  expect(screen.getByRole('option', { name: `Custom: ${idle} seconds` })).toBeVisible();
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
});
it('blocks an idle draft greater than the custom absolute lifetime and explains bounded server enforcement', async () => {
  const fetcher = await setup(() => json({ ...initial, idle_timeout_seconds: 900, absolute_timeout_seconds: 3600 })); mount();
  fireEvent.change(await screen.findByLabelText('Idle timeout'), { target: { value: '7200' } });
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
  expect(screen.getByRole('alert')).toHaveTextContent('Idle timeout must not exceed the absolute lifetime.');
  expect(screen.getByText(/Server-enforced/)).toHaveTextContent('Automatic API polling counts as activity');
  expect(fetcher.mock.calls.filter(c => c[1]?.method === 'PUT')).toHaveLength(0);
});
it('409 requires refreshing and reviewing a newer revision without losing or automatically saving the draft', async () => {
  let server = initial;
  const writes: unknown[] = [];
  await setup(init => {
    if (init?.method === 'PUT') {
      const body = JSON.parse(String(init.body)); writes.push(body);
      if (body.expected_revision === 1) {
        server = { ...initial, revision: 2, idle_timeout_seconds: 3600, source: 'saved' };
        return json({ error: { code: 'SESSION_POLICY_CONFLICT', message: 'Changed' } }, 409);
      }
      server = { ...server, revision: 3, idle_timeout_seconds: body.idle_timeout_seconds, absolute_timeout_seconds: body.absolute_timeout_seconds };
    }
    return json(server);
  }); mount(); await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('SESSION_POLICY_CONFLICT');
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
  fireEvent.click(screen.getByRole('button', { name: 'Refresh policy' }));
  await screen.findByText('Revision 2');
  expect(screen.getByLabelText('Idle timeout')).toHaveValue('7200');
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
  fireEvent.click(screen.getByRole('button', { name: 'Use latest revision for this draft' }));
  expect(writes).toHaveLength(1);
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  await screen.findByText('Policy saved for new logins.');
  expect(writes).toEqual([{ expected_revision: 1, idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400 }, { expected_revision: 2, idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400 }]);
});
it('background refetch preserves a dirty draft and requires deliberate revision review', async () => {
  let server = initial;
  await setup(() => json(server)); const { client } = mount(); await screen.findByLabelText('Idle timeout');
  fireEvent.change(screen.getByLabelText('Idle timeout'), { target: { value: '3600' } });
  server = { ...initial, revision: 2, idle_timeout_seconds: 14400, absolute_timeout_seconds: 172800, source: 'saved' };
  await act(async () => { await client.invalidateQueries({ queryKey: ['account-session-policy'] }); });
  await screen.findByText('Revision 2');
  expect(screen.getByLabelText('Idle timeout')).toHaveValue('3600');
  expect(screen.getByLabelText('Absolute login lifetime')).toHaveValue('43200');
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
  fireEvent.click(screen.getByRole('button', { name: 'Discard draft' }));
  expect(screen.getByLabelText('Idle timeout')).toHaveValue('14400');
});
it.each(['VIEWER', 'ANALYST'])('%s cannot mount policy controls, fetch policy, or see its navigation', async role => {
  const fetcher = await setup(undefined, role); mount();
  expect(await screen.findByRole('alert')).toHaveTextContent('INSUFFICIENT_ROLE');
  expect(screen.queryByRole('link', { name: 'Session policy' })).toBeNull();
  expect(fetcher.mock.calls.some(c => c[0].endsWith('/admin/session-policy'))).toBe(false);
});
it('static admin bearer cannot mount the named-admin policy screen', async () => {
  auth.setAuthentication('legacy');
  const fetcher = vi.fn(async (path: string) => json(path.endsWith('/csrf') ? csrf : { auth_kind: 'bearer', user: null, principal: { subject: 'service', role: 'ADMIN' }, session_id: null, csrf_token: null, identity_scope: 'legacy:service', audit_available: true }));
  vi.stubGlobal('fetch', fetcher); await auth.initializeAccountAuthentication(); mount();
  expect(await screen.findByRole('alert')).toHaveTextContent('INSUFFICIENT_ROLE');
  expect(screen.queryByRole('link', { name: 'Session policy' })).toBeNull();
  expect(fetcher.mock.calls.some(c => c[0].endsWith('/admin/session-policy'))).toBe(false);
});
it.each(['GET', 'PUT'])('retired %s response cannot publish into a replacement account or cache', async method => {
  let release!: (response: Response) => void;
  await setup(init => (init?.method ?? 'GET') === method ? new Promise<Response>(resolve => { release = resolve; }) : json(initial));
  const { client } = mount();
  if (method === 'PUT') {
    await screen.findByLabelText('Idle timeout');
    fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  }
  await waitFor(() => expect(release).toBeTypeOf('function'));
  vi.stubGlobal('fetch', vi.fn(async (path: string) => json(path.endsWith('/me') ? me('ADMIN', 'bob') : initial)));
  await act(async () => { await auth.refreshAccountAuthentication(); });
  await screen.findByLabelText('Idle timeout');
  await act(async () => release(json({ ...initial, revision: 99, idle_timeout_seconds: 28800 })));
  expect(screen.getByLabelText('Idle timeout')).toHaveValue('1800');
  expect(screen.queryByText('Revision 99')).toBeNull();
  expect(screen.queryByText('Policy saved for new logins.')).toBeNull();
  expect(client.getQueriesData({ queryKey: ['account-session-policy'] }).map(([, value]) => value)).toEqual([initial]);
});
it('role revocation retires the editor before an outstanding save settles', async () => {
  let release!: (response: Response) => void;
  await setup(init => init?.method === 'PUT' ? new Promise<Response>(resolve => { release = resolve; }) : json(initial)); mount();
  await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(release).toBeTypeOf('function'));
  vi.stubGlobal('fetch', vi.fn(async () => json(me('VIEWER'))));
  await act(async () => { await auth.refreshAccountAuthentication(); });
  expect(await screen.findByRole('alert')).toHaveTextContent('INSUFFICIENT_ROLE');
  await act(async () => release(json({ ...initial, revision: 2 })));
  expect(screen.queryByLabelText('Idle timeout')).toBeNull();
  expect(screen.queryByText('Policy saved for new logins.')).toBeNull();
});
it('403 save failure disables further writes and does not claim success', async () => {
  await setup(init => init?.method === 'PUT' ? json({ error: { code: 'INSUFFICIENT_ROLE' } }, 403) : json(initial)); mount();
  await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('INSUFFICIENT_ROLE');
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
  expect(screen.getByLabelText('Idle timeout')).toBeDisabled();
  expect(screen.queryByText('Policy saved for new logins.')).toBeNull();
});
it('failed refetch keeps known values labelled last-confirmed, preserves draft, and disables save', async () => {
  let fail = false;
  await setup(() => fail ? json({ ...initial, idle_timeout_seconds: false }) : json(initial)); mount();
  await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fail = true; fireEvent.click(screen.getByRole('button', { name: 'Refresh policy' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('SECURITY_UNAVAILABLE');
  expect(screen.getByRole('heading', { name: 'Last confirmed policy' })).toBeVisible();
  expect(screen.getByLabelText('Idle timeout')).toHaveValue('7200');
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
});
it('Korean labels explain next-login-only policy and render presets', async () => {
  localStorage.setItem('c2hunter-report-language', 'ko'); await setup(); mount();
  expect(await screen.findByLabelText('비활동 제한 시간')).toHaveValue('1800');
  expect(screen.getByText('다음 로그인부터 적용됩니다. 기존 세션은 변경되지 않습니다.')).toBeVisible();
  expect(screen.getByRole('button', { name: '확장 프리셋 사용 (2시간 / 24시간)' })).toBeVisible();
});
it('an unmounted editor cannot publish a late save even while the same account remains active', async () => {
  let release!: (response: Response) => void;
  await setup(init => init?.method === 'PUT' ? new Promise<Response>(resolve => { release = resolve; }) : json(initial));
  const view = mount(); await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(release).toBeTypeOf('function'));
  view.unmount();
  await act(async () => release(json({ ...initial, revision: 2, source: 'saved', idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400 })));
  expect(view.client.getQueryData(['account-session-policy', auth.captureAuthentication().epoch])).toEqual(initial);
});
it.each([{ revision: 1 }, { source: 'bootstrap' }, { idle_timeout_seconds: 1800 }, { absolute_timeout_seconds: 43200 }])('does not confirm a PUT receipt inconsistent with the submitted revision or values: %j', async change => {
  await setup(init => json(init?.method === 'PUT' ? { ...initial, revision: 2, source: 'saved', idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400, ...change } : initial)); mount();
  await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('SECURITY_UNAVAILABLE');
  expect(screen.queryByText('Policy saved for new logins.')).toBeNull();
});
it('a read started during save cannot overwrite the confirmed newer policy', async () => {
  let releasePut!: (response: Response) => void, releaseRead!: (response: Response) => void;
  let held = false;
  await setup(init => init?.method === 'PUT' ? new Promise<Response>(resolve => { releasePut = resolve; }) : held ? new Promise<Response>(resolve => { releaseRead = resolve; }) : json(initial));
  const { client } = mount(); await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  await waitFor(() => expect(releasePut).toBeTypeOf('function'));
  held = true;
  act(() => { void client.refetchQueries({ queryKey: ['account-session-policy'] }); });
  await waitFor(() => expect(releaseRead).toBeTypeOf('function'));
  await act(async () => releasePut(json({ ...initial, revision: 2, source: 'saved', idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400 })));
  await screen.findByText('Policy saved for new logins.');
  await act(async () => releaseRead(json(initial)));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh policy' })).toBeEnabled());
  expect(screen.getByLabelText('Idle timeout')).toHaveValue('7200');
  expect(screen.getByText('Revision 2')).toBeVisible();
});
it('a newly edited draft does not retain the preceding save confirmation', async () => {
  await setup(init => json(init?.method === 'PUT' ? { ...initial, revision: 2, source: 'saved', idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400 } : initial)); mount();
  await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  await screen.findByText('Policy saved for new logins.');
  fireEvent.change(screen.getByLabelText('Idle timeout'), { target: { value: '14400' } });
  expect(screen.getByText('Unsaved changes')).toBeVisible();
  expect(screen.queryByText('Policy saved for new logins.')).toBeNull();
});
it.each([403, 503])('initial policy HTTP %i cannot mount an editable policy or fabricate defaults', async status => {
  await setup(() => json({ error: { code: status === 403 ? 'INSUFFICIENT_ROLE' : 'SECURITY_UNAVAILABLE', message: 'private details' } }, status)); mount();
  expect(await screen.findByRole('alert')).toHaveTextContent(status === 403 ? 'INSUFFICIENT_ROLE' : 'SECURITY_UNAVAILABLE');
  expect(screen.queryByLabelText('Idle timeout')).toBeNull();
  expect(screen.queryByText('private details')).toBeNull();
});
it('storage failure keeps the draft and allows a deliberate retry without success claims', async () => {
  const fetcher = await setup(init => init?.method === 'PUT' ? json({ error: { code: 'SECURITY_UNAVAILABLE', message: 'private details' } }, 503) : json(initial)); mount();
  await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('SECURITY_UNAVAILABLE');
  expect(screen.getByLabelText('Idle timeout')).toHaveValue('7200');
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeEnabled();
  expect(screen.queryByText('Policy saved for new logins.')).toBeNull();
  expect(fetcher.mock.calls.filter(c => c[1]?.method === 'PUT')).toHaveLength(1);
});
it('named admin can open the policy route and read unchanged bootstrap limits and next-login scope', async () => {
  await setup(); mount();
  expect(await screen.findByRole('heading', { name: 'Session policy' })).toBeVisible();
  expect(screen.getByRole('link', { name: 'Session policy' })).toHaveAttribute('href', '/admin/session-policy');
  expect(await screen.findByLabelText('Idle timeout')).toHaveValue('1800');
  expect(screen.getByLabelText('Absolute login lifetime')).toHaveValue('43200');
  expect(screen.getByText(/Existing sessions remain unchanged/)).toBeVisible();
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
});
it('extended preset changes only a draft; explicit save PUTs the revision and survives refetch/remount', async () => {
  let saved = initial;
  const writes: unknown[] = [];
  const fetcher = await setup(init => {
    if (init?.method === 'PUT') {
      writes.push(JSON.parse(String(init.body)));
      expect(new Headers(init.headers).get('x-csrf-token')).toBe('private-csrf');
      saved = { ...initial, revision: 2, idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400, source: 'saved' };
    }
    return json(saved);
  });
  const view = mount(); await screen.findByLabelText('Idle timeout');
  fireEvent.click(screen.getByRole('button', { name: 'Use extended preset (2h / 24h)' }));
  expect(screen.getByLabelText('Idle timeout')).toHaveValue('7200');
  expect(screen.getByLabelText('Absolute login lifetime')).toHaveValue('86400');
  expect(screen.getByText('Unsaved changes')).toBeVisible(); expect(writes).toEqual([]);
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
  await screen.findByText('Policy saved for new logins.');
  expect(writes).toEqual([{ expected_revision: 1, idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400 }]);
  expect(fetcher.mock.calls.filter(c => c[1]?.method === 'POST')).toHaveLength(0);
  fireEvent.click(screen.getByRole('button', { name: 'Refresh policy' }));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh policy' })).toBeEnabled());
  view.unmount(); mount();
  expect(await screen.findByLabelText('Idle timeout')).toHaveValue('7200');
  expect(screen.getByText('Saved policy')).toBeVisible();
  expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
});
