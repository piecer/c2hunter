import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { JobFlowReviewPanel } from '../src/FlowReview';
import { ReportLanguageContext } from '../src/reportLanguageContext';
import { api } from '../src/api';
import { flowPresetKey } from '../src/flowFilterPresets';
import { initializeAccountAuthentication, setAuthentication } from '../src/authentication';

const document = { version: 1, include: [{ candidate_ip: '2001:db8::/64', protocol: 'TCP', port: 0, source_port: 51000, destination_port: 443 }], exclude: [{ candidate_ip: '198.51.100.0/24', has_payload: true }] };
function mount(jobId = 'reuse-job', paginated = false) {
  const get = vi.spyOn(api, 'get').mockImplementation(async path => ({ items: paginated ? [{ flow_id: 'row-1', job_id: jobId, timestamp: '2026-12-10T00:00:00Z', source_ip: '10.0.0.1', destination_ip: '203.0.113.1', protocol: 'TCP', direction: 'OUTBOUND', has_payload: false }] : [], total: paginated ? 75 : 0, page: Number(new URL(path, 'http://localhost').searchParams.get('page') ?? 1), page_size: 50 }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(<ReportLanguageContext.Provider value="en"><QueryClientProvider client={client}><MemoryRouter><JobFlowReviewPanel job={{ id: jobId, name: 'Reuse', status: 'COMPLETED', dataset_id: 'data', analysis: { module: 'c2' } }} onInvestigate={() => {}}/></MemoryRouter></QueryClientProvider></ReportLanguageContext.Provider>);
  fireEvent.click(screen.getByText('Filter text & saved presets'));
  return { ...view, get, client };
}

it('applies pasted include/exclude text through the real job query and synchronizes the builder', async () => {
  const { get } = mount();
  const initialCalls = get.mock.calls.length;
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: JSON.stringify(document) } });
  expect(get).toHaveBeenCalledTimes(initialCalls);
  fireEvent.click(screen.getByRole('button', { name: 'Apply text' }));
  await waitFor(() => {
    const url = new URL(get.mock.calls.at(-1)![0], 'http://localhost');
    expect(url.searchParams.get('page')).toBe('1');
    expect(url.searchParams.getAll('include_filter').map(value => JSON.parse(value))).toEqual(document.include);
    expect(url.searchParams.getAll('exclude_filter').map(value => JSON.parse(value))).toEqual(document.exclude);
  });
  expect(screen.getByLabelText('Filter 1 endpoint IP or CIDR')).toHaveValue('2001:db8::/64');
  expect(screen.getByLabelText('Filter 1 external service port')).toHaveValue(0);
  expect(screen.getByLabelText('Filter out 1 endpoint IP or CIDR')).toHaveValue('198.51.100.0/24');
  expect(screen.getByText('Filters applied')).toBeInTheDocument();
});

it('invalid pasted text leaves both the active query and builder unchanged', async () => {
  const { get } = mount();
  await waitFor(() => expect(get).toHaveBeenCalledTimes(1));
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: '{"version":1,"include":[],"exclude":[{}]}' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply text' }));
  expect(screen.getByRole('alert')).toHaveTextContent('Invalid filter text');
  expect(screen.getByLabelText('Filter 1 payload only')).toBeChecked();
  expect(get).toHaveBeenCalledTimes(1);
});

it('resets pagination and reanalyzes the applied text, not later editor changes', async () => {
  const { get } = mount('reuse-job', true);
  const post = vi.spyOn(api, 'post').mockResolvedValue({ id: 'child' });
  fireEvent.click(await screen.findByRole('button', { name: 'Next flows' }));
  await waitFor(() => expect(get.mock.calls.at(-1)![0]).toContain('page=2'));
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: JSON.stringify(document) } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply text' }));
  await waitFor(() => expect(get.mock.calls.at(-1)![0]).toContain('page=1'));
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: '{"version":1,"include":[],"exclude":[]}' } });
  fireEvent.click(screen.getByRole('button', { name: 'Reanalyze with applied filters' }));
  await waitFor(() => expect(post).toHaveBeenCalledWith('/analysis-jobs/reuse-job/reanalyze', { idempotency_key: expect.any(String), traffic_selection: { include_filters: document.include, exclude_filters: document.exclude } }));
});

it('exports applied imported filters without sending later text or builder drafts', async () => {
  mount();
  const post = vi.spyOn(api, 'post').mockResolvedValue({ id: 'filter-export', status: 'COMPLETED', matched_packet_count: 1, exported_packet_count: 1 });
  const download = vi.spyOn(api, 'download').mockResolvedValue(undefined);
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: JSON.stringify(document) } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply text' }));
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: '{"version":1,"include":[],"exclude":[]}' } });
  fireEvent.change(screen.getByLabelText('Filter 1 protocol'), { target: { value: 'UDP' } });
  fireEvent.click(screen.getByRole('button', { name: 'Download filtered capture' }));
  await waitFor(() => expect(post).toHaveBeenCalledWith('/pcap-exports', { job_id: 'reuse-job', include_filters: document.include, exclude_filters: document.exclude }));
  await waitFor(() => expect(download).toHaveBeenCalledWith('/pcap-exports/filter-export/download', 'c2hunter-filter-export.pcap'));
});

it('copies the current builder and offers selected text when the clipboard is unavailable', async () => {
  const writeText = vi.fn().mockResolvedValue(undefined);
  vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
  mount();
  fireEvent.change(screen.getByLabelText('Filter 1 protocol'), { target: { value: 'UDP' } });
  fireEvent.click(screen.getByRole('button', { name: 'Copy filter text' }));
  await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
  expect(JSON.parse(writeText.mock.calls[0][0])).toEqual({ version: 1, include: [{ protocol: 'UDP', has_payload: true }], exclude: [] });
  await screen.findByText('Filter text copied.');
  writeText.mockRejectedValue(new Error('Permission denied'));
  fireEvent.click(screen.getByRole('button', { name: 'Copy filter text' }));
  await screen.findByText('Clipboard unavailable. The text is selected; press Ctrl+C or ⌘C to copy.');
  const input = screen.getByLabelText('Filter text (JSON)') as HTMLTextAreaElement;
  expect(input).toHaveFocus();
  expect(input.selectionStart).toBe(0);
  expect(input.selectionEnd).toBe(input.value.length);
});

it('saves named text across jobs and remounts, loads without applying, and deletes explicitly', async () => {
  const first = mount();
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: JSON.stringify(document) } });
  fireEvent.change(screen.getByLabelText('Preset name'), { target: { value: 'IPv6 review' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save new preset' }));
  expect(screen.getByText('Preset saved in this browser.')).toBeInTheDocument();
  expect(first.get).toHaveBeenCalledTimes(1);
  first.unmount();
  first.get.mockRestore();
  const second = mount('another-job');
  expect(screen.getByRole('option', { name: 'IPv6 review' })).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText('Saved presets'), { target: { value: 'IPv6 review' } });
  fireEvent.click(screen.getByRole('button', { name: 'Load preset text' }));
  expect(JSON.parse((screen.getByLabelText('Filter text (JSON)') as HTMLTextAreaElement).value)).toEqual(document);
  expect(screen.getByLabelText('Filter 1 payload only')).toBeChecked();
  expect(second.get).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole('button', { name: 'Apply text' }));
  await waitFor(() => expect(second.get).toHaveBeenCalledTimes(2));
  fireEvent.click(screen.getByRole('button', { name: 'Delete selected preset' }));
  expect(screen.queryByRole('option', { name: 'IPv6 review' })).not.toBeInTheDocument();
  second.unmount();
  second.get.mockRestore();
  mount();
  expect(screen.queryByRole('option', { name: 'IPv6 review' })).not.toBeInTheDocument();
});

it('requires explicit replacement for duplicate names and rejects invalid text before saving', () => {
  mount();
  fireEvent.change(screen.getByLabelText('Preset name'), { target: { value: 'Review' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save new preset' }));
  const original = localStorage.getItem(flowPresetKey('browser'));
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: JSON.stringify(document) } });
  fireEvent.click(screen.getByRole('button', { name: 'Save new preset' }));
  expect(screen.getByRole('alert')).toHaveTextContent('Name already exists');
  expect(localStorage.getItem(flowPresetKey('browser'))).toBe(original);
  fireEvent.click(screen.getByRole('button', { name: 'Replace named preset' }));
  expect(JSON.parse(JSON.parse(localStorage.getItem(flowPresetKey('browser'))!).presets[0].text)).toEqual(document);
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: '{}' } });
  fireEvent.click(screen.getByRole('button', { name: 'Replace named preset' }));
  expect(screen.getByRole('alert')).toHaveTextContent('Preset not saved');
  expect(JSON.parse(JSON.parse(localStorage.getItem(flowPresetKey('browser'))!).presets[0].text)).toEqual(document);
});

it.each(['corrupt', 'blocked', 'quota'] as const)('preserves existing storage and keeps text apply usable when storage is %s', async mode => {
  const key = flowPresetKey('browser');
  const original = mode === 'corrupt' ? '{broken' : JSON.stringify({ version: 1, presets: [] });
  localStorage.setItem(key, original);
  if (mode === 'blocked') vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('Storage blocked'); });
  mount();
  if (mode === 'quota') vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('Quota exceeded'); });
  fireEvent.change(screen.getByLabelText('Preset name'), { target: { value: 'New' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save new preset' }));
  expect(screen.getAllByRole('alert').some(element => element.textContent?.includes('Preset not saved'))).toBe(true);
  expect(screen.queryByText('Preset saved in this browser.')).not.toBeInTheDocument();
  if (mode !== 'blocked') expect(localStorage.getItem(key)).toBe(original);
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: JSON.stringify(document) } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply text' }));
  expect(screen.getByLabelText('Filter 1 endpoint IP or CIDR')).toHaveValue('2001:db8::/64');
});

it('does not discard another tab’s saved entries and caps named presets at 30', () => {
  mount();
  const text = JSON.stringify(document);
  const presets = Array.from({ length: 30 }, (_, i) => ({ name: `Preset ${i}`, text }));
  localStorage.setItem(flowPresetKey('browser'), JSON.stringify({ version: 1, presets }));
  fireEvent.change(screen.getByLabelText('Preset name'), { target: { value: 'Overflow' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save new preset' }));
  expect(screen.getByRole('alert')).toHaveTextContent('30 saved presets');
  expect(JSON.parse(localStorage.getItem(flowPresetKey('browser'))!).presets).toEqual(presets);
});

it('retains new text and focus when an old clipboard request rejects', async () => {
  let reject!: (error: Error) => void;
  vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText: () => new Promise((_resolve, fail) => { reject = fail; }) } });
  mount();
  fireEvent.click(screen.getByRole('button', { name: 'Copy filter text' }));
  fireEvent.change(screen.getByLabelText('Filter text (JSON)'), { target: { value: JSON.stringify(document) } });
  screen.getByLabelText('Preset name').focus();
  await act(async () => reject(new Error('Denied')));
  expect(screen.getByLabelText('Preset name')).toHaveFocus();
  expect(screen.queryByText(/Clipboard unavailable/)).not.toBeInTheDocument();
});

it('retires clipboard feedback when the builder changes the displayed text', async () => {
  let reject!: (error: Error) => void;
  vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText: () => new Promise((_resolve, fail) => { reject = fail; }) } });
  mount();
  fireEvent.click(screen.getByRole('button', { name: 'Copy filter text' }));
  fireEvent.change(screen.getByLabelText('Filter 1 protocol'), { target: { value: 'UDP' } });
  screen.getByLabelText('Filter 1 protocol').focus();
  await act(async () => reject(new Error('Denied')));
  expect(screen.getByLabelText('Filter 1 protocol')).toHaveFocus();
  expect(screen.queryByText(/Clipboard unavailable/)).not.toBeInTheDocument();
});

it.each(['apply', 'save'] as const)('a delayed clipboard success cannot replace newer %s feedback', async operation => {
  let resolve!: () => void;
  vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText: () => new Promise<void>(done => { resolve = done; }) } });
  mount();
  fireEvent.click(screen.getByRole('button', { name: 'Copy filter text' }));
  if (operation === 'apply') fireEvent.click(screen.getByRole('button', { name: 'Apply text' }));
  else {
    fireEvent.change(screen.getByLabelText('Preset name'), { target: { value: 'New' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save new preset' }));
  }
  await act(async () => resolve());
  expect(screen.getByText(operation === 'apply' ? 'Text filters applied.' : 'Preset saved in this browser.')).toBeInTheDocument();
  expect(screen.queryByText('Filter text copied.')).not.toBeInTheDocument();
});

it('scopes presets to the established account and retires editor state when identity changes', async () => {
  setAuthentication(null);
  let user = 'alice';
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => String(input).endsWith('/csrf')
    ? Response.json({ csrf_token: 'pre', account_login_enabled: true, setup_required: false, dev_login_enabled: false })
    : Response.json({ user: { id: user, username: user, role: 'ANALYST', active: true, must_change_password: false }, csrf_token: 'csrf', session_id: `session-${user}`, identity_scope: `user:${user}`, audit_available: true, auth_kind: 'session' })));
  await initializeAccountAuthentication();
  const view = mount();
  fireEvent.change(screen.getByLabelText('Preset name'), { target: { value: 'Alice filter' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save new preset' }));
  expect(localStorage.getItem(flowPresetKey('user:alice'))).toContain('Alice filter');
  user = 'bob';
  await act(async () => initializeAccountAuthentication());
  fireEvent.click(screen.getByText('Filter text & saved presets'));
  expect(screen.queryByRole('option', { name: 'Alice filter' })).not.toBeInTheDocument();
  expect(screen.getByLabelText('Preset name')).toHaveValue('');
  view.unmount();
  setAuthentication(null);
});
