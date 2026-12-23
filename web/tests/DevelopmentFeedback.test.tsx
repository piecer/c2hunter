import { onlineManager, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { FlowReviewPanel, JobFlowReviewPanel } from '../src/FlowReview';
import { ReportLanguageContext } from '../src/reportLanguageContext';
import { api, ApiError } from '../src/api';
import { readBoundedJSON } from '../src/investigationTransport';

const account = vi.hoisted(() => ({ epoch: 3, user: { id: 'inspector', active: true, role: 'ANALYST' } }));
vi.mock('../src/authentication', () => ({
  captureAuthentication: () => account, hasRole: () => true, currentAuthentication: () => true,
}));
const job = { id: 'job', dataset_id: 'sample', name: 'Test', status: 'COMPLETED', analysis: { module: 'c2' } };
const flow = { job_id: job.id, flow_id: 'f'.repeat(24), timestamp: '2026-01-01T00:00:00Z', source_ip: '10.0.0.1',
  destination_ip: '192.0.2.1', protocol: 'TCP', direction: 'OUTBOUND', service_port: 443,
  has_payload: true, payload_hash: 'a'.repeat(64) };
function candidateReview(client: QueryClient) {
  type Props = Parameters<typeof FlowReviewPanel>[0];
  const candidate: Pick<Props['candidate'], 'id' | 'job_id' | 'candidate_ip' | 'evidence'> = {
    id: 'candidate', job_id: job.id, candidate_ip: flow.destination_ip, evidence: [],
  };
  client.setQueryData(['candidate', candidate.id], candidate);
  const navigation: Pick<Props['navigation'], 'page' | 'entryKey' | 'flow' | 'flowEntryRetired' | 'retireFlowEntry' | 'changeFlow'> = {
    page: 1, entryKey: 'selected', flow: flow.flow_id, flowEntryRetired: () => false,
    retireFlowEntry: () => undefined, changeFlow: () => undefined,
  };
  return <FlowReviewPanel candidate={candidate as Props['candidate']} navigation={navigation as Props['navigation']}/>;
}

function renderReview(override = {}, language: 'en' | 'ko' = 'en', { candidateView = false, dataset = job.dataset_id } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  vi.spyOn(api, 'get').mockImplementation(async path => {
    if (path.includes('/flows?')) return { page: 1, page_size: 50, total: 1, items: [flow] };
    throw new Error('No additional data');
  });
  const post = vi.spyOn(api, 'post').mockImplementation(async (_url, payload) => ({
    label: { ...payload as object, id: 't1', flow_id: flow.flow_id, job_id: job.id, dataset_id: job.dataset_id,
      created_by: 'user:inspector', review_source: 'ACCOUNT', created_at: '2026-01-03T00:00:00Z',
      flow_snapshot: flow,
      development_sample: { schema: 'flow-feedback-v1', approval: 'LABEL_AND_SIGNATURE', split: 'DEVELOPMENT', revision: 'b'.repeat(64),
        signature: { version: 1, payload_hash: flow.payload_hash, protocol: 'TCP', direction: 'OUTBOUND', service_port: 443 } }, ...override }, signature: null,
  }));
  const source = { ...job, dataset_id: dataset };
  const candidate = candidateView ? candidateReview(client) : null;
  const view = (lang: 'en' | 'ko', visible = true) => <QueryClientProvider client={client}><MemoryRouter>
    <ReportLanguageContext.Provider value={lang}>
      {candidate ?? <JobFlowReviewPanel job={source} visible={visible} onInvestigate={() => undefined}/>}
    </ReportLanguageContext.Provider>
  </MemoryRouter></QueryClientProvider>;
  const { rerender } = render(view(language));
  return { post, show: (lang: 'en' | 'ko', visible = true) => rerender(view(lang, visible)) };
}

function setup(...args: Parameters<typeof renderReview>) {
  return renderReview(...args).post;
}

async function prepareApproval(language: 'en' | 'ko' = 'en') {
  fireEvent.click(await screen.findByLabelText(`Mark C2 ${flow.flow_id}`));
  fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: 'reviewed evidence' } });
  fireEvent.change(screen.getByLabelText('Confidence'), { target: { value: 'CONFIRMED' } });
  fireEvent.change(screen.getByLabelText(language === 'ko' ? '개발용 검토 자료' : 'Development corpus'), { target: { value: 'LABEL_AND_SIGNATURE' } });
}

function refusal(status: number, code: string, message: string) {
  return Object.assign(Object.create(ApiError.prototype) as ApiError, { status, code, message });
}

it.each([
  { language: 'en', failure: new TypeError('Failed to fetch'), warning: 'Save unconfirmed. Check the review history before retrying.' },
  { language: 'ko', failure: refusal(503, 'UNAVAILABLE', 'Unavailable'), warning: '저장 결과가 불명확합니다. 재시도 전에 판정 이력을 확인하세요.' },
  { language: 'en', failure: refusal(422, 'VALIDATION_ERROR', 'Invalid review'), warning: 'Invalid review' },
] as const)('keeps the draft and distinguishes $warning without opening history', async ({ language, failure, warning }) => {
  const read = vi.spyOn(api, 'boundedRequest').mockRejectedValue(new Error('History is closed'));
  const post = setup({}, language).mockRejectedValueOnce(failure);
  await prepareApproval(language);
  const reads = vi.mocked(api.get).mock.calls.slice();
  fireEvent.click(screen.getByRole('button', { name: 'Save C2 label' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(warning);
  expect(screen.getByLabelText('Analyst note')).toHaveValue('reviewed evidence');
  expect(screen.getByLabelText(language === 'ko' ? '개발용 검토 자료' : 'Development corpus')).toHaveValue('LABEL_AND_SIGNATURE');
  expect(screen.getByLabelText('Create payload signature')).not.toBeChecked();
  expect(screen.queryByText(/Development revision|개발용 자료 버전/)).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
  expect(vi.mocked(api.get).mock.calls).toEqual(reads);
  expect(read).not.toHaveBeenCalled();
});

it.each([
  { language: 'en', off: 'No development approval', explanation: /Create payload signature still applies/ },
  { language: 'ko', off: '개발용 편입 승인 안 함', explanation: /Create payload signature 설정은 그대로 적용됩니다/ },
] as const)('distinguishes development opt-out from operational signature creation in $language', async ({ language, off, explanation }) => {
  setup({}, language);
  fireEvent.click(await screen.findByLabelText(`Mark C2 ${flow.flow_id}`));
  expect(screen.getByLabelText('Create payload signature')).toBeChecked();
  expect(screen.getByRole('option', { name: off, selected: true })).toHaveValue('OFF');
  expect(screen.getByText(explanation)).toBeVisible();
});

it('drops both approval and signature when switching a C2 draft to UNKNOWN, not benign', async () => {
  const post = setup({ development_sample: null });
  await prepareApproval();
  expect(screen.getByLabelText('Development corpus')).toHaveValue('LABEL_AND_SIGNATURE');
  fireEvent.click(screen.getByLabelText(`Mark unknown ${flow.flow_id}`));
  expect(screen.getByText(/not a benign verdict or a reference label/)).toBeVisible();
  expect(screen.queryByLabelText('Development corpus')).toBeNull();
  expect(screen.queryByLabelText('Create payload signature')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Save UNKNOWN label' }));
  expect(await screen.findByText('UNKNOWN label saved.')).toBeVisible();
  expect(post).toHaveBeenCalledTimes(1);
  const body = post.mock.calls[0][1];
  expect(body).toMatchObject({ flow_id: flow.flow_id, verdict: 'UNKNOWN', note: 'reviewed evidence', create_signature: false, signature_description: '' });
  expect(body).not.toHaveProperty('development_review');
});

it('requires intentional approval, resets it on edits, and never activates a development signature', async () => {
  const post = setup();
  fireEvent.click(await screen.findByLabelText(`Mark C2 ${flow.flow_id}`));
  fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: 'checked the time window' } });
  const choice = screen.getByLabelText('Development corpus');
  expect(choice).toBeDisabled();
  fireEvent.change(screen.getByLabelText('Confidence'), { target: { value: 'CONFIRMED' } });
  expect(choice).toHaveValue('OFF');
  fireEvent.change(choice, { target: { value: 'LABEL_AND_SIGNATURE' } });
  expect(screen.getByLabelText('Create payload signature')).not.toBeChecked();
  expect(screen.getByLabelText('Create payload signature')).toBeDisabled();
  fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: 'verified evidence' } });
  expect(choice).toHaveValue('OFF');
  expect(post).not.toHaveBeenCalled();
  fireEvent.change(choice, { target: { value: 'LABEL_AND_SIGNATURE' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save C2 label' }));
  await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
  expect(post).toHaveBeenCalledWith('/analysis-jobs/job/flow-labels', {
    flow_id: flow.flow_id, verdict: 'C2', confidence: 'CONFIRMED', note: 'verified evidence',
    create_signature: false, signature_name: undefined, signature_description: '', development_review: 'LABEL_AND_SIGNATURE',
  });
  expect(await screen.findByText(/Development revision/)).toHaveTextContent('b'.repeat(64));
});

it.each([{ dataset_id: 'other' }, { created_at: 'invalid' }, { flow_snapshot: { ...flow, service_port: 80 } }])('rejects misattributed approval receipts: %j', async change => {
  const post = setup(change);
  fireEvent.click(await screen.findByLabelText(`Mark C2 ${flow.flow_id}`));
  fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: 'confirmed evidence' } });
  fireEvent.change(screen.getByLabelText('Confidence'), { target: { value: 'CONFIRMED' } });
  fireEvent.change(screen.getByLabelText('Development corpus'), { target: { value: 'LABEL_AND_SIGNATURE' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save C2 label' }));
  expect(await screen.findByText(/Save unconfirmed|Development revision/)).toHaveTextContent('Save unconfirmed');
  expect(post).toHaveBeenCalledTimes(1);
  expect(screen.getByLabelText('Analyst note')).toHaveValue('confirmed evidence');
});

it.each([
  { id: [] }, { id: 42 }, { id: '   ' },
  { dataset_id: [] }, { dataset_id: 42 }, { dataset_id: '   ' },
])('keeps the approval draft on an invalid receipt identity: %j', async change => {
  const read = vi.spyOn(api, 'boundedRequest').mockRejectedValue(new Error('History is closed'));
  const post = setup(change, 'en', { candidateView: 'dataset_id' in change });
  await prepareApproval();
  const reads = vi.mocked(api.get).mock.calls.slice();
  fireEvent.click(screen.getByRole('button', { name: 'Save C2 label' }));
  expect(await screen.findByText(/Save unconfirmed|Development revision/)).toHaveTextContent('Save unconfirmed');
  expect(screen.queryByText(/Development revision/)).toBeNull();
  expect(screen.getByLabelText('Analyst note')).toHaveValue('reviewed evidence');
  expect(screen.getByLabelText('Development corpus')).toHaveValue('LABEL_AND_SIGNATURE');
  expect(post).toHaveBeenCalledTimes(1);
  expect(vi.mocked(api.get).mock.calls).toEqual(reads);
  expect(read).not.toHaveBeenCalled();
});

function decision(i: number) {
  return { id: `review-${i}`, job_id: job.id, flow_id: flow.flow_id, dataset_id: job.dataset_id,
    verdict: 'BENIGN', confidence: 'CONFIRMED', note: `evidence ${i}`, created_by: 'user:inspector',
    review_source: 'ACCOUNT', created_at: '2026-01-03T00:00:00Z',
    flow_snapshot: { sensor_id: 'sample-sensor', timestamp: flow.timestamp },
    development_sample: { schema: 'flow-feedback-v1', split: 'DEVELOPMENT', approval: 'LABEL', signature: null, revision: i.toString(16).padStart(64, '0') } };
}

const emptyHistory = { page: 1, page_size: 5, total: 0, items: [] };
const savedHistory = { ...emptyHistory, total: 1, items: [decision(1)] };
const historyPath = '/analysis-jobs/job/flow-labels?development_only=true&page=1&page_size=5';

async function saveReviewedLabel() {
  fireEvent.click(await screen.findByLabelText(`Mark benign ${flow.flow_id}`));
  fireEvent.change(screen.getByLabelText('Analyst note'), { target: { value: decision(1).note } });
  fireEvent.change(screen.getByLabelText('Confidence'), { target: { value: 'CONFIRMED' } });
  fireEvent.change(screen.getByLabelText('Development corpus'), { target: { value: 'LABEL' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save BENIGN label' }));
}

it.each([true, false])('translates the saved revision in place (visible: %s)', async visible => {
  const read = vi.spyOn(api, 'boundedRequest').mockRejectedValue(new Error('History is closed'));
  const { post, show } = renderReview({ ...decision(1), flow_snapshot: flow });
  const revision = decision(1).development_sample.revision;
  await saveReviewedLabel();
  expect(await screen.findByText(`Development revision · ${revision}`)).toBeVisible();
  const reads = vi.mocked(api.get).mock.calls.slice();
  show('en', visible);
  show('ko', visible);
  expect(screen.getByText(/Development revision|개발용 자료 버전/)).toHaveTextContent(`개발용 자료 버전 · ${revision}`);
  expect(screen.queryByText(/Development revision/)).toBeNull();
  show('en');
  expect(screen.getByText(`Development revision · ${revision}`)).toBeVisible();
  fireEvent.click(screen.getByLabelText(`Mark benign ${flow.flow_id}`));
  show('ko');
  expect(screen.queryByText(/Development revision|개발용 자료 버전/)).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
  expect(vi.mocked(api.get).mock.calls).toEqual(reads);
  expect(read).not.toHaveBeenCalled();
});

it.each([
  { visible: true, outcome: 'malformed receipt' },
  { visible: false, outcome: 'lost response' },
])('translates an unconfirmed save in place and keeps the draft: $outcome', async ({ visible, outcome }) => {
  const read = vi.spyOn(api, 'boundedRequest').mockRejectedValue(new Error('History is closed'));
  const { post, show } = renderReview({ id: '   ' }, 'ko');
  if (outcome === 'lost response') post.mockRejectedValueOnce(new TypeError('Failed to fetch'));
  await prepareApproval('ko');
  const reads = vi.mocked(api.get).mock.calls.slice();
  fireEvent.click(screen.getByRole('button', { name: 'Save C2 label' }));
  const warning = '저장 결과가 불명확합니다. 재시도 전에 판정 이력을 확인하세요.';
  expect(await screen.findByRole('alert')).toHaveTextContent(warning);
  show('ko', visible);
  if (!visible) expect(screen.getByText(`Draft retained for ${flow.flow_id}.`)).toBeVisible();
  show('en', visible);
  expect(screen.getByRole('alert')).toHaveTextContent('Save unconfirmed. Check the review history before retrying.');
  expect(screen.queryByText(warning)).toBeNull();
  show('ko');
  expect(screen.getByRole('alert')).toHaveTextContent(warning);
  expect(screen.getByLabelText('Analyst note')).toHaveValue('reviewed evidence');
  expect(screen.getByLabelText('개발용 검토 자료')).toHaveValue('LABEL_AND_SIGNATURE');
  fireEvent.click(screen.getByLabelText(`Mark benign ${flow.flow_id}`));
  show('en');
  expect(screen.queryByRole('alert')).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
  expect(vi.mocked(api.get).mock.calls).toEqual(reads);
  expect(read).not.toHaveBeenCalled();
});

it.each(['lost', 'misattributed', 'success', 'refused', 'recheck failed'])('reconciles open history after a save: %s', async outcome => {
  const read = vi.spyOn(api, 'boundedRequest').mockResolvedValueOnce(emptyHistory).mockResolvedValue(savedHistory);
  const post = setup({ ...decision(1), flow_snapshot: flow, dataset_id: outcome === 'misattributed' ? 'other' : job.dataset_id });
  if (outcome === 'lost') post.mockRejectedValueOnce(new TypeError('Failed to fetch'));
  if (outcome === 'refused') post.mockRejectedValueOnce(refusal(422, 'VALIDATION_ERROR', 'Invalid review'));
  if (outcome === 'recheck failed') {
    post.mockRejectedValueOnce(refusal(503, 'UNAVAILABLE', 'Unavailable'));
    read.mockRejectedValueOnce(new TypeError('Failed to fetch'));
  }
  fireEvent.click(await screen.findByRole('button', { name: 'Approved development history' }));
  expect(await screen.findByText('Revisions 0–0 / 0')).toBeVisible();
  const reads = vi.mocked(api.get).mock.calls.slice();
  await saveReviewedLabel();
  if (outcome === 'success') {
    expect(await screen.findByText(/Development revision/)).toHaveTextContent(decision(1).development_sample.revision);
  } else {
    expect(await screen.findByText(outcome === 'refused' ? /Invalid review/ : /Save unconfirmed/)).toBeVisible();
    expect(screen.getByLabelText('Analyst note')).toHaveValue(decision(1).note);
    expect(screen.queryByText(/Development revision/)).toBeNull();
    expect(vi.mocked(api.get).mock.calls).toEqual(reads);
  }
  if (outcome === 'refused') {
    expect(screen.getByText('Revisions 0–0 / 0')).toBeVisible();
  } else {
    if (outcome === 'recheck failed') expect(await screen.findByText('Approval history could not be verified.')).toBeVisible();
    else expect(await screen.findByText(decision(1).development_sample.revision)).toBeVisible();
    expect(screen.queryByText('Revisions 0–0 / 0')).toBeNull();
  }
  expect(read.mock.calls.map(([url]) => url)).toEqual(outcome === 'refused' ? [historyPath] : [historyPath, historyPath]);
  expect(post).toHaveBeenCalledTimes(1);
});

it.each(['success', 'lost'])('replaces a pending first history read across a save: %s', async outcome => {
  let release!: (page: typeof emptyHistory) => void;
  const early = new Promise<typeof emptyHistory>(resolve => { release = resolve; });
  const read = vi.spyOn(api, 'boundedRequest').mockReturnValueOnce(early).mockResolvedValue(savedHistory);
  const post = setup({ ...decision(1), flow_snapshot: flow });
  if (outcome === 'lost') post.mockRejectedValueOnce(new TypeError('Failed to fetch'));
  fireEvent.click(await screen.findByRole('button', { name: 'Approved development history' }));
  expect(await screen.findByText('Reading approvals…')).toBeVisible();
  expect(read).toHaveBeenCalledTimes(1);
  await saveReviewedLabel();
  expect(await screen.findByText(outcome === 'lost' ? /Save unconfirmed/ : /Development revision/)).toBeVisible();
  const beforeRelease = read.mock.calls.map(([url]) => url);
  await act(async () => { release(emptyHistory); await early; });
  expect(beforeRelease).toEqual([historyPath, historyPath]);
  expect(await screen.findByText('Revisions 1–1 / 1')).toBeVisible();
  expect(screen.getByText(decision(1).development_sample.revision)).toBeVisible();
  expect(screen.queryByText('Revisions 0–0 / 0')).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
});

it('withholds the previous count while a post-save history read is paused offline', async () => {
  const online = onlineManager.isOnline();
  const read = vi.spyOn(api, 'boundedRequest').mockResolvedValueOnce(emptyHistory).mockResolvedValue(savedHistory);
  const post = setup().mockImplementationOnce(async () => {
    onlineManager.setOnline(false);
    throw new TypeError('Failed to fetch');
  });
  fireEvent.click(await screen.findByRole('button', { name: 'Approved development history' }));
  expect(await screen.findByText('Revisions 0–0 / 0')).toBeVisible();
  try {
    await saveReviewedLabel();
    expect(await screen.findByText(/Save unconfirmed/)).toBeVisible();
    expect(screen.queryByText('Revisions 0–0 / 0')).toBeNull();
    expect(screen.getByText('Approval history refresh paused.')).toBeVisible();
    expect(read).toHaveBeenCalledTimes(1);
  } finally {
    await act(async () => { onlineManager.setOnline(online); });
  }
  expect(await screen.findByText('Revisions 1–1 / 1')).toBeVisible();
  expect(read).toHaveBeenCalledTimes(2);
  expect(post).toHaveBeenCalledTimes(1);
});

it('reads a full page of maximum-length multilingual approvals through the bounded transport', async () => {
  const note = '🔍'.repeat(5000);
  const read = vi.spyOn(api, 'boundedRequest').mockImplementation(async path => {
    const size = Number(new URL(path, 'https://example.invalid').searchParams.get('page_size'));
    const items = Array.from({ length: size }, (_, i) => ({ ...decision(i), note }));
    return readBoundedJSON(Response.json({ page: 1, page_size: size, total: size, items }));
  });
  setup();
  fireEvent.click(await screen.findByRole('button', { name: 'Approved development history' }));
  expect(await screen.findByText(decision(0).development_sample.revision)).toBeVisible();
  expect(read).toHaveBeenCalledTimes(1);
});

it('pages historical approvals explicitly without treating them as current ground truth', async () => {
  const read = vi.spyOn(api, 'boundedRequest').mockImplementation(async path => {
    const page = Number(new URL(path, 'https://example.invalid').searchParams.get('page'));
    return { page, page_size: 5, total: 21, items: Array.from({ length: page < 5 ? 5 : 1 }, (_, i) => decision((page - 1) * 5 + i)) };
  });
  const post = setup();
  const open = await screen.findByRole('button', { name: 'Approved development history' });
  expect(read).not.toHaveBeenCalled();
  fireEvent.click(open);
  for (const first of [0, 5, 10, 15]) {
    if (first) fireEvent.click(screen.getByRole('button', { name: 'Next revisions' }));
    expect(await screen.findByText(`evidence ${first}`)).toBeVisible();
    for (let i = first; i < first + 5; i++) expect(screen.getByText(`evidence ${i}`)).toBeVisible();
  }
  expect(screen.queryByText('evidence 20')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Next revisions' }));
  expect(await screen.findByText('evidence 20')).toBeVisible();
  expect(screen.getByText(decision(20).development_sample.revision)).toBeVisible();
  expect(screen.queryByText('evidence 19')).not.toBeInTheDocument();
  expect(read.mock.calls.map(([path]) => path)).toEqual([1, 2, 3, 4, 5].map(page => `/analysis-jobs/job/flow-labels?development_only=true&page=${page}&page_size=5`));
  expect(post).not.toHaveBeenCalled();
});

it('withholds history even when the returned dataset matches a blank source identity', async () => {
  const dataset = '   ';
  vi.spyOn(api, 'boundedRequest').mockResolvedValue({ ...savedHistory, items: [{ ...decision(1), dataset_id: dataset }] });
  setup({}, 'en', { dataset });
  fireEvent.click(await screen.findByRole('button', { name: 'Approved development history' }));
  expect(await screen.findByText(/Approval history could not be verified|Historical approvals only/)).toHaveTextContent('Approval history could not be verified.');
  expect(screen.queryByText(decision(1).note)).toBeNull();
});

it.each([
  { job_id: 'other' }, { verdict: 'UNKNOWN' }, { review_source: 'PRINCIPAL' }, { dataset_id: 'other' }, { development_sample: null },
  { id: [] }, { id: 42 }, { id: '   ' }, { id: undefined },
])('withholds an invalid approval page: %j', async change => {
  vi.spyOn(api, 'boundedRequest').mockResolvedValue({ page: 1, page_size: 5, total: 2, items: [decision(0), { ...decision(1), ...change }] });
  setup();
  fireEvent.click(await screen.findByRole('button', { name: 'Approved development history' }));
  expect(await screen.findByText('Approval history could not be verified.')).toBeVisible();
  expect(screen.queryByText('evidence 0')).not.toBeInTheDocument();
});
