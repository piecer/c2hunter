import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import App from '../src/App';

const responses: Record<string, unknown> = {
  '/api/v1/ai-capabilities': { available: true, remote: false, provider: 'fake', model_name: 'test', destination: null },
  '/api/v1/ai-runs/ai-run-1': { id: 'ai-run-1', analysis_job_id: 'job-1', status: 'COMPLETED', candidate_count: 1, created_at: '2026-07-20T10:11:00Z' },
  '/api/v1/dashboard': {
    generated_at: '2026-07-20T10:10:00Z',
    fleet: { total: 3, online: 2, offline: 1, degraded: 0, dropped_packets: 6 },
    analyses: { total: 4, active: 1, completed_24h: 2, failed_24h: 1, partially_completed_24h: 1, by_status: { WAITING_FOR_SENSOR: 0, CAPTURING: 0, UPLOADING: 0, INGESTING: 0, ANALYZING: 1 } },
    candidates: { total: 5, communication_status: 2, critical: 1, high: 1, medium: 2, low: 1, new_24h: 3, needs_review: 2, in_review: 1, action_required: 1, done: 1 },
    candidate_trend: [{ hour: '07:00', count: 0 }, { hour: '08:00', count: 1 }, { hour: '09:00', count: 0 }, { hour: '10:00', count: 2 }],
    priority_candidates: [
      { id: 'candidate-new', job_id: 'job-1', candidate_ip: '203.0.113.20', score: 65, severity: 'MEDIUM', last_seen: '2026-07-20T10:09:00Z', evidence_count: 1 },
      { id: 'candidate-1', job_id: 'job-1', candidate_ip: '203.0.113.9', score: 91, severity: 'CRITICAL', last_seen: '2026-07-20T10:05:00Z', evidence_count: 2 },
    ],
    recent_analyses: [{ id: 'job-1', name: 'Investigation', status: 'COMPLETED', created_at: '2026-07-20T10:00:00Z', candidate_count: 2, packet_count: 100, flow_count: 50 }],
    sensor_quality: [{ sensor_id: 'sensor-b', name: 'Sensor B', status: 'OFFLINE', received_packets: 94, dropped_packets: 6, drop_rate_percent: 6, last_heartbeat_at: '2026-07-20T09:00:00Z', last_error: 'capture stopped' }],
    attention: [
      { kind: 'OFFLINE_SENSOR', severity: 'HIGH', title: 'Sensor B 오프라인', detail: '마지막 heartbeat를 확인하세요.', href: '/sensors/sensor-b' },
      { kind: 'CRITICAL_CANDIDATE', severity: 'CRITICAL', title: '203.0.113.9 조사 필요', detail: '점수 91 · CRITICAL', href: '/candidates/candidate-1' },
    ],
  },
  '/api/v1/analysis-jobs': { items: [{ id: 'job-1', name: 'Investigation', description: 'Initial note', status: 'COMPLETED', source_type: 'PCAP_UPLOAD', source: { filename: 'capture.pcap', size_bytes: 2048 }, created_at: '2026-07-20T10:10:00Z', start_time: '2026-07-20T10:00:00Z', end_time: '2026-07-20T10:05:00Z', packet_count: 100, flow_count: 50, candidate_count: 2 }] },
  '/api/v1/sensors': { items: [{ sensor_id: 'sensor-a', name: 'Sensor A', status: 'ONLINE', last_heartbeat: '2026-07-20T10:00:00Z', interfaces: [{ name: 'eth0', direction: 'INBOUND' }], version: '0.1.0', cpu_percent: 10, memory_percent: 20, disk_percent: 30, received_packets: 1000, dropped_packets: 2 }, { sensor_id: 'sensor-b', name: 'Sensor B', status: 'ONLINE', interfaces: [{ name: 'eth1', direction: 'OUTBOUND' }] }] },
  '/api/v1/analysis-jobs/job-1': { id: 'job-1', dataset_id: 'dataset-1', name: 'Investigation', status: 'ANALYZING', sensor_ids: ['sensor-a'], internal_networks: ['10.0.0.0/8'], capture: { max_packets: 2000, directions: ['OUTBOUND'] }, analysis: { profile: 'ddos_botnet', minimum_candidate_score: 60 }, transitions: [{ to_status: 'CREATED', occurred_at: '2026-07-20T10:00:00Z', reason: 'analysis requested' }], packet_count: 100, flow_count: 50, candidate_count: 1 },
  '/api/v1/analysis-jobs/job-1/candidates?page=1&page_size=25&minimum_score=0&sort=-score': { page: 1, page_size: 25, total: 1, items: [{ id: 'candidate-1', job_id: 'job-1', candidate_ip: '203.0.113.9', score: 80, severity: 'HIGH', hosts: ['10.0.0.5'], sensors: ['sensor-a'], first_seen: '2026-07-20T10:00:00Z', last_seen: '2026-07-20T10:05:00Z', evidence: [{ type: 'PERIODIC_BEACON', detector: 'periodic_beacon', contribution: 15, description: 'Periodic traffic' }] }] },
  '/api/v1/candidates': { items: [{ id: 'candidate-1', job_id: 'job-1', candidate_ip: '203.0.113.9', score: 80, severity: 'HIGH', occurrence_count: 3, duplicate_count: 2, workflow_status: 'NEEDS_REVIEW', action_status: 'NOT_REQUIRED', hosts: ['10.0.0.5'], sensors: ['sensor-a'], first_seen: '2026-07-20T10:00:00Z', last_seen: '2026-07-20T10:05:00Z', evidence: [{ type: 'PERIODIC_BEACON', detector: 'periodic_beacon', contribution: 15, description: 'Periodic traffic' }], ti_assessment: { status: 'COMPLETED', signal: 'POSITIVE', configured_providers: 3, successful_providers: 3, positive_providers: 3, virustotal_malicious: 8, virustotal_suspicious: 2, abuse_confidence_score: 91, misp_event_count: 1, fetched_at: '2026-07-20T10:09:00Z' } }], workflow_counts: { needs_review: 1, in_review: 2, action_required: 3, action_in_progress: 4, action_completed: 5, false_positive: 6, done: 11 } },
  '/api/v1/candidates/candidate-1': { id: 'candidate-1', job_id: 'job-1', candidate_ip: '203.0.113.9', score: 80, severity: 'HIGH', hosts: ['10.0.0.5'], sensors: ['sensor-a'], protocols: ['TCP'], ports: [443], domains: ['c2.example'], first_seen: '2026-07-20T10:00:00Z', last_seen: '2026-07-20T10:05:00Z', flow_count: 5, packet_count: 20, byte_count: 2048, traffic_buckets: [{ start: '2026-07-20T10:00:00Z', flows: 5, packets: 20, bytes: 2048 }], evidence: [{ type: 'PERIODIC_BEACON', detector: 'periodic_beacon', version: '1.0.0', raw_score: 15, contribution: 15, confidence: 0.9, description: 'Periodic traffic', hosts: ['10.0.0.5'], sensors: ['sensor-a'], metrics: { sample_count: 7, period_seconds: 30 } }], adjustments: [{ kind: 'SINGLE_HOST', points: -20, explanation: 'Single internal host observed' }] },
  '/api/v1/analysis-jobs/job-1/flows?candidate_ip=203.0.113.9&page=1&page_size=50&analysis_scope=true': { items: [{ flow_id: '0123456789abcdef01234567', job_id: 'job-1', sensor_id: 'sensor-a', timestamp: '2026-07-20T10:00:00Z', source_ip: '10.0.0.5', destination_ip: '203.0.113.9', source_port: 51000, destination_port: 443, internal_ip: '10.0.0.5', external_ip: '203.0.113.9', service_port: 443, protocol: 'TCP', direction: 'OUTBOUND', packet_count: 2, total_bytes: 128, payload_hash: '8a62e967fcd6dfa5d75308c37808b4668a7faf1cdb06e09ac0a7161827603887', payload_prefix_hash: '8a62e967fcd6dfa5d75308c37808b4668a7faf1cdb06e09ac0a7161827603887', payload_length: 6, payload_entropy: 2.585, payload_printable_ratio: 1, payload_simhash: 'e627bf19152d67b3', payload_feature_version: '1', has_payload: true, current_label: null }], page: 1, page_size: 50, total: 1 },
  '/api/v1/analysis-jobs/job-1/flows/0123456789abcdef01234567/payload-preview': { flow_id: '0123456789abcdef01234567', payload_hex: '626561636f6e', payload_ascii: 'beacon', sample_bytes: 6, payload_length: 6, truncated: false, payload_hash: '8a62e967fcd6dfa5d75308c37808b4668a7faf1cdb06e09ac0a7161827603887' },
  '/api/v1/payload-signatures?page_size=200': { items: [{ id: 'signature-1', name: 'TCP beacon payload', description: 'Confirmed implant beacon', version: 1, enabled: true, source_job_id: 'job-1', source_flow_id: '0123456789abcdef01234567', source_label_id: 'label-1', protocol: 'TCP', direction: 'OUTBOUND', service_port: 443, payload_hash: '8a62e967fcd6dfa5d75308c37808b4668a7faf1cdb06e09ac0a7161827603887', payload_prefix_hash: '8a62e967fcd6dfa5d75308c37808b4668a7faf1cdb06e09ac0a7161827603887', payload_length: 6, payload_entropy: 2.585, payload_printable_ratio: 1, payload_simhash: 'e627bf19152d67b3', payload_feature_version: '1', length_tolerance_ratio: 0.15, entropy_tolerance: 0.75, simhash_max_distance: 8, created_by: 'analyst', created_at: '2026-07-20T10:06:00Z', updated_at: '2026-07-20T10:06:00Z' }] },
  '/api/v1/allowlist': { items: [] },
};
responses['/api/v1/payload-signatures?page=1&page_size=10'] = responses['/api/v1/payload-signatures?page_size=200'];
responses['/api/v1/allowlist?page=1&page_size=10'] = responses['/api/v1/allowlist'];
responses['/api/v1/analysis-jobs/job-1/flows?page=1&page_size=50&include_filter=%7B%22has_payload%22%3Atrue%7D'] =
  responses['/api/v1/analysis-jobs/job-1/flows?candidate_ip=203.0.113.9&page=1&page_size=50&analysis_scope=true'];
responses['/api/v1/candidates?page=1&page_size=50&minimum_score=0&sort=-last_seen'] =
  responses['/api/v1/candidates'];
responses['/api/v1/sensor-pcaps?analysis_job_id=job-1&page=1&page_size=50'] = { items: [], total: 0, page: 1, page_size: 50 };
responses['/api/v1/analysis-jobs/job-1/ai-runs'] = {
  items: [{ id: 'ai-run-1', analysis_job_id: 'job-1', status: 'COMPLETED', candidate_count: 1, created_at: '2026-07-20T10:11:00Z' }],
  total: 1,
};
responses['/api/v1/ai-runs/ai-run-1/assessments'] = {
  items: [{
    id: 'assessment-1', candidate_id: 'candidate-1', external_ip: '203.0.113.9', review_priority: 55,
    assessment: {
      candidate: { external_ip: '203.0.113.9', verdict: 'SUSPICIOUS', confidence: 0.75, summary_ko: '주기 통신 근거를 검토해야 합니다.', summary_en: 'Review periodic traffic evidence.' },
      supporting_factors: [{ title: 'Periodic traffic', evidence_ids: ['E-C2H-candidate-1-01'], explanation: 'Repeated timing', strength: 'HIGH' }],
      counter_factors: [], missing_information: ['Local reputation'], recommended_actions: [], stable_detection_features: [], limitations: [],
    },
  }],
  total: 1,
};

responses['/api/v1/ai-assessments/assessment-1/artifacts'] = {
  items: [
    { id: 'artifact-hunt', artifact_type: 'SPLUNK_HUNT', validation_status: 'VALID', approved_status: 'PENDING', content: { purpose: 'Inspect candidate communication', spl: 'index=c2hunter earliest=-15m dst_ip="203.0.113.9" | table _time,dst_ip' } },
    { id: 'artifact-detection', artifact_type: 'SPLUNK_DETECTION', validation_status: 'VALID', approved_status: 'APPROVED', content: { purpose: 'Detect repeated communication', spl: 'index=c2hunter earliest=-10m | stats count by dst_ip' } },
    { id: 'artifact-misp', artifact_type: 'MISP_DRAFT', validation_status: 'VALID', approved_status: 'PENDING', content: { Event: { info: 'C2Hunter suspected candidate', published: false, Attribute: [{ type: 'ip-dst', value: '203.0.113.9', to_ids: false }] } } },
  ],
  total: 3,
};

responses['/api/v1/ai-assessments/assessment-1/feedback'] = {
  items: [{ id: 'feedback-1', verdict: 'CONFIRM_C2', corrected_confidence: 0.95, note: 'Confirmed from passive endpoint telemetry', created_by: 'alice', created_at: '2026-07-20T10:20:00Z' }],
  total: 1,
};

const shadowRun = {
  id: 'shadow-1', analysis_job_id: 'job-1', status: 'COMPLETED', candidate_count: 2, created_at: '2026-07-20T10:11:00Z', discovery_mode: 'shadow',
  selection_summary: { version: 'behavior-selection-v1', candidate_pool_count: 31, selected_count: 2, omitted_count: 29, discovery_candidate_count: 10, discovery_selected_count: 1, rule_free_selected_count: 1, reserved_discovery_slots: 1, warnings: ['DISCOVERY_COVERAGE_LIMITED'] },
};

function renderAt(route: string, handler?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>, client = new QueryClient({ defaultOptions: { queries: { retry: false } } })) {
  localStorage.setItem('c2hunter-token', 'token');
  vi.stubGlobal('fetch', vi.fn(handler ?? (async (input: RequestInfo | URL) => {
    const path = String(input);
    return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404, headers: { 'content-type': 'application/json' } });
  })));
  return render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[route]}><App /></MemoryRouter></QueryClientProvider>);
}

describe('C2Hunter UI', () => {
  it('automatically recovers C2 run detail polling after a transient failure', async () => {
    // Only polling clocks are fake; HTTP body reads and React notifications settle normally.
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const running = { ...shadowRun, status: 'RUNNING', progress_percent: 30, selection_summary: undefined };
    let detailReads = 0;
    const view = renderAt('/analyses/job-1', async input => {
      const path = String(input);
      if (path.endsWith('/job-1/ai-runs')) return Response.json({ items: [running] });
      if (path.endsWith('/ai-runs/shadow-1')) {
        detailReads++;
        if (detailReads === 2) return Response.json({ error: { message: 'temporary detail failure' } }, { status: 503 });
        return Response.json(detailReads === 1 ? running : { ...shadowRun, progress_percent: 100 });
      }
      return Response.json(responses[path] ?? { items: [] });
    }, client);
    try {
      await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
      const panel = await screen.findByRole('region', { name: 'AI C2 분석' });
      await waitFor(() => expect(client.getQueryData(['ai-run', 'shadow-1'])).toMatchObject({ status: 'RUNNING' }));
      expect(within(panel).getByRole('progressbar', { name: 'AI analysis progress' })).toHaveAttribute('value', '30');
      await act(async () => { await client.invalidateQueries({ queryKey: ['ai-run', 'shadow-1'] }); });
      expect(await within(panel).findByRole('alert')).toHaveTextContent('temporary detail failure');
      await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
      await waitFor(() => expect(detailReads).toBe(3));
      await waitFor(() => expect(within(panel).getByRole('progressbar', { name: 'AI analysis progress' })).toHaveAttribute('value', '100'));
      expect(within(panel).getByText('COMPLETED')).toBeInTheDocument();
      expect(within(panel).queryByRole('alert')).not.toBeInTheDocument();
      expect(within(panel).getByText('후보 풀 31 · 선택 2 · 미선택 29')).toBeInTheDocument();
      await act(async () => { await vi.advanceTimersByTimeAsync(6000); });
      expect(detailReads).toBe(3);
    } finally {
      view.unmount();
      client.clear();
      vi.useRealTimers();
    }
  });

  it('keeps a terminal C2 list status ahead of cached or late running details', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const running = { ...shadowRun, status: 'RUNNING', progress_percent: 30, selection_summary: undefined };
    let listed = running;
    let detailReads = 0;
    let releaseLate!: (response: Response) => void;
    const late = new Promise<Response>(resolve => { releaseLate = resolve; });
    const view = renderAt('/analyses/job-1', async input => {
      const path = String(input);
      if (path.endsWith('/job-1/ai-runs')) return Response.json({ items: [listed] });
      if (path.endsWith('/ai-runs/shadow-1')) {
        detailReads++;
        if (detailReads === 2) return Response.json({ error: { message: 'temporary detail failure' } }, { status: 503 });
        if (detailReads === 3) return late;
        return Response.json(detailReads === 1 ? running : { ...shadowRun, progress_percent: 100 });
      }
      return Response.json(responses[path] ?? { items: [] });
    }, client);
    try {
      await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
      const panel = await screen.findByRole('region', { name: 'AI C2 분석' });
      await waitFor(() => expect(client.getQueryData(['ai-run', 'shadow-1'])).toMatchObject({ status: 'RUNNING' }));
      await act(async () => { await client.invalidateQueries({ queryKey: ['ai-run', 'shadow-1'] }); });
      expect(await within(panel).findByRole('alert')).toHaveTextContent('temporary detail failure');
      listed = { ...running, status: 'COMPLETED', progress_percent: 100 };
      await act(async () => { await client.invalidateQueries({ queryKey: ['ai-runs', 'job-1'] }); });
      await waitFor(() => expect(within(panel).getByRole('progressbar', { name: 'AI analysis progress' })).toHaveAttribute('value', '100'));
      expect(within(panel).getByText('COMPLETED')).toBeInTheDocument();
      await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
      expect(detailReads).toBe(3);
      await act(async () => { releaseLate(Response.json(running)); });
      await waitFor(() => expect(within(panel).queryByRole('alert')).not.toBeInTheDocument());
      expect(within(panel).getByRole('progressbar', { name: 'AI analysis progress' })).toHaveAttribute('value', '100');
      expect(within(panel).queryByText('RUNNING')).not.toBeInTheDocument();
      await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
      expect(await within(panel).findByText('후보 풀 31 · 선택 2 · 미선택 29')).toBeInTheDocument();
      expect(detailReads).toBe(4);
      await act(async () => { await vi.advanceTimersByTimeAsync(6000); });
      expect(detailReads).toBe(4);
    } finally {
      view.unmount();
      client.clear();
      vi.useRealTimers();
    }
  });

  it.each(['empty', 'partial', 'pending-empty', 'pending-partial', 'initial-pending'])(
    'fetches authoritative C2 assessments at terminal transition after %s responses', async schedule => {
      vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
      const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
      const running = { ...shadowRun, status: 'RUNNING', progress_percent: 30, selection_summary: undefined };
      const base = (responses['/api/v1/ai-runs/ai-run-1/assessments'] as { items: Record<string, unknown>[] }).items[0];
      const partial = { ...base, id: 'partial-assessment', external_ip: 'partial-result' };
      const finalRows = [{ ...base, id: 'final-assessment', external_ip: 'authoritative-result' }];
      const staleRows = [{ ...base, id: 'stale-assessment', external_ip: 'late-stale-result' }];
      const initialRows = schedule.includes('partial') ? [partial] : [];
      const initialPending = schedule === 'initial-pending';
      const pendingRefetch = schedule.startsWith('pending-');
      let completed = false;
      let assessmentReads = 0;
      let releaseLate!: (response: Response) => void;
      const late = new Promise<Response>(resolve => { releaseLate = resolve; });
      const view = renderAt('/analyses/job-1', async input => {
        const path = String(input);
        if (path.endsWith('/job-1/ai-runs')) return Response.json({ items: [running] });
        if (path.endsWith('/ai-runs/shadow-1')) return Response.json(completed ? { ...shadowRun, progress_percent: 100 } : running);
        if (path.endsWith('/shadow-1/assessments')) {
          assessmentReads++;
          if (!completed && (initialPending || (pendingRefetch && assessmentReads === 2))) return late;
          return Response.json({ items: completed ? finalRows : initialRows });
        }
        return Response.json(responses[path] ?? { items: [] });
      }, client);
      try {
        await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
        const panel = await screen.findByRole('region', { name: 'AI C2 분석' });
        await waitFor(() => expect(assessmentReads).toBe(1));
        await waitFor(() => expect(client.getQueryData(['ai-run', 'shadow-1'])).toMatchObject({ status: 'RUNNING' }));
        if (!initialPending) {
          // Exercise a real successful fetch, not a pre-seeded assessment cache.
          await waitFor(() => expect(client.getQueriesData({ queryKey: ['ai-assessments', 'shadow-1'] }).some(([, data]) => data !== undefined)).toBe(true));
          if (initialRows.length) expect(await within(panel).findByText('partial-result')).toBeInTheDocument();
        }
        if (pendingRefetch) {
          act(() => { void client.invalidateQueries({ queryKey: ['ai-assessments', 'shadow-1'] }); });
          await waitFor(() => expect(assessmentReads).toBe(2));
        }
        // Complete the parent between child polling ticks; never invalidate the child here.
        completed = true;
        await act(async () => { await client.invalidateQueries({ queryKey: ['ai-run', 'shadow-1'] }); });
        await waitFor(() => expect(within(panel).getByText('COMPLETED')).toBeInTheDocument());
        expect(await within(panel).findByText('authoritative-result')).toBeInTheDocument();
        expect(assessmentReads).toBe(pendingRefetch ? 3 : 2);
        expect(within(panel).queryByText('partial-result')).not.toBeInTheDocument();
        if (initialPending || pendingRefetch) {
          await act(async () => { releaseLate(Response.json({ items: staleRows })); });
          await waitFor(() => expect(client.isFetching({ queryKey: ['ai-assessments', 'shadow-1'] })).toBe(0));
          expect(within(panel).getByText('authoritative-result')).toBeInTheDocument();
          expect(within(panel).queryByText('late-stale-result')).not.toBeInTheDocument();
        }
        await act(async () => { await vi.advanceTimersByTimeAsync(6000); });
        expect(assessmentReads).toBe(pendingRefetch ? 3 : 2);
      } finally {
        view.unmount();
        client.clear();
        vi.useRealTimers();
      }
    },
  );

  it('keeps C2 discovery opt-in and sends the selected mode, cap and language', async () => {
    const posts: Record<string, unknown>[] = [];
    renderAt('/analyses/job-1', async (input, init) => {
      const path = String(input);
      if (path.endsWith('/ai-capabilities')) return Response.json({ available: true, remote: false });
      if (init?.method === 'POST' && path.endsWith('/ai-runs')) {
        posts.push(JSON.parse(String(init.body)));
        return Response.json({ id: 'new-run', status: 'COMPLETED' });
      }
      if (path === '/api/v1/analysis-jobs/job-1') return Response.json({ ...(responses[path] as object), status: 'COMPLETED' });
      return Response.json(responses[path] ?? {});
    });
    const user = userEvent.setup();
    await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
    const panel = await screen.findByRole('region', { name: 'AI C2 분석' });
    const checkbox = within(panel).getByRole('checkbox', { name: /행동 기반 탐색/ });
    expect(checkbox).not.toBeChecked();
    expect(within(panel).getByText(/원본 점수를 변경하지 않으며 자동 차단하지 않습니다/)).toBeInTheDocument();
    expect(within(panel).getByLabelText('Candidate limit').querySelectorAll('option')).toHaveLength(5);
    await user.click(within(panel).getByRole('button', { name: 'Run AI analysis' }));
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toMatchObject({ candidate_limit: 5, language: 'ko', allow_remote: false });
    expect(posts[0].discovery_mode ?? 'legacy').toBe('legacy');
    await user.click(checkbox);
    await user.selectOptions(within(panel).getByLabelText('Candidate limit'), '2');
    await user.selectOptions(screen.getByLabelText(/^(보고서 언어|Report language)$/), 'en');
    await user.click(within(panel).getByRole('button', { name: 'Run AI analysis' }));
    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1]).toMatchObject({ candidate_limit: 2, discovery_mode: 'shadow', language: 'en', allow_remote: false });
  });

  it('requires destination-specific remote consent before starting C2 shadow review', async () => {
    const posts: Record<string, unknown>[] = [];
    renderAt('/analyses/job-1', async (input, init) => {
      const path = String(input);
      if (path.endsWith('/ai-capabilities')) return Response.json({ available: true, remote: true, provider: 'remote', model_name: 'test', destination: 'https://model.example' });
      if (init?.method === 'POST' && path.endsWith('/ai-runs')) { posts.push(JSON.parse(String(init.body))); return Response.json({ id: 'remote-run', status: 'COMPLETED' }); }
      if (path === '/api/v1/analysis-jobs/job-1') return Response.json({ ...(responses[path] as object), status: 'COMPLETED' });
      return Response.json(responses[path] ?? {});
    });
    const user = userEvent.setup();
    await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
    const panel = await screen.findByRole('region', { name: 'AI C2 분석' });
    const consent = await within(panel).findByRole('checkbox', { name: /원격 모델.*동의/ });
    expect(consent).not.toBeChecked();
    expect(within(panel).getByText(/https:\/\/model.example/)).toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: 'Run AI analysis' })).toBeDisabled();
    await user.click(consent);
    await user.click(within(panel).getByRole('checkbox', { name: /행동 기반 탐색/ }));
    await user.click(within(panel).getByRole('button', { name: 'Run AI analysis' }));
    await waitFor(() => expect(posts[0]).toMatchObject({ discovery_mode: 'shadow', allow_remote: true }));
  });

  it('shows shadow coverage and pages the immutable selection using next_offset', async () => {
    const requested: string[] = [];
    renderAt('/analyses/job-1', async input => {
      const path = String(input); requested.push(path);
      if (path.endsWith('/job-1/ai-runs')) return Response.json({ items: [{ ...shadowRun, selection_summary: undefined }] });
      if (path.endsWith('/ai-runs/shadow-1')) return Response.json(shadowRun);
      if (path.includes('/selection?')) {
        const offset = Number(new URL(path, 'https://test').searchParams.get('offset'));
        return Response.json({ items: [{ candidate_id: `behavior-${offset}`, external_ip: offset ? '198.51.100.2' : '198.51.100.1', origin: 'BEHAVIOR', existing_score: 0, anomaly_score: 81, selected: !offset, reason: offset ? 'BUDGET_LIMIT' : 'DISCOVERY_RESERVED' }], total: 31, offset, limit: 20, next_offset: offset ? null : 7 });
      }
      return Response.json(responses[path] ?? { items: [] });
    });
    const user = userEvent.setup();
    await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
    const coverage = await screen.findByRole('region', { name: '탐색 범위' });
    expect(await within(coverage).findByText('후보 풀 31 · 선택 2 · 미선택 29')).toBeInTheDocument();
    expect(within(coverage).getByText(/미선택은 안전하다는 뜻이 아닙니다/)).toBeInTheDocument();
    expect(within(coverage).getByText('DISCOVERY_COVERAGE_LIMITED')).toBeInTheDocument();
    expect(requested.filter(path => path.includes('/selection?'))).toHaveLength(0);
    await user.click(within(coverage).getByRole('button', { name: '선택 목록 보기' }));
    const table = await screen.findByRole('table', { name: '선택 목록' });
    expect(await within(table).findByText('198.51.100.1')).toBeInTheDocument();
    expect(within(table).queryByRole('link')).not.toBeInTheDocument();
    expect(within(table).getByRole('columnheader', { name: '원본 점수' })).toBeInTheDocument();
    expect(within(table).getByRole('columnheader', { name: '행동 이상 점수' })).toBeInTheDocument();
    expect(within(table).getByText('BEHAVIOR')).toBeInTheDocument();
    await user.click(within(coverage).getByRole('button', { name: '다음 선택 목록' }));
    expect(await within(table).findByText('198.51.100.2')).toBeInTheDocument();
    expect(within(table).queryByText('198.51.100.1')).not.toBeInTheDocument();
    expect(within(coverage).getByRole('button', { name: '다음 선택 목록' })).toBeDisabled();
    expect(requested.filter(path => path.includes('/selection?'))).toEqual(['/api/v1/ai-runs/shadow-1/selection?offset=0&limit=20', '/api/v1/ai-runs/shadow-1/selection?offset=7&limit=20']);
    await user.click(within(coverage).getByRole('button', { name: '이전 선택 목록' }));
    expect(await within(table).findByText('198.51.100.1')).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/^(보고서 언어|Report language)$/), 'en');
    expect(screen.getByText('Candidate pool 31 · Selected 2 · Omitted 29')).toBeInTheDocument();
    expect(screen.getByText(/Omitted does not mean benign/)).toBeInTheDocument();
  });

  it('separates shadow facts from AI interpretation and exposes counter evidence in either language', async () => {
    const base = (responses['/api/v1/ai-runs/ai-run-1/assessments'] as { items: { assessment: Record<string, unknown> }[] }).items[0];
    renderAt('/analyses/job-1', async input => {
      const path = String(input);
      if (path.endsWith('/job-1/ai-runs')) return Response.json({ items: [shadowRun] });
      if (path.endsWith('/ai-runs/shadow-1')) return Response.json(shadowRun);
      if (path.endsWith('/shadow-1/assessments')) return Response.json({ items: [{ ...base, id: 'shadow-assessment', candidate_id: 'behavior-only', external_ip: '198.51.100.44', discovery_origin: 'BEHAVIOR', behavior_anomaly_score: 81, evidence_bundle: { candidate: { external_ip: '198.51.100.44', existing_c2hunter_score: 0 }, metadata: { reduced: true }, evidence: [{ id: 'E-counter', type: 'COMMON_SERVICE', summary: 'Observed on common service', contribution: 0, metrics: { distinct_hosts: 4 } }] }, assessment: { ...base.assessment, counter_factors: [{ title: 'Common service', explanation: 'May be normal scheduled traffic', evidence_ids: ['E-counter'] }], recommended_actions: [{ action: 'Compare endpoint logs', reason: 'Check process ownership', priority: 'HIGH', passive_only: true }], limitations: ['Short capture'] } }] });
      return Response.json(responses[path] ?? { items: [] });
    });
    const user = userEvent.setup();
    await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
    const panel = await screen.findByRole('region', { name: 'AI C2 분석' });
    expect(await within(panel).findByText('198.51.100.44')).toBeInTheDocument();
    expect(within(panel).queryByRole('link', { name: '198.51.100.44' })).not.toBeInTheDocument();
    const facts = within(panel).getByRole('region', { name: '관찰된 사실' });
    expect(within(facts).getByText('BEHAVIOR')).toBeInTheDocument();
    expect(within(facts).getByText('81')).toBeInTheDocument();
    expect(within(facts).getByText('0')).toBeInTheDocument();
    expect(within(panel).getByText(/보정된 악성 확률이 아닙니다/)).toBeInTheDocument();
    expect(within(panel).getByRole('heading', { name: 'AI 해석 — 분석가 검토 필요' })).toBeInTheDocument();
    expect(within(panel).getByRole('heading', { name: '반대 근거' })).toBeInTheDocument();
    expect(within(panel).getByText('May be normal scheduled traffic')).toBeInTheDocument();
    expect(within(panel).getByText('Local reputation')).toBeInTheDocument();
    expect(within(panel).getByText('Compare endpoint logs')).toBeInTheDocument();
    expect(within(panel).getByText('Check process ownership')).toBeInTheDocument();
    expect(within(panel).getByText('Short capture')).toBeInTheDocument();
    expect(within(panel).getByText(/증거 묶음이 축약되었습니다/)).toBeInTheDocument();
    expect(within(panel).queryByText('Observed on common service')).not.toBeInTheDocument();
    await user.click(within(panel).getByRole('button', { name: '저장된 증거 보기' }));
    expect(within(panel).getByText('Observed on common service')).toBeInTheDocument();
    expect(within(panel).getByText(/distinct_hosts/)).toBeInTheDocument();
    await user.click(within(panel).getByRole('button', { name: '저장된 증거 보기' }));
    expect(within(panel).queryByText('Observed on common service')).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/^(보고서 언어|Report language)$/), 'en');
    expect(within(panel).getByText('Review periodic traffic evidence.')).toBeInTheDocument();
    expect(within(panel).queryByText('주기 통신 근거를 검토해야 합니다.')).not.toBeInTheDocument();
    expect(within(panel).getByText(/not a calibrated probability of maliciousness/)).toBeInTheDocument();
    expect(within(panel).getByRole('heading', { name: 'Counter evidence' })).toBeInTheDocument();
  });

  it('resets job-owned C2 shadow controls and ignores an old pending selection page', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
    for (const id of ['job-1', 'job-2']) {
      client.setQueryData(['job', id], { ...(responses['/api/v1/analysis-jobs/job-1'] as object), id, name: id, status: 'COMPLETED', parent_job_id: id === 'job-1' ? 'job-2' : undefined });
      client.setQueryData(['ai-runs', id], { items: [{ ...shadowRun, id: `shadow-${id}`, analysis_job_id: id }] });
    }
    let completeOldPage: (value: Response) => void = () => {};
    const oldPage = new Promise<Response>(resolve => { completeOldPage = resolve; });
    const requested: string[] = [];
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', vi.fn(async input => {
      const path = String(input); requested.push(path);
      if (path.endsWith('/ai-capabilities')) return Response.json({ available: true, remote: true, destination: 'https://model.example' });
      if (path.includes('/selection?offset=7')) return oldPage;
      if (path.includes('/selection?')) return Response.json({ items: [], total: 31, offset: 0, limit: 20, next_offset: 7 });
      return Response.json(responses[path] ?? { items: [] });
    }));
    render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/analyses/job-1']}><App/></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();
    await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
    await user.click(await screen.findByRole('checkbox', { name: /행동 기반 탐색/ }));
    await user.click(await screen.findByRole('checkbox', { name: /원격 모델.*동의/ }));
    await user.selectOptions(screen.getByLabelText('Candidate limit'), '1');
    await user.click(screen.getByRole('button', { name: '선택 목록 보기' }));
    await waitFor(() => expect(screen.getByRole('button', { name: '다음 선택 목록' })).toBeEnabled());
    await user.click(screen.getByRole('button', { name: '다음 선택 목록' }));
    await waitFor(() => expect(requested.some(path => path.includes('shadow-job-1/selection?offset=7'))).toBe(true));
    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    await user.click(screen.getByRole('link', { name: 'job-2' }));
    await screen.findByRole('heading', { name: 'job-2' });
    await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
    expect(screen.getByRole('checkbox', { name: /행동 기반 탐색/ })).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: /원격 모델.*동의/ })).not.toBeChecked();
    expect(screen.getByLabelText('Candidate limit')).toHaveValue('5');
    expect(screen.getByRole('button', { name: '선택 목록 보기' })).toHaveAttribute('aria-expanded', 'false');
    await act(async () => completeOldPage(Response.json({ items: [{ candidate_id: 'stale', external_ip: 'stale-old-owner', origin: 'BEHAVIOR', existing_score: 0, anomaly_score: 1, selected: false, reason: 'BUDGET_LIMIT' }], total: 31, offset: 7, limit: 20, next_offset: null })));
    expect(screen.queryByText('stale-old-owner')).not.toBeInTheDocument();
    expect(requested.some(path => path.includes('shadow-job-2/selection'))).toBe(false);
    await user.click(screen.getByRole('button', { name: '선택 목록 보기' }));
    await waitFor(() => expect(requested).toContain('/api/v1/ai-runs/shadow-job-2/selection?offset=0&limit=20'));
  });

  it.each(['run', 'assessments'])('reports failed shadow %s reads instead of implying full coverage', async failed => {
    renderAt('/analyses/job-1', async input => {
      const path = String(input);
      if (path.endsWith('/job-1/ai-runs')) return Response.json({ items: [{ ...shadowRun, selection_summary: undefined }] });
      if (path.endsWith('/ai-runs/shadow-1')) return failed === 'run' ? Response.json({ detail: 'read failed' }, { status: 503 }) : Response.json(shadowRun);
      if (path.endsWith('/shadow-1/assessments')) return failed === 'assessments' ? Response.json({ detail: 'read failed' }, { status: 503 }) : Response.json({ items: [] });
      return Response.json(responses[path] ?? { items: [] });
    });
    await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
    const panel = await screen.findByRole('region', { name: 'AI C2 분석' });
    expect(await within(panel).findByRole('alert')).toHaveTextContent(failed === 'run' ? '실행 상세를 읽지 못했습니다' : 'AI 판정을 읽지 못했습니다');
  });

  it('shows dashboard priorities, threat posture, and recent activity', async () => {
    renderAt('/');
    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument();
    expect(await screen.findByText('온라인 센서')).toBeInTheDocument();
    const communicationMetric = screen.getByText('통신 상태', { selector: '.metric span' }).closest('article') as HTMLElement;
    expect(within(communicationMetric).getByText('2', { selector: 'strong' })).toBeInTheDocument();
    expect(screen.getByText('조치 필요', { selector: '.metric span' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: '지금 확인할 항목' })).toBeInTheDocument();
    const priorityHeading = screen.getByRole('heading', { name: '분석 및 조치 필요 후보' });
    expect(priorityHeading).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: '최근 분석' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: '후보 심각도' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: '분석 파이프라인' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: '센서 수집 품질' })).toBeInTheDocument();
    expect(screen.getByText((_, element) => element?.tagName === 'SMALL' && element.textContent?.includes('드롭률 6.00%') === true)).toBeInTheDocument();
    expect(within(priorityHeading.closest('article') as HTMLElement).getByRole('link', { name: /203\.0\.113\.9/ })).toHaveAttribute('href', '/candidates/candidate-1');
    expect(screen.getByRole('link', { name: /Investigation/ })).toHaveAttribute('href', '/analyses/job-1');
    expect(screen.getByText('Sensor B 오프라인')).toBeInTheDocument();
  });

  it.each([
    ['NEEDS_REVIEW', '미분석'], ['IN_REVIEW', '분석 중'],
    ['ACTION_REQUIRED', '조치 필요'], ['ACTION_IN_PROGRESS', '조치 중'],
    [undefined, '처리 상태 미보고'],
  ])('shows the dashboard producer workflow %s without inferring it from severity or AI', async (workflow, label) => {
    const dashboard = responses['/api/v1/dashboard'] as { priority_candidates: Record<string, unknown>[] };
    renderAt('/', async () => Response.json({ ...dashboard, priority_candidates: [
      { ...dashboard.priority_candidates[0], workflow_status: workflow, severity: 'CRITICAL', score: 99 },
    ] }));
    const queue = await screen.findByRole('list', { name: '분석 및 조치 필요 후보' });
    expect(within(queue).getByText(label)).toBeInTheDocument();
    expect(within(queue).getByRole('link', { name: /203\.0\.113\.20/ })).toHaveAttribute('href', '/candidates/candidate-new');
    expect(vi.mocked(fetch).mock.calls.map(([url]) => String(url))).toEqual(['/api/v1/dashboard']);
  });

  it('puts actionable review, actual collection limitations and aggregation time before dashboard charts', async () => {
    renderAt('/');
    const queue = (await screen.findByRole('heading', { name: '분석 및 조치 필요 후보' })).closest('article')!;
    const chart = screen.getByRole('img', { name: '최근 24시간 시간별 신규 후보' });
    const trust = screen.getByRole('region', { name: '집계 범위 및 수집 제한' });
    const freshness = screen.getByText(/마지막 집계/);
    expect(freshness.querySelector('time')).toHaveAttribute('dateTime', '2026-07-20T10:10:00Z');
    expect(trust).toHaveTextContent('오프라인 1 · 성능 저하 0 · 누락 패킷 6');
    expect(trust).toHaveTextContent('최근 24시간 부분 완료 1건 · 실패 1건');
    expect(trust).toHaveTextContent('집계 시각은 개별 관측의 최신성을 보장하지 않습니다.');
    for (const element of [queue, trust, freshness, screen.getByText('Sensor B 오프라인'), screen.getByText('capture stopped')]) {
      expect(element.compareDocumentPosition(chart) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(element.closest('details')).toBeNull();
    }
    expect(within(queue).getAllByRole('link').filter(link => link.getAttribute('href')?.startsWith('/candidates/')).map(link => link.getAttribute('href'))).toEqual(['/candidates/candidate-new', '/candidates/candidate-1']);
    expect(vi.mocked(fetch).mock.calls.map(([url]) => String(url))).toEqual(['/api/v1/dashboard']);
    await userEvent.click(within(queue).getByRole('link', { name: /203\.0\.113\.9/ }));
    expect(await screen.findByRole('heading', { name: '203.0.113.9' })).toBeInTheDocument();
  });

  it('shows sensor status and direction with an accessible table', async () => {
    renderAt('/sensors');
    expect(await screen.findByRole('link', { name: 'Sensor A' })).toBeInTheDocument();
    expect(screen.getByText('INBOUND')).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'Sensors' })).toBeInTheDocument();
  });

  it('renders candidates with normalized optional fields', async () => {
    renderAt('/candidates');
    expect(await screen.findByRole('table', { name: 'C2 candidates' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: '203.0.113.9' })).toBeInTheDocument();
    expect(screen.getByText('3회 탐지 · 중복 2건 통합')).toBeInTheDocument();
    expect(screen.getByText('Unknown')).toBeInTheDocument();
    expect(screen.getByText('주기적 비콘')).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: 'External TI' })).toBeInTheDocument();
    expect(screen.getByText('MISP 1')).toBeInTheDocument();
    expect(screen.getByText('VT 8/2')).toBeInTheDocument();
    expect(screen.getByText('Abuse 91%')).toBeInTheDocument();
    expect(screen.getByText('3/3 조회 · 3개 양성')).toBeInTheDocument();
  });

  it('selects candidates and applies a verdict without opening candidate detail', async () => {
    const user = userEvent.setup();
    const requests: Array<{ path: string; init?: RequestInit }> = [];
    renderAt('/candidates', async (input, init) => {
      const path = String(input);
      requests.push({ path, init });
      if (path === '/api/v1/candidate-bulk-operations') {
        return new Response(JSON.stringify({ succeeded: 1, failed: 0 }), { status: 200 });
      }
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });
    await screen.findByRole('table', { name: 'C2 candidates' });

    await user.click(screen.getByLabelText('203.0.113.9 선택'));
    const toolbar = screen.getByRole('form', { name: 'Candidate 일괄 처리' });
    expect(within(toolbar).getByText('1개 선택')).toBeInTheDocument();
    await user.selectOptions(within(toolbar).getByLabelText('빠른 판정'), 'CONFIRMED_C2');
    await user.type(within(toolbar).getByLabelText('공통 메모'), '외부 TI 교차 검증 완료');
    await user.click(within(toolbar).getByRole('button', { name: '선택 처리' }));

    await waitFor(() => expect(requests.some(request =>
      request.path === '/api/v1/candidate-bulk-operations' && request.init?.method === 'POST',
    )).toBe(true));
    const request = requests.find(item => item.path === '/api/v1/candidate-bulk-operations');
    expect(JSON.parse(String(request?.init?.body))).toEqual({
      candidate_ids: ['candidate-1'], command: 'CONFIRMED_C2', confidence: 'HIGH',
      note: '외부 TI 교차 검증 완료',
    });
  });

  it('edits public TI and MISP automation settings without API key fields', async () => {
    const settings = {
      version: 1, virustotal_enabled: true, abuseipdb_enabled: true, misp_enabled: true,
      misp_url: 'https://misp.example', misp_verify_tls: true, threat_intel_timeout_seconds: 10,
      threat_intel_request_delay_seconds: 1,
      abuseipdb_max_age_days: 90, abuseipdb_positive_threshold: 70,
      candidate_auto_enrichment_enabled: true, candidate_auto_enrichment_limit: 20,
      candidate_auto_enrichment_workers: 4, candidate_auto_enrichment_queue_capacity: 200,
      management_event_id: '100', management_auto_register: false,
      immediate_action_event_id: '200', immediate_action_auto_register: false,
      immediate_action_min_positive_providers: 2,
    };
    const requests: Array<{ path: string; init?: RequestInit }> = [];
    const user = userEvent.setup();
    renderAt('/settings/integrations', async (input, init) => {
      const path = String(input);
      requests.push({ path, init });
      const body = init?.method === 'PUT' ? { ...settings, version: 2 } : settings;
      return new Response(JSON.stringify(body), { status: 200 });
    });

    expect(await screen.findByRole('heading', { name: 'Threat intelligence & MISP' })).toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: 'Edit integration settings' }));
    await screen.findByRole('form', { name: '외부 TI 및 MISP 설정' });
    expect(screen.queryByLabelText(/API key/i)).not.toBeInTheDocument();
    const delayInput = screen.getByLabelText(/^외부 TI 요청 간격\(초\)/);
    await user.clear(delayInput);
    await user.type(delayInput, '2.5');
    await user.clear(screen.getByLabelText('AbuseIPDB 양성 기준'));
    await user.type(screen.getByLabelText('AbuseIPDB 양성 기준'), '80');
    await user.click(screen.getByLabelText('자동 CONFIRMED_C2 및 즉시조치 Event 등록'));
    await user.click(screen.getByRole('button', { name: '설정 저장' }));

    await waitFor(() => expect(requests.some(request => request.init?.method === 'PUT')).toBe(true));
    const body = JSON.parse(String(requests.find(request => request.init?.method === 'PUT')?.init?.body));
    expect(body.abuseipdb_positive_threshold).toBe(80);
    expect(body.threat_intel_request_delay_seconds).toBe(2.5);
    expect(body.immediate_action_auto_register).toBe(true);
    expect(JSON.stringify(body)).not.toMatch(/api_key/i);
  });

  it('shows the dashboard review queue newest first', async () => {
    renderAt('/');

    const metrics = await screen.findByRole('region', { name: '운영 핵심 지표' });
    const reviewMetric = within(metrics).getByText('분석 필요').closest('article') as HTMLElement;
    const actionMetric = within(metrics).getByText('조치 필요').closest('article') as HTMLElement;
    expect(within(reviewMetric).getByText('2')).toBeInTheDocument();
    expect(within(actionMetric).getByText('1')).toBeInTheDocument();
    const queue = screen.getByRole('list', { name: '분석 및 조치 필요 후보' });
    const candidates = within(queue).getAllByRole('listitem');
    expect(within(candidates[0]).getByText('203.0.113.20')).toBeInTheDocument();
    expect(within(candidates[1]).getByText('203.0.113.9')).toBeInTheDocument();
  });

  it('summarizes candidate workflow states with explicit labels', async () => {
    renderAt('/candidates');

    const summary = await screen.findByRole('region', { name: 'Candidate 처리 현황' });
    expect(within(summary).getByText('미분석')).toBeInTheDocument();
    expect(within(summary).getByText('분석 중')).toBeInTheDocument();
    expect(within(summary).getByText('조치 필요')).toBeInTheDocument();
    expect(within(summary).getByText('조치 중')).toBeInTheDocument();
    expect(within(summary).getByText('조치 완료')).toBeInTheDocument();
    expect(within(summary).getByText('오탐 처리 완료')).toBeInTheDocument();
    expect(within(summary).getByText('1')).toBeInTheDocument();
    expect(within(summary).getByText('2')).toBeInTheDocument();
    expect(within(summary).getByText('3')).toBeInTheDocument();
    expect(within(summary).getByText('4')).toBeInTheDocument();
    expect(screen.getByText('미분석', { selector: '.workflow-badge' })).toBeInTheDocument();
  });

  it('filters, sorts, and paginates candidates through the Controller API', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input);
      if (path.includes('page=2')) {
        return new Response(JSON.stringify({ items: [{ id: 'candidate-2', job_id: 'job-1', candidate_ip: '198.51.100.7', score: 64, severity: 'MEDIUM' }], page: 2, page_size: 50, total: 51 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: responses['/api/v1/candidates'] && (responses['/api/v1/candidates'] as { items: unknown[] }).items, page: 1, page_size: 50, total: 51 }), { status: 200 });
    });
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/candidates']}><App /></MemoryRouter></QueryClientProvider>);

    expect(await screen.findByRole('link', { name: '203.0.113.9' })).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText('Severity'), 'HIGH');
    await user.selectOptions(screen.getByLabelText('처리 상태'), 'ACTION_COMPLETED');
    await user.clear(screen.getByLabelText('Minimum score'));
    await user.type(screen.getByLabelText('Minimum score'), '70');
    await user.selectOptions(screen.getByLabelText('External TI'), 'MISP_MATCH');
    await user.click(screen.getByLabelText('Include suppressed candidates'));
    await user.selectOptions(screen.getByLabelText('Sort candidates'), '-ti_priority');
    await user.click(screen.getByRole('button', { name: 'Apply filters' }));

    expect(fetchMock).toHaveBeenCalledWith('/api/v1/candidates?page=1&page_size=50&minimum_score=70&sort=-ti_priority&severity=HIGH&workflow_status=ACTION_COMPLETED&ti_filter=MISP_MATCH&include_suppressed=true', expect.anything());
    await user.click(screen.getByRole('button', { name: 'Next candidates' }));
    expect(await screen.findByRole('link', { name: '198.51.100.7' })).toBeInTheDocument();
    expect(screen.getByText('Candidates 51–51 of 51')).toBeInTheDocument();
  });

  it.each([
    ['INCOMPLETE', '정보 부족'],
    ['UNKNOWN', '미조회'],
    ['NO_SIGNAL', '외부 신호 없음'],
  ])('distinguishes candidate TI %s without calling it benign', async (signal, label) => {
    const candidate = {
      ...(responses['/api/v1/candidates'] as { items: Record<string, unknown>[] }).items[0],
      ti_assessment: {
        status: signal === 'UNKNOWN' ? 'NOT_CHECKED' : signal === 'INCOMPLETE' ? 'PARTIAL' : 'COMPLETED',
        signal,
        configured_providers: signal === 'UNKNOWN' ? 0 : 3,
        successful_providers: signal === 'INCOMPLETE' ? 1 : signal === 'UNKNOWN' ? 0 : 3,
        positive_providers: 0,
        virustotal_malicious: 0,
        virustotal_suspicious: 0,
        abuse_confidence_score: 0,
        misp_event_count: 0,
      },
    };
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ items: [candidate] }), { status: 200 }));
    renderAt('/candidates', fetchMock);

    expect(await screen.findByText(label)).toBeInTheDocument();
    expect(screen.queryByText(/benign/i)).not.toBeInTheDocument();
  });

  it('keeps positive evidence visible when TI coverage is incomplete', async () => {
    const candidate = {
      ...(responses['/api/v1/candidates'] as { items: Record<string, unknown>[] }).items[0],
      ti_assessment: {
        status: 'PARTIAL',
        signal: 'INCOMPLETE',
        configured_providers: 3,
        successful_providers: 2,
        positive_providers: 1,
        virustotal_malicious: 4,
        virustotal_suspicious: 1,
        abuse_confidence_score: 0,
        misp_event_count: 0,
      },
    };
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ items: [candidate] }), { status: 200 }));
    renderAt('/candidates', fetchMock);

    expect(await screen.findByText('정보 부족')).toBeInTheDocument();
    expect(screen.getByText('VT 4/1')).toBeInTheDocument();
    expect(screen.getByText('2/3 조회 · 1개 양성')).toBeInTheDocument();
  });

  it('marks the current navigation destination', async () => {
    renderAt('/candidates');
    expect(await screen.findByRole('link', { name: 'Candidates' })).toHaveAttribute('aria-current', 'page');
    expect(screen.getByRole('link', { name: 'Dashboard' })).not.toHaveAttribute('aria-current');
  });

  it('shows detector settings, state history, and candidates on analysis detail', async () => {
    renderAt('/analyses/job-1');
    expect(await screen.findByRole('table', { name: 'Analysis candidates' })).toBeInTheDocument();
    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    expect(await screen.findByRole('heading', { name: '탐지 설정' })).toBeInTheDocument();
    expect(screen.getByText('최소 후보 점수')).toBeInTheDocument();
    expect(screen.getByText('ddos_botnet')).toBeInTheDocument();
    expect(await screen.findByRole('table', { name: 'Analysis flows' })).toBeInTheDocument();
    expect(screen.getByText('analysis requested')).toBeInTheDocument();
  });

  it('shows a truthful four-step lifecycle for staged PCAP jobs', async () => {
    renderAt('/analyses/staged-job', async input => {
      const path = String(input);
      if (path === '/api/v1/analysis-jobs/staged-job') return new Response(JSON.stringify({
        id: 'staged-job', name: 'Staged investigation', source_type: 'PCAP_UPLOAD', status: 'INGESTING',
        processing: { phase: 'PARSING', phase_started_at: '2026-09-21T05:00:01Z' },
        source: { filename: 'capture.pcap', packet_bytes_retained: true }, analysis: { module: 'c2' },
      }), { status: 200 });
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    });

    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    const lifecycle = await screen.findByRole('region', { name: 'PCAP 분석 처리 단계' });
    expect(within(lifecycle).getByText('업로드')).toBeInTheDocument();
    expect(within(lifecycle).getByText('분석 준비').closest('li')).toHaveAttribute('data-state', 'current');
    expect(within(lifecycle).getByText('분석 중')).toBeInTheDocument();
    expect(within(lifecycle).getByText('완료')).toBeInTheDocument();
    expect(within(lifecycle).getByText('PCAP을 읽고 분석 데이터를 준비하고 있습니다.')).toBeInTheDocument();
  });

  it('shows AI run status and evidence-linked candidate assessment', async () => {
    renderAt('/analyses/job-1');

    await userEvent.click(await screen.findByRole('button', { name: 'AI 조사' }));
    const region = await screen.findByRole('region', { name: 'AI C2 분석' });
    expect(await within(region).findByText('COMPLETED')).toBeInTheDocument();
    expect(await within(region).findByText('AI SUSPICIOUS')).toBeInTheDocument();
    expect(within(region).getByText('신뢰도 75%')).toBeInTheDocument();
    expect(within(region).getByText('Review priority 55')).toBeInTheDocument();
    expect(within(region).getByLabelText('Candidate limit')).toHaveValue('5');
    expect(within(region).getByText('주기 통신 근거를 검토해야 합니다.')).toBeInTheDocument();
    expect(within(region).getByText('E-C2H-candidate-1-01')).toBeInTheDocument();
    expect(await within(region).findByText('Splunk hunting SPL')).toBeInTheDocument();
    expect(within(region).getByText(/index=c2hunter earliest=-15m/)).toBeInTheDocument();
    expect(within(region).getByText(/Not published/)).toBeInTheDocument();
    expect(within(region).getByText('203.0.113.9', { selector: 'dd' })).toBeInTheDocument();
    expect(within(region).getAllByText('PENDING')).toHaveLength(2);
    expect(await within(region).findByText('CONFIRM_C2')).toBeInTheDocument();
    expect(within(region).getByText('Confirmed from passive endpoint telemetry')).toBeInTheDocument();
    expect(within(region).getByText(/does not replace the AI verdict/)).toBeInTheDocument();
    expect(within(region).getByRole('link', { name: '203.0.113.9' })).toHaveAttribute(
      'href',
      '/candidates/candidate-1',
    );
  });

  it('shows the latest validated AI assessment on candidate detail', async () => {
    renderAt('/candidates/candidate-1');

    await userEvent.click(await screen.findByRole('button', { name: 'AI assessment' }));
    const region = await screen.findByRole('region', { name: 'AI C2 판정' });
    expect(await within(region).findByText('SUSPICIOUS')).toBeInTheDocument();
    expect(within(region).getByText('신뢰도 75%')).toBeInTheDocument();
    expect(within(region).getByText('E-C2H-candidate-1-01')).toBeInTheDocument();
  });

  it('labels periodic SYN retry communication status candidates', async () => {
    renderAt('/candidates/connection-status-1', async (input: RequestInfo | URL) => {
      const path = String(input);
      if (path === '/api/v1/candidates/connection-status-1') return new Response(JSON.stringify({
        id: 'connection-status-1', job_id: 'job-1', candidate_ip: '203.0.113.40',
        candidate_kind: 'COMMUNICATION_STATUS', score: 0, severity: 'LOW',
        hosts: ['10.0.0.1'], sensors: ['sensor-a'], evidence: [{
          type: 'TCP_COMMUNICATION_ATTEMPT_PATTERN', detector: 'tcp_communication_attempt', version: '1.0.0', contribution: 0,
          description: 'Periodic outbound SYN retransmissions had no observed completion',
          metrics: { outcome: 'NO_COMPLETION_OBSERVED', retry_intervals_ms: [2000, 4000, 6000], syn_transmission_count: 4 },
        }],
      }), { status: 200, headers: { 'content-type': 'application/json' } });
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404, headers: { 'content-type': 'application/json' } });
    });

    expect(await screen.findByRole('heading', { name: '203.0.113.40' })).toBeInTheDocument();
    expect(screen.getByText('통신 상태 후보')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: '근거 1 · TCP 통신 재시도 패턴' }));
    expect(screen.getByText('TCP 통신 재시도 패턴')).toBeInTheDocument();
    expect(screen.getByText('세션 성립 미관찰')).toBeInTheDocument();
  });

  it('labels communication status candidates in analysis and triage lists', async () => {
    const statusCandidate = {
      id: 'connection-status-1', job_id: 'job-1', candidate_ip: '203.0.113.40',
      candidate_kind: 'COMMUNICATION_STATUS', score: 0, severity: 'LOW',
      hosts: ['10.0.0.1'], sensors: ['sensor-a'],
      evidence: [{ type: 'TCP_COMMUNICATION_ATTEMPT_PATTERN', contribution: 0 }],
    };
    const handler = async (input: RequestInfo | URL) => {
      const path = String(input);
      if (path === '/api/v1/analysis-jobs/job-1/candidates?page=1&page_size=25&minimum_score=0&sort=-score') {
        return new Response(JSON.stringify({ items: [statusCandidate], page: 1, page_size: 25, total: 1 }), { status: 200 });
      }
      if (path.startsWith('/api/v1/candidates?')) {
        return new Response(JSON.stringify({ items: [statusCandidate], page: 1, total_pages: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify(responses[path] ?? { items: [] }), { status: 200 });
    };
    const analysis = renderAt('/analyses/job-1', handler);

    expect(await screen.findByText('통신 상태 후보')).toBeInTheDocument();
    analysis.unmount();
    renderAt('/candidates', handler);
    expect(await screen.findByText('통신 상태 후보')).toBeInTheDocument();
  });

  it('presents nested capture and detection configuration without exposed raw JSON', async () => {
    const detailed = {
      ...(responses['/api/v1/analysis-jobs/job-1'] as Record<string, unknown>),
      capture: {
        max_packets: 2000,
        directions: ['OUTBOUND', 'INBOUND'],
        store_pcap: true,
        limits: { max_duration_seconds: 300, idle_timeout_seconds: 30 },
      },
      analysis: {
        profile: 'ddos_botnet',
        minimum_candidate_score: 60,
        minimum_distinct_clients: 3,
        periodicity_min_samples: 5,
        ml_anomaly_enabled: true,
        detector_weights: { periodic_beacon: 1.5, common_destination: 0.25, dns_tunnel: 0 },
        custom_policy: { mode: 'strict', tags: ['production', 'edge'] },
      },
    };
    renderAt('/analyses/job-1', async (input: RequestInfo | URL) => {
      const path = String(input);
      return new Response(JSON.stringify(path === '/api/v1/analysis-jobs/job-1' ? detailed : responses[path] ?? { items: [] }), { status: 200 });
    });

    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    const detection = await screen.findByRole('region', { name: '탐지 설정 요약' });
    expect(within(detection).getByText('최소 후보 점수')).toBeInTheDocument();
    expect(within(detection).getByText('60점 이상')).toBeInTheDocument();
    expect(within(detection).getByText('1.5×')).toBeInTheDocument();
    expect(within(detection).getByText('강화')).toBeInTheDocument();
    expect(within(detection).getByText('비활성')).toBeInTheDocument();
    expect(within(detection).getByText('Strict')).toBeInTheDocument();
    expect(within(detection).getByText('Production')).toBeInTheDocument();

    const scope = screen.getByRole('region', { name: '분석 범위' });
    expect(within(scope).getByText('sensor-a')).toBeInTheDocument();
    expect(within(scope).queryByText('Sensor-A')).not.toBeInTheDocument();
    expect(within(scope).getByText('OUTBOUND')).toBeInTheDocument();
    expect(within(scope).getByText('INBOUND')).toBeInTheDocument();
    expect(within(scope).getByText('PCAP 저장')).toBeInTheDocument();
    expect(within(scope).getByText('사용')).toBeInTheDocument();

    const raw = screen.getByText('원본 설정 보기').closest('details');
    expect(raw).not.toHaveAttribute('open');
    expect(document.body).not.toHaveTextContent('{"periodic_beacon":1.5');
  });

  it('reanalyzes the same dataset with tuned detector weights', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/analysis-jobs/job-1') return new Response(JSON.stringify({ ...(responses[path] as Record<string, unknown>), status: 'COMPLETED' }), { status: 200 });
      if (path === '/api/v1/analysis-jobs/job-1/reanalyze' && init?.method === 'POST') return new Response(JSON.stringify({ id: 'job-tuned', status: 'CREATED' }), { status: 201 });
      if (path === '/api/v1/analysis-jobs/job-tuned') return new Response(JSON.stringify({ id: 'job-tuned', name: 'Tuned analysis', status: 'CREATED' }), { status: 200 });
      return new Response(JSON.stringify(responses[path] ?? { items: [] }), { status: 200 });
    });
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', fetchMock);
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/analyses/job-1']}><App /></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();

    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    expect(await screen.findByRole('heading', { name: '가중치 조정 후 재분석' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '대형 서비스 노이즈 줄이기' }));
    await user.click(screen.getByRole('button', { name: '탐지 가중치로 재분석' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/analysis-jobs/job-1/reanalyze', expect.objectContaining({ method: 'POST' })));
    const call = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/analysis-jobs/job-1/reanalyze' && init?.method === 'POST');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual(expect.objectContaining({
      idempotency_key: expect.any(String),
      detector_weights: expect.objectContaining({ common_destination: 0.25, analyst_payload_signature: 1 }),
    }));
  });

  it('resets reanalysis weights when navigating between completed jobs', async () => {
    const jobs = [
      { id: 'job-1', name: 'First investigation', status: 'COMPLETED' },
      { id: 'job-2', name: 'Second investigation', status: 'COMPLETED' },
    ];
    const secondJob = { ...jobs[1], dataset_id: 'dataset-2', analysis: { detector_weights: { common_destination: 1.75 } } };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input);
      if (path === '/api/v1/analysis-jobs/job-1') {
        return new Response(JSON.stringify({ ...jobs[0], dataset_id: 'dataset-1', parent_job_id: 'job-2', analysis: { detector_weights: { common_destination: 1 } } }), { status: 200 });
      }
      if (path === '/api/v1/analysis-jobs/job-2') {
        return new Response(JSON.stringify(secondJob), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    });
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', fetchMock);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    client.setQueryData(['job', 'job-2'], secondJob);
    render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/analyses/job-1']}><App /></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();

    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    const firstWeight = await screen.findByLabelText(/공통 목적지/);
    await user.clear(firstWeight);
    await user.type(firstWeight, '0.25');
    await user.click(screen.getByRole('link', { name: 'job-2' }));

    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    expect(await screen.findByLabelText(/공통 목적지/)).toHaveValue(1.75);
  });

  it('lets an analyst browse flows that were never promoted to candidates', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input);
      if (path.includes('/flows?')) {
        return new Response(JSON.stringify(responses['/api/v1/analysis-jobs/job-1/flows?page=1&page_size=50&include_filter=%7B%22has_payload%22%3Atrue%7D']), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404, headers: { 'content-type': 'application/json' } });
    });
    renderAt('/analyses/job-1');
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();

    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    expect(await screen.findByRole('table', { name: 'Analysis flows' })).toBeInTheDocument();
    expect(screen.getByText('No filter-out patterns configured')).toBeInTheDocument();
    expect(screen.getByText('Filters applied')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Add filter out' }));
    expect(screen.getByText('Unapplied changes')).toBeInTheDocument();
    expect(screen.getAllByText('Advanced conditions')).toHaveLength(2);
    await user.type(screen.getByLabelText('Filter out 1 endpoint IP or CIDR'), '198.51.100.0/24');
    await user.type(screen.getByLabelText('Filter out 1 external service port'), '443');
    await user.type(screen.getByLabelText('Filter out 1 source port'), '51000');
    await user.type(screen.getByLabelText('Filter out 1 destination port'), '443');
    await user.click(screen.getByRole('button', { name: 'Apply filters' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/analysis-jobs/job-1/flows?page=1&page_size=50&include_filter=%7B%22has_payload%22%3Atrue%7D&exclude_filter=%7B%22candidate_ip%22%3A%22198.51.100.0%2F24%22%2C%22port%22%3A443%2C%22source_port%22%3A51000%2C%22destination_port%22%3A443%7D',
      expect.any(Object),
    ));
  });

  it('downloads packets using the last applied analysis-flow filters', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/pcap-exports' && init?.method === 'POST') {
        return new Response(JSON.stringify({
          id: 'filtered-export',
          status: 'COMPLETED',
          matched_packet_count: 12,
          exported_packet_count: 8,
          omitted_packet_count: 4,
          truncated: true,
          truncation_reasons: ['OUTPUT_BYTE_LIMIT'],
          filename: 'c2hunter-job-1-filtered-filtered-export.pcap',
        }), { status: 201 });
      }
      if (path === '/api/v1/pcap-exports/filtered-export/download') {
        return new Response(new Blob(['pcap']), { status: 200, headers: { 'content-type': 'application/vnd.tcpdump.pcap', 'content-disposition': 'attachment; filename="c2hunter-job-1-filtered-filtered-export.pcap"' } });
      }
      if (path.includes('/flows?')) {
        return new Response(JSON.stringify(responses['/api/v1/analysis-jobs/job-1/flows?page=1&page_size=50&include_filter=%7B%22has_payload%22%3Atrue%7D']), { status: 200 });
      }
      return new Response(JSON.stringify(responses[path] ?? { items: [] }), { status: responses[path] ? 200 : 404 });
    });
    vi.stubGlobal('URL', class extends URL { static createObjectURL = vi.fn(() => 'blob:filtered-pcap'); static revokeObjectURL = vi.fn(); });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    renderAt('/analyses/job-1', fetchMock);
    const user = userEvent.setup();

    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    await screen.findByRole('table', { name: 'Analysis flows' });
    await user.click(screen.getByRole('button', { name: 'Add filter out' }));
    await user.type(screen.getByLabelText('Filter out 1 endpoint IP or CIDR'), '198.51.100.0/24');
    await user.click(screen.getByRole('button', { name: 'Apply filters' }));
    await user.click(screen.getByRole('button', { name: 'Download filtered capture' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/pcap-exports', expect.objectContaining({ method: 'POST' })));
    const call = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/pcap-exports' && init?.method === 'POST');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({
      job_id: 'job-1',
      include_filters: [{ has_payload: true }],
      exclude_filters: [{ candidate_ip: '198.51.100.0/24' }],
    });
    const exportPanel = screen.getByRole('heading', { name: 'All analysis flows' }).closest('section')!;
    expect(await within(exportPanel).findByRole('status')).toHaveTextContent('Partial filtered capture downloaded (8 of 12 matched packets; output byte limit reached)');
    expect(fetchMock.mock.calls.filter(([url]: [RequestInfo | URL, RequestInit?]) => String(url).endsWith('/cancel'))).toHaveLength(0);
    await user.click(screen.getByRole('button', { name: 'Reset' }));
    expect(screen.queryByText(/Partial filtered capture downloaded/)).not.toBeInTheDocument();
  });

  it('cancels an acknowledged active export exactly once when the component unmounts', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/pcap-exports' && init?.method === 'POST') {
        return new Response(JSON.stringify({ id: 'active-export', status: 'QUEUED', progress: { percent: 0 } }), { status: 202 });
      }
      if (path === '/api/v1/pcap-exports/active-export/cancel' && init?.method === 'POST') {
        return new Response(JSON.stringify({ cancelled: true, status: 'CANCELLED' }), { status: 200 });
      }
      if (path.includes('/flows?')) {
        return new Response(JSON.stringify(responses['/api/v1/analysis-jobs/job-1/flows?page=1&page_size=50&include_filter=%7B%22has_payload%22%3Atrue%7D']), { status: 200 });
      }
      return new Response(JSON.stringify(responses[path] ?? { items: [] }), { status: responses[path] ? 200 : 404 });
    });
    const rendered = renderAt('/analyses/job-1', fetchMock);
    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    await screen.findByRole('table', { name: 'Analysis flows' });
    await userEvent.click(screen.getByRole('button', { name: 'Download filtered capture' }));
    const exportPanel = screen.getByRole('heading', { name: 'All analysis flows' }).closest('section')!;
    await waitFor(() => expect(within(exportPanel).getByRole('status')).toHaveTextContent('Filtered capture queued'));

    rendered.unmount();

    await waitFor(() => {
      const cancellations = fetchMock.mock.calls.filter(([url, init]: [RequestInfo | URL, RequestInit?]) =>
        String(url) === '/api/v1/pcap-exports/active-export/cancel' && init?.method === 'POST');
      expect(cancellations).toHaveLength(1);
      expect(cancellations[0][1]?.signal).toBeUndefined();
    }, { timeout: 2500 });
    expect(screen.queryByText(/Filtered capture completed/)).not.toBeInTheDocument();
  });

  it('explains when a filtered export cannot scan a complete first packet', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/pcap-exports' && init?.method === 'POST') {
        return new Response(JSON.stringify({
          id: 'filtered-export-too-small',
          status: 'FAILED',
          matched_packet_count: 0,
          exported_packet_count: 0,
          truncated: true,
          truncation_reasons: ['SOURCE_BYTE_LIMIT'],
          error_code: 'PCAP_SOURCE_SCAN_LIMIT_TOO_SMALL',
          error: 'source scan byte limit cannot fit the first complete packet',
        }), { status: 201 });
      }
      if (path.includes('/flows?')) {
        return new Response(JSON.stringify(responses['/api/v1/analysis-jobs/job-1/flows?page=1&page_size=50&include_filter=%7B%22has_payload%22%3Atrue%7D']), { status: 200 });
      }
      return new Response(JSON.stringify(responses[path] ?? { items: [] }), { status: responses[path] ? 200 : 404 });
    });
    renderAt('/analyses/job-1', fetchMock);

    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    await screen.findByRole('table', { name: 'Analysis flows' });
    await userEvent.click(screen.getByRole('button', { name: 'Download filtered capture' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'source scan byte limit cannot fit the first complete packet (source scan byte limit reached)',
    );
    expect(fetchMock).not.toHaveBeenCalledWith(
      '/api/v1/pcap-exports/filtered-export-too-small/download',
      expect.anything(),
    );
  });

  it('limits include and exclude filter groups to the API contract', async () => {
    renderAt('/analyses/job-1');
    const user = userEvent.setup();
    await userEvent.click(await screen.findByRole('button', { name: '작업 정보' }));
    await screen.findByRole('table', { name: 'Analysis flows' });
    const addInclude = screen.getByRole('button', { name: 'Add filter' });
    const addExclude = screen.getByRole('button', { name: 'Add filter out' });

    for (let index = 1; index < 20; index += 1) await user.click(addInclude);
    for (let index = 0; index < 20; index += 1) await user.click(addExclude);

    expect(addInclude).toBeDisabled();
    expect(addExclude).toBeDisabled();
    expect(screen.getByText('20 include · 20 exclude groups')).toBeInTheDocument();
  });

  it('renders an error state with retry when a request fails', async () => {
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { message: 'Storage unavailable' } }), { status: 503, headers: { 'content-type': 'application/json' } })));
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/']}><App /></MemoryRouter></QueryClientProvider>);
    expect(await screen.findByRole('alert')).toHaveTextContent('Storage unavailable');
    expect(screen.getByRole('button', { name: '다시 시도' })).toBeInTheDocument();
  });

  it('submits every required Controller analysis field', async () => {
    vi.stubGlobal('crypto', {});
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/analysis-jobs' && init?.method === 'POST') {
        return new Response(JSON.stringify({ id: 'job-new', name: 'Web analysis', status: 'CREATED' }), { status: 201 });
      }
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });
    renderAt('/analyses/new');
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    await screen.findByLabelText('Sensor A');
    await user.type(screen.getByLabelText('Analysis name'), 'Web analysis');
    await user.click(screen.getByLabelText('Sensor A'));
    await user.click(screen.getByText('Advanced options / 고급 설정'));
    await user.click(screen.getByRole('button', { name: '대형 서비스 노이즈 줄이기' }));
    await user.click(screen.getByRole('button', { name: 'Start analysis' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/analysis-jobs', expect.objectContaining({ method: 'POST' })));
    const call = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/analysis-jobs' && init?.method === 'POST');
    const body = JSON.parse(String(call?.[1]?.body));
    expect(body).toEqual(expect.objectContaining({
      name: 'Web analysis', sensor_ids: ['sensor-a'], mode: 'LIVE', internal_networks: ['10.0.0.0/8'],
      idempotency_key: expect.any(String), start_time: expect.any(String), end_time: expect.any(String),
      analysis: expect.objectContaining({
        minimum_candidate_score: 50,
        minimum_distinct_clients: 3,
        detector_weights: expect.objectContaining({
          common_destination: 0.25,
          protocol_similarity: 0.5,
          analyst_payload_signature: 1,
        }),
      }),
    }));
    expect(new Date(body.end_time).getTime()).toBeGreaterThan(new Date(body.start_time).getTime());
  });

  it('uses the server default when analysis starts before presets load', async () => {
    const pendingPresets = new Promise<Response>(() => undefined);
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/detector-weight-presets') return pendingPresets;
      if (path === '/api/v1/analysis-jobs' && init?.method === 'POST') {
        return new Response(JSON.stringify({ error: { message: 'stop after request capture' } }), { status: 503 });
      }
      return new Response(JSON.stringify(responses[path] ?? { items: [] }), { status: 200 });
    });
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', fetchMock);
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/analyses/new']}><App /></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();

    await screen.findByLabelText('Sensor A');
    await user.type(screen.getByLabelText('Analysis name'), 'Server default');
    await user.click(screen.getByLabelText('Sensor A'));
    await user.click(screen.getByRole('button', { name: 'Start analysis' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/analysis-jobs', expect.objectContaining({ method: 'POST' })));
    const call = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/analysis-jobs' && init?.method === 'POST');
    const body = JSON.parse(String(call?.[1]?.body));
    expect(body.analysis).not.toHaveProperty('detector_weights');
  });

  it('loads, reuses, and saves detector weight presets as defaults', async () => {
    const presetWeights = { common_destination: 0.25, periodic_beacon: 1.5 };
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/detector-weight-presets' && init?.method === 'POST') {
        return new Response(JSON.stringify({ id: 'preset-new', name: 'Case preset', detector_weights: presetWeights, is_default: true }), { status: 201 });
      }
      if (path === '/api/v1/detector-weight-presets') {
        return new Response(JSON.stringify({ items: [{ id: 'preset-default', name: 'Quiet shared services', detector_weights: presetWeights, is_default: true }] }), { status: 200 });
      }
      return new Response(JSON.stringify(responses[path] ?? { items: [] }), { status: 200 });
    });
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', fetchMock);
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/analyses/new']}><App /></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();

    await user.click(screen.getByText('Advanced options / 고급 설정'));
    await waitFor(() => expect(screen.getByLabelText(/공통 목적지/)).toHaveValue(0.25));
    expect(screen.getByLabelText('저장된 탐지 가중치 프리셋')).toHaveValue('preset-default');
    await user.type(screen.getByLabelText('새 프리셋 이름'), 'Case preset');
    await user.click(screen.getByLabelText('기본 프리셋으로 저장'));
    await user.click(screen.getByRole('button', { name: '현재 가중치 저장' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/detector-weight-presets', expect.objectContaining({ method: 'POST' })));
    const call = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/detector-weight-presets' && init?.method === 'POST');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual(expect.objectContaining({
      name: 'Case preset',
      set_as_default: true,
      detector_weights: expect.objectContaining({ common_destination: 0.25, periodic_beacon: 1.5 }),
    }));
  });

  it('uses the candidate job id and required bodies for candidate actions', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (init?.method === 'POST') return new Response(JSON.stringify({ id: 'created', status: 'CREATED' }), { status: 201 });
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });
    renderAt('/candidates/candidate-1');
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    await screen.findByRole('heading', { name: '203.0.113.9' });
    await userEvent.click(screen.getByRole('button', { name: '점수 조정 및 작업' }));
    await user.click(screen.getByRole('button', { name: 'Export candidate PCAP' }));
    await user.click(screen.getByRole('button', { name: 'Reanalyze' }));

    await user.click(screen.getByRole('button', { name: '근거 1 · 주기적 비콘' }));
    expect(screen.getByRole('heading', { name: '탐지 근거' })).toBeInTheDocument();
    expect(screen.getByText('주기적 비콘')).toBeInTheDocument();
    expect(screen.getByText('주기 통신 탐지기 · v1.0.0')).toBeInTheDocument();
    expect(screen.getByText('표본 수')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Traffic buckets' }));
    expect(screen.getByRole('table', { name: 'Candidate traffic buckets' })).toBeInTheDocument();

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/analysis-jobs/job-1/reanalyze', expect.objectContaining({ method: 'POST' })));
    const exportCall = fetchMock.mock.calls.find(([url]) => url === '/api/v1/pcap-exports');
    expect(JSON.parse(String(exportCall?.[1]?.body))).toEqual({ job_id: 'job-1', candidate_id: 'candidate-1' });
    const reanalyzeCall = fetchMock.mock.calls.find(([url]) => url === '/api/v1/analysis-jobs/job-1/reanalyze');
    expect(JSON.parse(String(reanalyzeCall?.[1]?.body))).toEqual({ idempotency_key: expect.any(String) });
  });

  it('downloads a completed candidate PCAP export', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/pcap-exports' && init?.method === 'POST') {
        return new Response(JSON.stringify({
          id: 'export-1',
          status: 'COMPLETED',
          matched_packet_count: 20,
          exported_packet_count: 12,
          truncated: true,
          truncation_reasons: ['SOURCE_PACKET_LIMIT'],
          filename: 'c2hunter-job-1-filtered-partial-export-1.pcapng',
        }), { status: 201 });
      }
      if (path === '/api/v1/pcap-exports/export-1/download') {
        expect(new Headers(init?.headers).get('authorization')).toBe('Bearer token');
        return new Response(new Blob(['pcap']), {
          status: 200,
          headers: {
            'content-type': 'application/vnd.tcpdump.pcap',
          },
        });
      }
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });
    vi.stubGlobal('URL', class extends URL { static createObjectURL = vi.fn(() => 'blob:candidate-pcap'); static revokeObjectURL = vi.fn(); });
    let downloadedFilename = '';
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloadedFilename = this.download;
    });
    renderAt('/candidates/candidate-1', fetchMock);

    await userEvent.click(await screen.findByRole('button', { name: '점수 조정 및 작업' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Export candidate PCAP' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/pcap-exports/export-1/download',
      expect.objectContaining({ headers: expect.objectContaining({ authorization: 'Bearer token' }) }),
    ));
    expect(URL.createObjectURL).toHaveBeenCalled();
    expect(click).toHaveBeenCalled();
    expect(downloadedFilename).toBe('c2hunter-job-1-filtered-partial-export-1.pcapng');
    expect(await screen.findByRole('status')).toHaveTextContent('Partial candidate PCAP downloaded (12 of 20 matched packets; source scan packet limit reached)');
  });

  it('explains when candidate export found no match in an incomplete source prefix', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/pcap-exports' && init?.method === 'POST') {
        return new Response(JSON.stringify({
          id: 'export-incomplete',
          status: 'FAILED',
          matched_packet_count: 0,
          truncated: true,
          truncation_reasons: ['SOURCE_PACKET_LIMIT'],
          error: 'no packets matched in the incomplete source prefix',
        }), { status: 201 });
      }
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });
    renderAt('/candidates/candidate-1', fetchMock);

    await userEvent.click(await screen.findByRole('button', { name: '점수 조정 및 작업' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Export candidate PCAP' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'no packets matched in the incomplete source prefix (source scan packet limit reached)',
    );
    expect(fetchMock).not.toHaveBeenCalledWith(
      '/api/v1/pcap-exports/export-incomplete/download',
      expect.anything(),
    );
  });

  it('records verdicts, looks up TI, and exports confirmed candidates to MISP', async () => {
    const original = responses['/api/v1/candidates/candidate-1'] as Record<string, unknown>;
    const automaticThreatIntelligence = {
      status: 'COMPLETED',
      origin: 'AUTO',
      fetched_at: '2026-07-20T10:59:00Z',
      summary: { malicious: 8, suspicious: 2, harmless: 12, abuse_confidence_score: 91, misp_event_count: 1 },
      providers: {
        virustotal: { status: 'OK', malicious: 8, suspicious: 2, harmless: 12, reputation: -20 },
        abuseipdb: { status: 'OK', abuse_confidence_score: 91, total_reports: 13, country_code: 'US', isp: 'Example ISP' },
        misp: { status: 'OK', attribute_count: 2, event_count: 1, matches: [{ event_id: '42' }] },
      },
    };
    let candidate: Record<string, unknown> = { ...original, threat_intelligence: automaticThreatIntelligence };
    let actionSequence = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/candidates/candidate-1/verdicts' && init?.method === 'POST') {
        const verdict = { id: 'verdict-1', verdict: 'CONFIRMED_C2', confidence: 'HIGH', note: 'Beacon verified', created_by: 'analyst', created_at: '2026-07-20T11:00:00Z' };
        const action = { id: 'action-pending', verdict_id: verdict.id, status: 'PENDING', note: 'Follow-up created', created_by: 'analyst', created_at: verdict.created_at };
        candidate = { ...candidate, workflow_status: 'ACTION_REQUIRED', action_status: 'PENDING', current_verdict: verdict, verdict_history: [verdict], current_action: action, action_history: [action] };
        return new Response(JSON.stringify(candidate), { status: 201 });
      }
      if (path === '/api/v1/candidates/candidate-1/actions' && init?.method === 'POST') {
        actionSequence += 1;
        const body = JSON.parse(String(init.body)) as { status: 'IN_PROGRESS' | 'COMPLETED'; note: string };
        const action = { id: `action-${actionSequence}`, verdict_id: 'verdict-1', ...body, created_by: 'analyst', created_at: `2026-07-20T11:0${actionSequence}:00Z`, completed_at: body.status === 'COMPLETED' ? `2026-07-20T11:0${actionSequence}:00Z` : null };
        candidate = { ...candidate, workflow_status: body.status === 'COMPLETED' ? 'ACTION_COMPLETED' : 'ACTION_IN_PROGRESS', action_status: body.status, current_action: action, action_history: [...(candidate.action_history as object[]), action] };
        return new Response(JSON.stringify(candidate), { status: 200 });
      }
      if (path === '/api/v1/candidates/candidate-1/threat-intelligence/lookups' && init?.method === 'POST') {
        const threatIntelligence = { fetched_at: '2026-07-20T11:01:00Z', summary: { malicious: 8, suspicious: 2, harmless: 12, abuse_confidence_score: 91 }, providers: { virustotal: { status: 'OK', malicious: 8, suspicious: 2, harmless: 12, reputation: -20 }, abuseipdb: { status: 'OK', abuse_confidence_score: 91, total_reports: 13, country_code: 'US', isp: 'Example ISP' } } };
        candidate = { ...candidate, threat_intelligence: threatIntelligence };
        return new Response(JSON.stringify(threatIntelligence), { status: 200 });
      }
      if (path === '/api/v1/candidates/candidate-1/misp-exports' && init?.method === 'POST') {
        const result = { status: 'EXPORTED', event_id: '42', attribute_id: '9001', created_at: '2026-07-20T11:02:00Z' };
        candidate = { ...candidate, misp_exports: [result] };
        return new Response(JSON.stringify(result), { status: 201 });
      }
      if (path === '/api/v1/candidates/candidate-1') return new Response(JSON.stringify(candidate), { status: 200 });
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });
    renderAt('/candidates/candidate-1', fetchMock);
    const user = userEvent.setup();

    await userEvent.click(await screen.findByRole('button', { name: '판정 및 외부 검증' }));
    expect(await screen.findByRole('heading', { name: '판정 및 외부 검증' })).toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: '판정 및 외부 검증' })).getByText('자동 조회 완료')).toBeInTheDocument();
    expect(screen.getByText('MISP 이벤트 1개')).toBeInTheDocument();
    expect(screen.getByText(/외부 평판은 판단 근거이며 자동 확정하지 않습니다/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'MISP로 전송' })).toBeDisabled();
    await user.selectOptions(screen.getByLabelText('Candidate verdict'), 'CONFIRMED_C2');
    await user.selectOptions(screen.getByLabelText('Verdict confidence'), 'HIGH');
    await user.type(screen.getByLabelText('Verdict note'), 'Beacon verified');
    await user.click(screen.getByRole('button', { name: '판정 저장' }));
    await waitFor(() => expect(screen.getByText('확정 C2')).toBeInTheDocument());
    expect(screen.getByRole('heading', { name: '후속 대응 조치' })).toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: '후속 대응 조치' })).getByText('조치 필요', { selector: '.workflow-badge' })).toBeInTheDocument();

    await user.type(screen.getByLabelText('조치 내용'), 'Host isolation initiated');
    await user.click(screen.getByRole('button', { name: '조치 시작' }));
    await waitFor(() => expect(within(screen.getByRole('region', { name: '후속 대응 조치' })).getByText('조치 중', { selector: '.workflow-badge' })).toBeInTheDocument());
    await user.type(screen.getByLabelText('조치 내용'), 'Host isolated and IOC blocked');
    await user.click(screen.getByRole('button', { name: '조치 완료' }));
    await waitFor(() => expect(within(screen.getByRole('region', { name: '후속 대응 조치' })).getByText('조치 완료', { selector: '.workflow-badge' })).toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: '외부 TI 다시 조회' }));
    expect(await screen.findByText('악성 8')).toBeInTheDocument();
    expect(screen.getByText('Abuse 신뢰도 91%')).toBeInTheDocument();

    await user.type(screen.getByLabelText('MISP event ID'), '42');
    await user.click(screen.getByRole('button', { name: 'MISP로 전송' }));
    expect(await screen.findByText(/Event 42/)).toBeInTheDocument();

    const verdictCall = fetchMock.mock.calls.find(([url]) => url === '/api/v1/candidates/candidate-1/verdicts');
    expect(JSON.parse(String(verdictCall?.[1]?.body))).toEqual({ verdict: 'CONFIRMED_C2', confidence: 'HIGH', note: 'Beacon verified' });
    const actionCalls = fetchMock.mock.calls.filter(([url]) => url === '/api/v1/candidates/candidate-1/actions');
    expect(actionCalls.map(([, init]) => JSON.parse(String(init?.body)))).toEqual([
      { status: 'IN_PROGRESS', note: 'Host isolation initiated' },
      { status: 'COMPLETED', note: 'Host isolated and IOC blocked' },
    ]);
    const mispCall = fetchMock.mock.calls.find(([url]) => url === '/api/v1/candidates/candidate-1/misp-exports');
    expect(JSON.parse(String(mispCall?.[1]?.body))).toEqual({ event_id: '42' });
  });

  it.each([
    ['PARTIAL', '자동 조회 부분 완료'],
    ['FAILED', '자동 조회 실패'],
  ])('shows the automatic TI %s state without reporting success', async (status, label) => {
    const original = responses['/api/v1/candidates/candidate-1'] as Record<string, unknown>;
    const candidate = {
      ...original,
      threat_intelligence: {
        status,
        origin: 'AUTO',
        fetched_at: '2026-07-20T10:59:00Z',
        summary: { malicious: 0, suspicious: 0, harmless: 0, abuse_confidence_score: 0 },
        providers: { virustotal: { status: 'ERROR', error: 'provider unavailable' } },
      },
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input);
      if (path === '/api/v1/candidates/candidate-1') return new Response(JSON.stringify(candidate), { status: 200 });
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });

    renderAt('/candidates/candidate-1', fetchMock);

    expect(await screen.findByText(label)).toBeInTheDocument();
    expect(screen.queryByText('자동 조회 완료')).not.toBeInTheDocument();
  });

  it('requires confirmation before permanently deleting a candidate', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/candidates/candidate-1' && init?.method === 'DELETE') return new Response(null, { status: 204 });
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });
    renderAt('/candidates/candidate-1');
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    await screen.findByRole('heading', { name: '203.0.113.9' });
    await userEvent.click(screen.getByRole('button', { name: '점수 조정 및 작업' }));

    await user.click(screen.getByRole('button', { name: 'Delete candidate' }));
    expect(screen.getByRole('dialog', { name: 'Delete candidate permanently' })).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalledWith('/api/v1/candidates/candidate-1', expect.objectContaining({ method: 'DELETE' }));
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog', { name: 'Delete candidate permanently' })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Delete candidate' }));
    await user.click(screen.getByRole('button', { name: 'Delete permanently' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/candidates/candidate-1', expect.objectContaining({ method: 'DELETE' })));
  });

  it('summarizes long detector metrics and reveals structured details on demand', async () => {
    const original = responses['/api/v1/candidates/candidate-1'] as Record<string, unknown>;
    responses['/api/v1/candidates/candidate-1'] = {
      ...original,
      evidence: [{
        type: 'PERIODIC_BEACON',
        detector: 'periodic_beacon',
        contribution: 15,
        description: 'Nested metric fixture',
        metrics: {
          sample_count: 7,
          period_seconds: 30,
          jitter_ratio: 0.12,
          confidence_score: 0.91,
          timing_window: { minimum_seconds: 25, maximum_seconds: 35 },
          phases: ['warmup', 'steady_state', 'confirmation', 'retained'],
        },
      }],
    };

    try {
      renderAt('/candidates/candidate-1');
      await userEvent.click(await screen.findByRole('button', { name: '근거 1 · 주기적 비콘' }));
      await screen.findByRole('heading', { name: '탐지 근거' });
      expect(screen.getByTitle('sample_count')).toBeVisible();
      const disclosureLabel = screen.getByText('상세 지표 2개 더 보기');
      const disclosure = disclosureLabel.closest('details');
      expect(disclosure).not.toHaveAttribute('open');
      expect(screen.queryByText('Timing Window')).not.toBeInTheDocument();
      expect(disclosure?.children).toHaveLength(1);

      await userEvent.click(disclosureLabel);
      expect(disclosure).toHaveAttribute('open');
      expect(screen.getByText('Timing Window')).toBeVisible();
      expect(screen.getByText('Minimum Seconds')).toBeInTheDocument();
      expect(screen.getByText('25초')).toBeInTheDocument();
      await userEvent.selectOptions(screen.getByLabelText('상세 지표 선택'), 'phases');
      expect(screen.getByText('Warmup')).toBeInTheDocument();
      expect(document.body).not.toHaveTextContent('{"minimum_seconds":25');
    } finally {
      responses['/api/v1/candidates/candidate-1'] = original;
    }
  });

  it('renders score adjustments safely when the Controller returns a non-string kind', async () => {
    const original = responses['/api/v1/candidates/candidate-1'] as Record<string, unknown>;
    responses['/api/v1/candidates/candidate-1'] = {
      ...original,
      adjustments: [{ kind: 7, points: -5, explanation: 'Imported adjustment' }],
    };

    try {
      renderAt('/candidates/candidate-1');
      await userEvent.click(await screen.findByRole('button', { name: '점수 조정 및 작업' }));
      expect(await screen.findByText('점수 조정 · Imported adjustment')).toBeInTheDocument();
    } finally {
      responses['/api/v1/candidates/candidate-1'] = original;
    }
  });

  it('previews a candidate flow and creates an analyst-guided C2 signature', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/analysis-jobs/job-1/flow-labels' && init?.method === 'POST') {
        return new Response(JSON.stringify({
          label: { id: 'label-new', verdict: 'C2', confidence: 'HIGH', note: 'Confirmed from malware trace', created_at: '2026-07-20T10:07:00Z' },
          signature: { ...(responses['/api/v1/payload-signatures?page_size=200'] as { items: unknown[] }).items[0] as object },
        }), { status: 201, headers: { 'content-type': 'application/json' } });
      }
      if (path === '/api/v1/analysis-jobs/job-1/flows/0123456789abcdef01234567/detection-guidance') {
        return new Response(JSON.stringify({
          flow_id: '0123456789abcdef01234567',
          candidate_ip: '203.0.113.9',
          initially_detected: false,
          suppressed_by_policy: false,
          current_score: 5,
          minimum_candidate_score: 20,
          score_gap: 15,
          conditions: [{ evidence_type: 'PERIODIC_BEACON', detector: 'periodic_beacon', contribution: 15, weighted_contribution: 15, description: '허용 jitter 범위 내 주기 통신', metrics: { sample_count: 5 } }],
          adjustments: [{ kind: 'SINGLE_HOST', points: -10, explanation: '단일 호스트 관측 감점' }],
          recommendations: [{ id: 'weight-periodic_beacon-2.00', kind: 'DETECTOR_WEIGHT', detector: 'periodic_beacon', current_value: 1, recommended_value: 2, projected_score: 20, score_gain: 15, rationale: '주기 통신 탐지기 가중치를 2로 조정하면 후보 임계점에 도달합니다.', risk: 'MEDIUM', risk_note: '같은 탐지 조건을 만족하는 정상 통신 점수도 함께 증가합니다.', reanalysis: { minimum_candidate_score: 20, detector_weights: { periodic_beacon: 2 } } }],
          recommended_reanalysis: { minimum_candidate_score: 20, detector_weights: { periodic_beacon: 2 } },
          warnings: ['추천값은 동일 데이터셋의 점수 변화만 계산하며 별도 데이터의 오탐률을 예측하지 않습니다.'],
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (path === '/api/v1/analysis-jobs/job-1/reanalyze' && init?.method === 'POST') {
        return new Response(JSON.stringify({ id: 'job-guided', name: 'Guided reanalysis', status: 'COMPLETED' }), { status: 201, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404, headers: { 'content-type': 'application/json' } });
    });
    renderAt('/candidates/candidate-1');
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();

    await userEvent.click(await screen.findByRole('button', { name: 'Flow review' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Inspect flow 0123456789abcdef01234567' }));
    expect(await screen.findByRole('table', { name: 'Candidate flows' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Preview payload 0123456789abcdef01234567' }));
    expect(await screen.findByText('beacon')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Mark C2 0123456789abcdef01234567' }));
    await user.type(screen.getByLabelText('Analyst note'), 'Confirmed from malware trace');
    await user.click(screen.getByRole('button', { name: 'Save C2 label' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/analysis-jobs/job-1/flow-labels', expect.objectContaining({ method: 'POST' })));
    const call = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/analysis-jobs/job-1/flow-labels' && init?.method === 'POST');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({
      flow_id: '0123456789abcdef01234567',
      verdict: 'C2',
      confidence: 'HIGH',
      note: 'Confirmed from malware trace',
      create_signature: true,
      signature_name: 'TCP 203.0.113.9 payload',
      signature_description: 'Confirmed from malware trace',
    });
    const guideHeading = await screen.findByRole('heading', { name: '탐지 조정 가이드' });
    const guide = guideHeading.closest('section');
    expect(guide).not.toBeNull();
    expect(within(guide as HTMLElement).getByText('주기적 비콘')).toBeInTheDocument();
    expect(within(guide as HTMLElement).getByText('현재 5점 · 후보 기준 20점 · 15점 부족')).toBeInTheDocument();
    expect(within(guide as HTMLElement).getByText('주기 통신 탐지기 가중치를 2로 조정하면 후보 임계점에 도달합니다.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '추천 설정으로 재분석' }));
    const reanalysisCall = await waitFor(() => {
      const found = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/analysis-jobs/job-1/reanalyze' && init?.method === 'POST' && String(init.body).includes('periodic_beacon'));
      expect(found).toBeDefined();
      return found;
    });
    expect(JSON.parse(String(reanalysisCall?.[1]?.body))).toEqual({
      idempotency_key: expect.any(String),
      minimum_candidate_score: 20,
      detector_weights: { periodic_beacon: 2 },
    });
  });

  it('lists and disables a versioned payload signature', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/payload-signatures/signature-1' && init?.method === 'PATCH') {
        const signature = (responses['/api/v1/payload-signatures?page_size=200'] as { items: Record<string, unknown>[] }).items[0];
        return new Response(JSON.stringify({ ...signature, enabled: false, version: 2 }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404, headers: { 'content-type': 'application/json' } });
    });
    renderAt('/payload-signatures');
    vi.stubGlobal('fetch', fetchMock);

    expect(await screen.findByRole('table', { name: 'Payload signatures' })).toBeInTheDocument();
    expect(screen.getByText(/×1\.0.*80.*×0\.2.*16/)).toBeVisible();
    await userEvent.click(screen.getByRole('button', { name: 'Disable TCP beacon payload' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/payload-signatures/signature-1', expect.objectContaining({ method: 'PATCH' })));
    const call = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/payload-signatures/signature-1' && init?.method === 'PATCH');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ enabled: false });
  });

  it('registers a trusted DNS policy without sending a blank expiration', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/allowlist' && init?.method === 'POST') {
        return new Response(JSON.stringify({ id: 'allow-1' }), { status: 201, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404, headers: { 'content-type': 'application/json' } });
    });
    renderAt('/allowlist');
    fireEvent.click(screen.getByRole('button', { name: 'Create entry' }));
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();

    expect(await screen.findByText(/Trusted DNS\/NTP policies reduce score only/)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText('Type'), 'TRUSTED_DNS');
    await user.type(screen.getByLabelText('Value'), '1.1.1.1');
    await user.type(screen.getByLabelText('Description'), 'Corporate resolver');
    await user.click(screen.getByRole('button', { name: 'Add entry' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/allowlist', expect.objectContaining({ method: 'POST' })));
    const call = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/allowlist' && init?.method === 'POST');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({
      type: 'TRUSTED_DNS',
      value: '1.1.1.1',
      description: 'Corporate resolver',
      enabled: true,
    });
  });

  it('converts an allowlist local expiration to an absolute UTC instant', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/allowlist' && init?.method === 'POST') {
        return new Response(JSON.stringify({ id: 'allow-utc' }), { status: 201, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404, headers: { 'content-type': 'application/json' } });
    });
    renderAt('/allowlist');
    fireEvent.click(screen.getByRole('button', { name: 'Create entry' }));
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();

    await user.type(screen.getByLabelText('Value'), '203.0.113.10');
    await user.type(screen.getByLabelText('Description'), 'Temporary exception');
    await user.type(screen.getByLabelText('Expires at'), '2099-08-13T09:30');
    await user.click(screen.getByRole('button', { name: 'Add entry' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/allowlist', expect.objectContaining({ method: 'POST' })));
    const call = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/allowlist' && init?.method === 'POST');
    const body = JSON.parse(String(call?.[1]?.body));
    expect(body.expires_at).toBe(new Date(2099, 7, 13, 9, 30).toISOString());
  });

  it('uses the next local minute as the minimum allowlist expiration', () => {
    vi.useFakeTimers();
    const now = new Date(2026, 7, 13, 9, 30, 40);
    vi.setSystemTime(now);
    try {
      renderAt('/allowlist');
    fireEvent.click(screen.getByRole('button', { name: 'Create entry' }));

      const expected = new Date(now);
      expected.setSeconds(0, 0);
      expected.setMinutes(expected.getMinutes() + 1);
      const local = new Date(expected.getTime() - expected.getTimezoneOffset() * 60_000);
      expect(screen.getByLabelText('Expires at')).toHaveAttribute('min', local.toISOString().slice(0, 16));
    } finally {
      vi.useRealTimers();
    }
  });

  it('does not submit an allowlist expiration that is no longer in the future', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input);
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404, headers: { 'content-type': 'application/json' } });
    });
    renderAt('/allowlist');
    fireEvent.click(screen.getByRole('button', { name: 'Create entry' }));
    vi.stubGlobal('fetch', fetchMock);

    fireEvent.change(screen.getByLabelText('Value'), { target: { value: '203.0.113.17' } });
    fireEvent.change(screen.getByLabelText('Description'), { target: { value: 'Expired while open' } });
    fireEvent.change(screen.getByLabelText('Expires at'), { target: { value: '2020-01-01T00:00' } });
    fireEvent.submit(screen.getByRole('button', { name: 'Add entry' }).closest('form')!);

    expect(await screen.findByRole('alert')).toHaveTextContent('Expiration must be in the future');
    expect(fetchMock).not.toHaveBeenCalledWith('/api/v1/allowlist', expect.objectContaining({ method: 'POST' }));
  });

  it('sends the Controller cancel request body', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (init?.method === 'POST') return new Response(JSON.stringify({ status: 'CANCELLED' }), { status: 200 });
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });
    renderAt('/analyses/job-1');
    vi.stubGlobal('fetch', fetchMock);
    await screen.findByRole('heading', { name: 'Investigation' });
    await userEvent.click(screen.getByRole('button', { name: '분석 취소' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/analysis-jobs/job-1/cancel', expect.objectContaining({ method: 'POST' })));
    const call = fetchMock.mock.calls.find(([url]) => url === '/api/v1/analysis-jobs/job-1/cancel');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ reason: 'operator requested from web console' });
  });

  it('lists analysis history and sends metadata updates and confirmed deletion', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path.startsWith('/api/v1/analysis-jobs?')) return new Response(JSON.stringify(responses['/api/v1/analysis-jobs']), { status: 200 });
      if (path === '/api/v1/analysis-jobs/job-1' && init?.method === 'PATCH') return new Response(JSON.stringify({ id: 'job-1', name: 'Renamed investigation', status: 'COMPLETED' }), { status: 200 });
      if (path === '/api/v1/analysis-jobs/job-1' && init?.method === 'DELETE') return new Response(null, { status: 204 });
      return new Response(JSON.stringify(responses[path]), { status: responses[path] ? 200 : 404 });
    });
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', fetchMock);
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/analyses']}><App /></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();

    expect(await screen.findByRole('table', { name: 'Analysis history' })).toBeInTheDocument();
    expect(screen.getByText('capture.pcap · 2.0 KiB')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit Investigation' }));
    await user.clear(screen.getByLabelText('Analysis name'));
    await user.type(screen.getByLabelText('Analysis name'), 'Renamed investigation');
    await user.clear(screen.getByLabelText('Analyst note'));
    await user.type(screen.getByLabelText('Analyst note'), 'Reviewed evidence');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/analysis-jobs/job-1', expect.objectContaining({ method: 'PATCH' })));
    const patchCall = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/analysis-jobs/job-1' && init?.method === 'PATCH');
    expect(JSON.parse(String(patchCall?.[1]?.body))).toEqual({ name: 'Renamed investigation', description: 'Reviewed evidence' });

    await user.click(screen.getByRole('button', { name: 'Delete Investigation' }));
    expect(screen.getByRole('dialog', { name: 'Delete analysis' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Delete permanently' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/analysis-jobs/job-1', expect.objectContaining({ method: 'DELETE' })));
  });

  it('accepts a PCAP at the 500 MiB boundary and sends it as the binary request body', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/pcap-analysis-jobs/initiate' && init?.method === 'POST') return new Response(JSON.stringify({ id: 'upload-job', name: 'Offline case', status: 'CREATED' }), { status: 201 });
      if (path === '/api/v1/analysis-jobs/upload-job') return new Response(JSON.stringify({ id: 'upload-job', name: 'Offline case', status: 'COMPLETED' }), { status: 200 });
      return new Response(JSON.stringify({ error: { message: 'missing fixture' } }), { status: 404 });
    });
    let sentBody: Blob | undefined;
    vi.stubGlobal('XMLHttpRequest', vi.fn(() => ({
      status: 202,
      responseText: JSON.stringify({ id: 'upload-job', name: 'Offline case', status: 'INGESTING' }),
      upload: {} as { onprogress?: (event: ProgressEvent) => void },
      onload: undefined as (() => void) | undefined,
      onerror: undefined as (() => void) | undefined,
      onabort: undefined as (() => void) | undefined,
      open() {}, setRequestHeader() {}, abort() {},
      send(body: Blob) { sentBody = body; this.upload.onprogress?.({ lengthComputable: true, loaded: body.size, total: body.size } as ProgressEvent); this.onload?.(); },
    })));
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', fetchMock);
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/analyses/upload']}><App /></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();
    const file = new File([new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1])], 'sample.pcap', { type: 'application/vnd.tcpdump.pcap' });
    Object.defineProperty(file, 'size', { value: 500 * 1024 * 1024 });
    await user.type(screen.getByLabelText('Analysis name'), 'Offline case');
    await user.upload(screen.getByLabelText('Capture file'), file);
    await user.click(screen.getByText('Advanced options / 고급 설정'));
    await user.click(screen.getByRole('button', { name: '대형 서비스 노이즈 줄이기' }));
    expect(screen.getByText('500.0 MiB').closest('[role="status"]')).toHaveTextContent('500.0 MiB');
    fireEvent.submit(screen.getByRole('button', { name: 'Upload and analyze' }).closest('form')!);

    await waitFor(() => expect(fetchMock.mock.calls.some(([url, init]) => String(url) === '/api/v1/pcap-analysis-jobs/initiate' && init?.method === 'POST')).toBe(true));
    const initiate = fetchMock.mock.calls.find(([url]) => String(url) === '/api/v1/pcap-analysis-jobs/initiate');
    const body = JSON.parse(String(initiate?.[1]?.body));
    expect(body).toMatchObject({ name: 'Offline case', filename: 'sample.pcap' });
    expect(body.analysis.detector_weights).toEqual(expect.objectContaining({
      common_destination: 0.25,
      protocol_similarity: 0.5,
      analyst_payload_signature: 1,
    }));
    expect(sentBody).toBe(file);
  });

  it('creates the job first and distinguishes bytes sent from durable upload acceptance', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/pcap-analysis-jobs/initiate' && init?.method === 'POST') return new Response(JSON.stringify({ id: 'staged-job', name: 'Staged case', status: 'CREATED', processing: { phase: 'UPLOAD_PENDING' } }), { status: 201 });
      if (path === '/api/v1/analysis-jobs/staged-job') return new Response(JSON.stringify({ id: 'staged-job', name: 'Staged case', status: 'INGESTING', processing: { phase: 'UPLOAD_STORED' }, analysis: { module: 'c2' } }), { status: 200 });
      if (path === '/api/v1/analysis-jobs/staged-job/candidates?page=1&page_size=25&minimum_score=0&sort=-score') return new Response(JSON.stringify({ items: [], page: 1, page_size: 25, total: 0 }), { status: 200 });
      return new Response(JSON.stringify({ error: { message: 'missing fixture' } }), { status: 404 });
    });
    class StagedUploadRequest {
      status = 202;
      responseText = JSON.stringify({ id: 'staged-job', status: 'INGESTING', processing: { phase: 'UPLOAD_STORED' } });
      upload: { onprogress?: (event: ProgressEvent) => void } = {};
      onload?: () => void;
      onerror?: () => void;
      onabort?: () => void;
      method = '';
      url = '';
      open(method: string, url: string) { this.method = method; this.url = url; }
      setRequestHeader() {}
      send(body: Blob) { this.upload.onprogress?.({ lengthComputable: true, loaded: body.size, total: body.size } as ProgressEvent); }
      abort() {}
    }
    let uploadRequest: StagedUploadRequest | undefined;
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('XMLHttpRequest', vi.fn(() => { uploadRequest = new StagedUploadRequest(); return uploadRequest; }));
    localStorage.setItem('c2hunter-token', 'token');
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/analyses/upload']}><App /></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Analysis name'), 'Staged case');
    await user.upload(screen.getByLabelText('Capture file'), new File([new Uint8Array([1, 2, 3, 4])], 'capture.pcap', { type: 'application/vnd.tcpdump.pcap' }));
    fireEvent.submit(screen.getByRole('button', { name: 'Upload and analyze' }).closest('form')!);

    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url) === '/api/v1/pcap-analysis-jobs/initiate')).toBe(true));
    await waitFor(() => expect(uploadRequest?.url).toBe('/api/v1/pcap-analysis-jobs/staged-job/capture'));
    expect(screen.getByRole('status')).toHaveTextContent('전송 완료 · 서버 저장 확인 중');
    const initiate = fetchMock.mock.calls.find(([url]) => String(url) === '/api/v1/pcap-analysis-jobs/initiate');
    expect(JSON.parse(String(initiate?.[1]?.body))).toMatchObject({ name: 'Staged case', filename: 'capture.pcap' });

    await act(async () => uploadRequest?.onload?.());
    expect(await screen.findByRole('heading', { name: 'Staged case' })).toBeInTheDocument();
  });

  it('retries a failed capture upload against the already-created job', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/pcap-analysis-jobs/initiate' && init?.method === 'POST') {
        return new Response(JSON.stringify({ id: 'retry-job', name: 'Retry case', status: 'CREATED' }), { status: 201 });
      }
      if (path === '/api/v1/analysis-jobs/retry-job') {
        return new Response(JSON.stringify({ id: 'retry-job', name: 'Retry case', status: 'INGESTING', processing: { phase: 'UPLOAD_STORED' } }), { status: 200 });
      }
      if (path === '/api/v1/analysis-jobs/retry-job/candidates?page=1&page_size=25&minimum_score=0&sort=-score') {
        return new Response(JSON.stringify({ items: [], page: 1, page_size: 25, total: 0 }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: { message: 'missing fixture' } }), { status: 404 });
    });
    const requests: Array<{ url: string; fail: boolean }> = [];
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('XMLHttpRequest', vi.fn(() => {
      const request = {
        status: requests.length === 0 ? 0 : 202,
        responseText: JSON.stringify({ id: 'retry-job', name: 'Retry case', status: 'INGESTING' }),
        upload: {} as { onprogress?: (event: ProgressEvent) => void },
        onload: undefined as (() => void) | undefined,
        onerror: undefined as (() => void) | undefined,
        onabort: undefined as (() => void) | undefined,
        url: '',
        open(_method: string, url: string) { this.url = url; },
        setRequestHeader() {}, abort() {},
        send(body: Blob) {
          const fail = requests.length === 0;
          requests.push({ url: this.url, fail });
          this.upload.onprogress?.({ lengthComputable: true, loaded: body.size, total: body.size } as ProgressEvent);
          queueMicrotask(() => fail ? this.onerror?.() : this.onload?.());
        },
      };
      return request;
    }));
    localStorage.setItem('c2hunter-token', 'token');
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/analyses/upload']}><App /></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Analysis name'), 'Retry case');
    await user.upload(screen.getByLabelText('Capture file'), new File([new Uint8Array([1, 2, 3])], 'retry.pcap'));
    fireEvent.submit(screen.getByRole('button', { name: 'Upload and analyze' }).closest('form')!);

    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url) === '/api/v1/pcap-analysis-jobs/initiate')).toBe(true));
    await waitFor(() => expect(requests).toHaveLength(1));
    expect(await screen.findByRole('link', { name: '생성된 작업 보기' })).toHaveAttribute('href', '/analyses/retry-job');
    fireEvent.submit(screen.getByRole('button', { name: 'Upload and analyze' }).closest('form')!);

    expect(await screen.findByRole('heading', { name: 'Retry case' })).toBeInTheDocument();
    expect(fetchMock.mock.calls.filter(([url]) => String(url) === '/api/v1/pcap-analysis-jobs/initiate')).toHaveLength(1);
    expect(requests.map(request => request.url)).toEqual([
      '/api/v1/pcap-analysis-jobs/retry-job/capture',
      '/api/v1/pcap-analysis-jobs/retry-job/capture',
    ]);
  });

  it('uses the server default for PCAP upload when weights are untouched', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/v1/pcap-analysis-jobs/initiate' && init?.method === 'POST') {
        return new Response(JSON.stringify({ id: 'upload-job', status: 'CREATED' }), { status: 201 });
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    });
    vi.stubGlobal('XMLHttpRequest', vi.fn(() => ({
      status: 202,
      responseText: JSON.stringify({ id: 'upload-job', status: 'INGESTING' }),
      upload: {} as { onprogress?: (event: ProgressEvent) => void },
      onload: undefined as (() => void) | undefined,
      onerror: undefined as (() => void) | undefined,
      onabort: undefined as (() => void) | undefined,
      open() {}, setRequestHeader() {}, abort() {},
      send(body: Blob) { this.upload.onprogress?.({ lengthComputable: true, loaded: body.size, total: body.size } as ProgressEvent); },
    })));
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', fetchMock);
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/analyses/upload']}><App /></MemoryRouter></QueryClientProvider>);
    const user = userEvent.setup();
    const file = new File([new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1])], 'sample.pcap', { type: 'application/vnd.tcpdump.pcap' });

    await user.type(screen.getByLabelText('Analysis name'), 'Server default PCAP');
    await user.upload(screen.getByLabelText('Capture file'), file);
    fireEvent.submit(screen.getByRole('button', { name: 'Upload and analyze' }).closest('form')!);

    await waitFor(() => expect(fetchMock.mock.calls.some(([url, init]) => String(url) === '/api/v1/pcap-analysis-jobs/initiate' && init?.method === 'POST')).toBe(true));
    const initiate = fetchMock.mock.calls.find(([url]) => String(url) === '/api/v1/pcap-analysis-jobs/initiate');
    expect(JSON.parse(String(initiate?.[1]?.body)).analysis).not.toHaveProperty('detector_weights');
  });

  it('rejects a PCAP larger than 500 MiB before upload', async () => {
    const fetchMock = vi.fn();
    localStorage.setItem('c2hunter-token', 'token');
    vi.stubGlobal('fetch', fetchMock);
    render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={['/analyses/upload']}><App /></MemoryRouter></QueryClientProvider>);
    const file = new File([new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1])], 'too-large.pcap', { type: 'application/vnd.tcpdump.pcap' });
    Object.defineProperty(file, 'size', { value: 500 * 1024 * 1024 + 1 });

    await userEvent.upload(screen.getByLabelText('Capture file'), file);

    expect(screen.getByRole('alert')).toHaveTextContent('PCAP files must be 500 MiB or smaller.');
    expect(fetchMock.mock.calls.some(([url, init]) => String(url).startsWith('/api/v1/pcap-analysis-jobs?') && init?.method === 'POST')).toBe(false);
  });
});
