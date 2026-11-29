import { readFileSync } from 'node:fs';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import DDoSAIInterpretation from '../src/DDoSAIInterpretation';
import { DDoSDetailContext } from '../src/ddosDetailContext';
import { ReportLanguageContext } from '../src/reportLanguageContext';

const findingId: string = JSON.parse(readFileSync('tests/fixtures/ddos-report-contract.json', 'utf8')).findings[0].id;
const inspectionName = `Inspect current report, not verified saved evidence: ${findingId}`;
const clients: QueryClient[] = [];
afterEach(() => clients.splice(0).forEach(client => client.clear()));

async function setup(status?: string, overrides: { completed?: boolean; datasetId?: string; jobId?: string } = {}) {
  localStorage.setItem('c2hunter-report-language', 'en');
  const run = status ? {
    id: 'saved', analysis_kind: 'DDOS_ATTACK', analysis_job_id: 'job', dataset_id: 'dataset',
    status, language: 'en',
    ddos_interpretation: { schema_version: 'ddos-interpretation-v1', kind: 'MODEL_INTERPRETATION', language: 'en', summary: 'Bounded hypothesis.', risk_context: [{ interpretation: 'Inspect target logs.', uncertainty: 'Impact unknown.', finding_ids: [findingId] }], prioritized_checks: [], response_considerations: [], limitations: ['Impact is unmeasured.'] },
  } : undefined;
  vi.stubGlobal('fetch', vi.fn(async (input: unknown) => Response.json(
    String(input).endsWith('/ai-capabilities') ? { available: false }
      : String(input).endsWith('/ai-runs/saved') ? run : { items: run ? [run] : [] },
  )));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  clients.push(client);
  const current = vi.fn(() => true), navigateFinding = vi.fn();
  const context = {
    owner: 'source:ai', prefix: 'source', select: vi.fn(), current, navigateFinding,
    jobId: overrides.jobId ?? 'job', datasetId: overrides.datasetId ?? 'dataset',
    hasFinding: () => true, statusTarget: null as HTMLElement | null, setStatusTarget: vi.fn(),
  };
  const tree = () => <QueryClientProvider client={client}><ReportLanguageContext.Provider value="en"><DDoSDetailContext.Provider value={{ ...context }}><DDoSAIInterpretation jobId="job" completed={overrides.completed ?? true}/></DDoSDetailContext.Provider></ReportLanguageContext.Provider></QueryClientProvider>;
  const view = render(tree());
  await waitFor(() => expect(client.isFetching()).toBe(0));
  current.mockClear();
  return { ...view, tree, context, current, navigateFinding };
}

it.each([undefined, 'QUEUED', 'PREPARING', 'ANALYZING', 'VALIDATING', 'FAILED', 'CANCELLED'])('does not inspect the full source just to derive unavailable navigation for %s', async status => {
  const { rerender, tree, context, current } = await setup(status);
  context.owner = 'source:finding';
  rerender(tree());
  expect(current).not.toHaveBeenCalled();
  context.statusTarget = document.createElement('div');
  rerender(tree());
  expect(current).not.toHaveBeenCalled();
});

it.each([{ completed: false }, { datasetId: 'other' }, { jobId: 'other' }])('short-circuits impossible completed-run navigation for %j', async overrides => {
  const { rerender, tree, current } = await setup('COMPLETED', overrides);
  rerender(tree());
  expect(current).not.toHaveBeenCalled();
  expect(screen.getByRole('button', { name: inspectionName })).toBeDisabled();
});

it('still checks render-time authority and refuses a captured navigation after revocation', async () => {
  const { rerender, tree, current, navigateFinding } = await setup('COMPLETED');
  rerender(tree());
  expect(current).toHaveBeenCalledOnce();
  const button = screen.getByRole('button', { name: inspectionName });
  expect(button).toBeEnabled();
  current.mockReturnValue(false);
  fireEvent.click(button);
  expect(navigateFinding).not.toHaveBeenCalled();
  rerender(tree());
  expect(button).toBeDisabled();
});

it('still admits current matching completed-run navigation', async () => {
  const { current, navigateFinding } = await setup('COMPLETED');
  fireEvent.click(screen.getByRole('button', { name: inspectionName }));
  expect(current).toHaveBeenCalled();
  expect(navigateFinding).toHaveBeenCalledOnce();
  expect(navigateFinding).toHaveBeenCalledWith(findingId);
});
