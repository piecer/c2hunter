import ts from 'typescript';
import { expect, it } from 'vitest';
import { boundaryViolations, nodes, parse, runtimeImports, source } from './phase2FeatureBoundary';

it.each(['FlowReview.tsx', 'candidate.ts', 'payloadSignature.ts', 'detectionLabels.ts', 'MetricValue.tsx', 'idempotencyKey.ts'])('%s owns its feature below App without a transport/provider', file => {
  expect(boundaryViolations(source(file))).toEqual([]);
});

it('exports only the two real flow callers and removes the entire owner cluster from App', async () => {
  source('FlowReview.tsx');
  const feature = await import('../src/FlowReview');
  expect(Object.keys(feature).sort()).toEqual(['FlowReviewPanel', 'JobFlowReviewPanel']);
  const functions = nodes(source('App.tsx'), ts.isFunctionDeclaration).map(node => node.name?.text);
  for (const name of ['JobFlowReviewPanel', 'FlowReviewPanel', 'FlowReviewRow', 'useFlowOwnerLifetime', 'DetectionGuidancePanel', 'FlowPagination', 'FlowFilterGroup']) expect(functions).not.toContain(name);
});

it('App composes the job panel with the unchanged job key and visibility, not a new provider', () => {
  const app = source('App.tsx');
  expect(nodes(app, ts.isImportDeclaration).some(node => ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === './FlowReview')).toBe(true);
  const panel = nodes(app, ts.isJsxSelfClosingElement).find(node => node.tagName.getText() === 'JobFlowReviewPanel');
  expect(panel?.attributes.getText()).toBe("key={`flow-review-${j.id}`} job={j} onInvestigate={investigate} visible={view === 'work'}");
});

it('domain types never import runtime UI and the idempotency sequence has one shared owner', () => {
  expect(runtimeImports(source('candidate.ts')).map(node => node.moduleSpecifier.getText())).toEqual(["'./listData'"]);
  expect(runtimeImports(source('payloadSignature.ts'))).toEqual([]);
  for (const name of ['App.tsx', 'FlowReview.tsx']) {
    const file = source(name);
    expect(nodes(file, ts.isVariableDeclaration).some(node => node.name.getText() === 'idempotencySequence')).toBe(false);
    expect(nodes(file, ts.isImportDeclaration).some(node => ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === './idempotencyKey')).toBe(true);
  }
  expect(nodes(source('idempotencyKey.ts'), ts.isVariableDeclaration).filter(node => node.name.getText() === 'idempotencySequence')).toHaveLength(1);
});

it.each([
  ['import Page from "./App";', 'upstream:./App'],
  ['import type { Job } from "../App.tsx";', 'upstream:../App.tsx'],
  ['export { default } from "./App";', 'upstream:./App'],
  ['const page = import("./App");', 'upstream:./App'],
  ['const page = require("./App");', 'upstream:./App'],
  ['type Job = import("./App").Job;', 'upstream:./App'],
  ['fetch("/analysis-jobs");', 'ownership:fetch'],
  ['window.fetch("/analysis-jobs");', 'ownership:fetch'],
  ['window["fetch"]("/analysis-jobs");', 'ownership:fetch'],
  ['new XMLHttpRequest();', 'ownership:XMLHttpRequest'],
  ['import { QueryClient as Client } from "@tanstack/react-query"; new Client();', 'ownership:QueryClient'],
  ['import * as Query from "@tanstack/react-query"; new Query.QueryClient();', 'ownership:QueryClient'],
  ['import { QueryClientProvider as Owner } from "@tanstack/react-query"; const page = <Owner/>;', 'provider:QueryClientProvider'],
  ['const page = <Context.Provider><Page/></Context.Provider>;', 'provider:Provider'],
])('detects a forbidden dependency/owner in %s', (text, violation) => {
  expect(boundaryViolations(parse(text))).toContain(violation);
});

it('accepts feature type-only report references, existing api calls and query hooks without false transport matches', () => {
  const leaf = parse('import type { NetworkAnomalyReport } from "./NetworkAnomalyPanel"; import { type DDoSAttackReport } from "./DDoSAttackPanel";');
  expect(runtimeImports(leaf)).toEqual([]);
  expect(boundaryViolations(leaf)).toEqual([]);
  expect(boundaryViolations(parse('import { api } from "./api"; import { useQuery } from "@tanstack/react-query"; const query = useQuery({ queryFn: () => api.get("/analysis-jobs") });'))).toEqual([]);
});