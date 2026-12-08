import ts from 'typescript';
import { expect, it } from 'vitest';
import { boundaryViolations, nodes, parse, runtimeImports, source } from './phase2FeatureBoundary';

it.each(['CandidateDetail.tsx', 'CandidateStatus.tsx', 'MiniChart.tsx', 'analysis.ts', 'viewFormatting.ts', 'listData.ts'])('%s stays below App and borrows transport/provider owners', file => {
  expect(boundaryViolations(source(file))).toEqual([]);
});

it('routes to the extracted detail page and preserves both route-ID and authentication remount boundaries', async () => {
  source('CandidateDetail.tsx');
  expect(Object.keys(await import('../src/CandidateDetail'))).toEqual(['default']);
  const app = source('App.tsx');
  const declarations = nodes(app, ts.isFunctionDeclaration).map(node => node.name?.text);
  for (const name of ['CandidateDetail', 'CandidateDetailOwner', 'CandidateAIAnalysis', 'CandidateEnrichmentPanel', 'EvidenceMetrics', 'MiniChart', 'CandidateWorkflowBadge', 'CandidateThreatIntel']) expect(declarations).not.toContain(name);
  const imported = nodes(app, ts.isImportDeclaration).find(node => ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === './CandidateDetail');
  expect(imported?.importClause?.name?.text).toBe('CandidateDetail');
  const route = nodes(app, ts.isJsxSelfClosingElement).find(node => node.tagName.getText() === 'Route' && node.attributes.properties.some(attribute => ts.isJsxAttribute(attribute) && attribute.name.getText() === 'path' && attribute.initializer?.getText() === '"/candidates/:id"'));
  expect(route).toBeDefined();
  const page = nodes(route!, ts.isJsxSelfClosingElement).find(node => node.tagName.getText() === 'CandidateDetail');
  expect(page?.attributes.properties).toHaveLength(0);
  const shell = nodes(app, ts.isJsxOpeningElement).find(node => node.tagName.getText() === 'Shell');
  expect(shell?.attributes.properties.find(node => ts.isJsxAttribute(node) && node.name.getText() === 'key')?.getText()).toBe('key={authentication.epoch}');
  const owner = nodes(source('CandidateDetail.tsx'), ts.isJsxSelfClosingElement).find(node => node.tagName.getText() === 'CandidateDetailOwner');
  expect(owner?.attributes.getText()).toBe('key={id} id={id}');
});

it('keeps AI, enrichment and flow owners unconditional, using visibility rather than unmounting', () => {
  const detail = source('CandidateDetail.tsx');
  for (const name of ['CandidateAIAnalysis', 'CandidateEnrichmentPanel', 'FlowReviewPanel']) {
    const element = nodes(detail, ts.isJsxSelfClosingElement).find(node => node.tagName.getText() === name);
    expect(element).toBeDefined();
    expect(ts.isJsxElement(element!.parent)).toBe(true);
    expect(element!.attributes.properties.some(node => ts.isJsxAttribute(node) && node.name.getText() === 'visible')).toBe(true);
  }
});

it('presentation modules export separate React functions, never domain helpers or types', () => {
  for (const name of ['CandidateStatus.tsx', 'MetricValue.tsx', 'MiniChart.tsx']) {
    const exports = source(name).statements.filter(node => ts.canHaveModifiers(node) && ts.getModifiers(node)?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword));
    expect(exports.length).toBeGreaterThan(0);
    expect(exports.every(ts.isFunctionDeclaration)).toBe(true);
  }
});

it('shared leaves have no reverse feature dependency and domain reports remain type-only', () => {
  for (const name of ['candidate.ts', 'payloadSignature.ts', 'analysis.ts', 'listData.ts', 'viewFormatting.ts', 'CandidateStatus.tsx', 'detectionLabels.ts', 'MetricValue.tsx', 'MiniChart.tsx', 'idempotencyKey.ts']) {
    const file = source(name);
    expect(nodes(file, ts.isImportDeclaration).filter(node => ts.isStringLiteral(node.moduleSpecifier) && /(?:App|CandidateDetail|FlowReview)$/.test(node.moduleSpecifier.text))).toEqual([]);
    const reportUi = /(?:NetworkAnomalyPanel|DDoSAttackPanel|C2DiscoverySelection|HistoricalReferenceDetails)$/;
    expect(runtimeImports(file).filter(node => ts.isStringLiteral(node.moduleSpecifier) && reportUi.test(node.moduleSpecifier.text))).toEqual([]);
  }
  const detail = source('CandidateDetail.tsx');
  expect(nodes(detail, ts.isImportDeclaration).some(node => ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === './idempotencyKey')).toBe(true);
  expect(nodes(detail, ts.isVariableDeclaration).some(node => node.name.getText() === 'idempotencySequence')).toBe(false);
});

it.each([
  ['import { default as Shell } from "./App";', 'upstream:./App'],
  ['type Shell = import("./main").Shell;', 'upstream:./main'],
  ['import { createContext as owner } from "react"; owner(null);', 'ownership:createContext'],
  ['import { QueryClient as Owner } from "@tanstack/react-query"; new Owner();', 'ownership:QueryClient'],
  ['import { QueryClientProvider as Scope } from "@tanstack/react-query"; const detail = <Scope/>;', 'provider:QueryClientProvider'],
  ['new globalThis.XMLHttpRequest();', 'ownership:XMLHttpRequest'],
])('rejects the detail-boundary negative control %s', (text, violation) => {
  expect(boundaryViolations(parse(text))).toContain(violation);
});
