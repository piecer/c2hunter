import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import ts from 'typescript';
import { expect, it } from 'vitest';

const extracted = ['AnalysisHistory.tsx', 'analysis.ts', 'AsyncState.tsx', 'listData.ts', 'viewFormatting.ts'];
const sourceRoot = resolve(import.meta.dirname, '../src');
const parse = (text: string) => ts.createSourceFile('boundary.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
function source(name: string) {
  const path = resolve(sourceRoot, name);
  expect(existsSync(path), `Missing independently owned module: ${name}`).toBe(true);
  return parse(readFileSync(path, 'utf8'));
}
function nodes<T extends ts.Node>(root: ts.Node, predicate: (node: ts.Node) => node is T): T[] {
  const found: T[] = [];
  const visit = (node: ts.Node) => { if (predicate(node)) found.push(node); ts.forEachChild(node, visit); };
  visit(root);
  return found;
}
function runtimeImports(root: ts.SourceFile) {
  return nodes(root, ts.isImportDeclaration).filter(node => {
    if (node.importClause?.isTypeOnly) return false;
    const bindings = node.importClause?.namedBindings;
    return !bindings || !ts.isNamedImports(bindings) || !!node.importClause?.name || !bindings.elements.every(item => item.isTypeOnly);
  });
}

// This is a source dependency/ownership guard, not a dynamic-JavaScript sandbox.
function boundaryViolations(root: ts.SourceFile): string[] {
  const violations: string[] = [];
  const aliases = new Map<string, string>();
  for (const declaration of runtimeImports(root)) {
    const bindings = declaration.importClause?.namedBindings;
    if (bindings && ts.isNamedImports(bindings)) {
      for (const item of bindings.elements) if (!item.isTypeOnly) aliases.set(item.name.text, (item.propertyName ?? item.name).text);
    }
  }
  const name = (node: ts.Node): string => {
    if (ts.isIdentifier(node)) return aliases.get(node.text) ?? node.text;
    if (ts.isPropertyAccessExpression(node)) return node.name.text;
    if (ts.isElementAccessExpression(node) && ts.isStringLiteral(node.argumentExpression)) return node.argumentExpression.text;
    return '';
  };
  const dependency = (node: ts.Node | undefined) => {
    if (node && ts.isStringLiteral(node) && /(?:^|\/)(?:App|main)(?:\.[cm]?[jt]sx?)?$/.test(node.text)) violations.push(`upstream:${node.text}`);
  };
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) dependency(node.moduleSpecifier);
    if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) dependency(node.argument.literal);
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const callee = name(node.expression);
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword || callee === 'require') dependency(node.arguments?.[0]);
      if (['fetch', 'XMLHttpRequest', 'QueryClient', 'QueryClientProvider', 'createContext', 'createRoot', 'hydrateRoot'].includes(callee)) violations.push(`ownership:${callee}`);
    }
    if (ts.isJsxSelfClosingElement(node) || ts.isJsxOpeningElement(node)) {
      if (name(node.tagName).endsWith('Provider')) violations.push(`provider:${name(node.tagName)}`);
    }
    ts.forEachChild(node, visit);
  };
  visit(root);
  return violations;
}

it.each(extracted)('%s remains below App and reuses the existing transport/provider owners', file => {
  expect(boundaryViolations(source(file))).toEqual([]);
});

it.each(['analysis.ts', 'AsyncState.tsx', 'listData.ts', 'viewFormatting.ts'])('%s has no runtime imports, including domain-report UI', file => {
  expect(runtimeImports(source(file)).map(node => node.moduleSpecifier.getText())).toEqual([]);
});

it('App routes to the extracted page without a navigation key and retains the authentication-epoch Shell key', () => {
  const app = source('App.tsx');
  const imports = nodes(app, ts.isImportDeclaration).filter(node => ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === './AnalysisHistory');
  expect(imports).toHaveLength(1);
  const pageName = imports[0].importClause?.name?.text;
  expect(pageName).toBeTruthy();
  const elements = nodes(app, ts.isJsxSelfClosingElement);
  const pages = elements.filter(node => node.tagName.getText() === pageName);
  expect(pages).toHaveLength(1);
  expect(pages[0].attributes.properties.some(node => ts.isJsxAttribute(node) && node.name.getText() === 'key')).toBe(false);
  const route = elements.find(node => node.tagName.getText() === 'Route' && node.attributes.properties.some(attribute => ts.isJsxAttribute(attribute) && attribute.name.getText() === 'path' && attribute.initializer && ts.isStringLiteral(attribute.initializer) && attribute.initializer.text === '/analyses'));
  expect(route).toBeDefined();
  expect(nodes(route!, ts.isJsxSelfClosingElement)).toContain(pages[0]);
  const shell = nodes(app, ts.isJsxOpeningElement).find(node => node.tagName.getText() === 'Shell');
  const key = shell?.attributes.properties.find(node => ts.isJsxAttribute(node) && node.name.getText() === 'key');
  expect(key && ts.isJsxAttribute(key) && key.initializer?.getText()).toBe('{authentication.epoch}');
  const localFunctions = nodes(app, ts.isFunctionDeclaration).map(node => node.name?.text);
  expect(localFunctions).not.toContain('AnalysisHistory');
  expect(localFunctions).not.toContain('AnalysisResult');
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

it('accepts type-only report references, existing api calls and query hooks without false transport matches', () => {
  const leaf = parse('import type { NetworkAnomalyReport } from "./NetworkAnomalyPanel"; import { type DDoSAttackReport } from "./DDoSAttackPanel";');
  expect(runtimeImports(leaf)).toEqual([]);
  expect(boundaryViolations(leaf)).toEqual([]);
  expect(boundaryViolations(parse('import { api } from "./api"; import { useQuery } from "@tanstack/react-query"; const query = useQuery({ queryFn: () => api.get("/analysis-jobs") });'))).toEqual([]);
});
