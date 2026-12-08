import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import ts from 'typescript';
import { expect } from 'vitest';

const sourceRoot = resolve(import.meta.dirname, '../src');
export const parse = (text: string) => ts.createSourceFile('boundary.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
export function source(name: string) {
  const path = resolve(sourceRoot, name);
  expect(existsSync(path), `Missing independently owned module: ${name}`).toBe(true);
  return parse(readFileSync(path, 'utf8'));
}
export function nodes<T extends ts.Node>(root: ts.Node, predicate: (node: ts.Node) => node is T): T[] {
  const found: T[] = [];
  const visit = (node: ts.Node) => { if (predicate(node)) found.push(node); ts.forEachChild(node, visit); };
  visit(root);
  return found;
}
export function runtimeImports(root: ts.SourceFile) {
  return nodes(root, ts.isImportDeclaration).filter(node => {
    if (node.importClause?.isTypeOnly) return false;
    const bindings = node.importClause?.namedBindings;
    return !bindings || !ts.isNamedImports(bindings) || !!node.importClause?.name || !bindings.elements.every(item => item.isTypeOnly);
  });
}

// This is a source dependency/ownership guard, not a dynamic-JavaScript sandbox.
export function boundaryViolations(root: ts.SourceFile): string[] {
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
