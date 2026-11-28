'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseClangNinja,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/clangninja');
const { ClangNinjaViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLE_DIR = path.join(__dirname, '..', 'samples');

test('parses Clang -ftime-trace JSON with slow templates, heavy headers, local paths and secrets', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'engine-build.ftime-trace.json'));
  const parsed = parseClangNinja(buf, 'engine-build.ftime-trace.json');
  assert.equal(parsed.meta.format, 'Clang -ftime-trace');
  assert.ok(parsed.hotspots.length >= 5);
  assert.ok(parsed.findings.some((f) => f.rule === 'SLOW_TEMPLATE_INSTANTIATION' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'HEAVY_HEADER_PARSE' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'LOCAL_PATH_LEAK' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'EMBEDDED_SECRET' && f.severity === 'error'));
});

test('parses compile_commands.json with unsafe compiler flags and secrets', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'compile_commands.json'));
  const parsed = parseClangNinja(buf, 'compile_commands.json');
  assert.equal(parsed.meta.format, 'Compilation Database');
  assert.equal(parsed.hotspots.length, 3);
  assert.ok(parsed.findings.some((f) => f.rule === 'UNSAFE_COMPILER_FLAG' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'EMBEDDED_SECRET' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'LOCAL_PATH_LEAK'));
});

test('parses .ninja_log with slow targets and parallelism stats', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'release.ninja_log'));
  const parsed = parseClangNinja(buf, 'release.ninja_log');
  assert.equal(parsed.meta.format, 'Ninja Build Log (v5)');
  assert.equal(parsed.hotspots.length, 4);
  assert.ok(parsed.findings.some((f) => f.rule === 'SLOW_NINJA_TARGET' && f.severity === 'error'));
  assert.ok(parsed.runtime.some((r) => r.name === 'effective_parallelism'));
});

test('view model filters by text, kind and findings and returns detail', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'engine-build.ftime-trace.json'));
  const parsed = parseClangNinja(buf, 'engine-build.ftime-trace.json');
  const vm = new ClangNinjaViewModel(parsed, 'engine-build.ftime-trace.json', buf.length);
  assert.equal(vm.count(), parsed.rows.length);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 3);
  assert.ok(vm.setFilter({ text: 'boost' }) >= 1);
  const d = vm.detail(parsed.rows[0].index);
  assert.ok(d && d.attrs && d.raw);
});

test('builds audit, diff and CSV/Markdown inventories', () => {
  const a = parseClangNinja(fs.readFileSync(path.join(SAMPLE_DIR, 'engine-build.ftime-trace.json')), 'engine-build.ftime-trace.json');
  const b = parseClangNinja(fs.readFileSync(path.join(SAMPLE_DIR, 'release.ninja_log')), 'release.ninja_log');
  const audit = buildAuditMarkdown([{ fileName: 'engine-build.ftime-trace.json', parsed: a }]);
  const diff = buildDiffMarkdown('engine-build.ftime-trace.json', a, 'release.ninja_log', b);
  const invMd = buildInventoryMarkdown(a, 'engine-build.ftime-trace.json');
  const invCsv = buildInventoryCsv(a);
  assert.ok(audit.includes('# Clang & Ninja Build Trace Audit'));
  assert.ok(diff.includes('# Clang & Ninja Build Trace Diff'));
  assert.ok(invMd.includes('InstantiateClass'));
  assert.ok(invCsv.startsWith('index,line,name,scope,kind,badge,value,risk,security'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 's.js', styleUri: 's.css', title: 'engine-build.ftime-trace.json', nonce: 'abc123' });
  assert.ok(html.includes(csp('vscode-webview://x', 'abc123')));
  assert.ok(html.includes('nonce="abc123"'));
});
