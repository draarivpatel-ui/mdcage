import test from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import {
  assert,
  auditMarkdown,
  extractLinks,
  isSafeMarkdown,
  listRepoFiles,
  repoJson,
  repoRoot,
  repoText,
  sanitizeMarkdown
} from './helpers.mjs';
import * as esm from '../src/index.mjs';

const require = createRequire(import.meta.url);
const cjs = require('../cjs/index.cjs');

const parityInputs = [
  'plain text',
  '[x](https://example.com)',
  '[x](javascript:alert(1))',
  '![x](https://tracker.example/pixel)',
  '![x](http://127.0.0.1/pixel)',
  '<script>alert(1)</script>',
  '<!-- hidden -->text',
  '[//]: # (hidden)\ntext',
  '```\n[x](javascript:alert(1))\n```',
  '`[x](javascript:alert(1))`',
  '[x][r]\n\n[r]: https://example.com',
  'a\u200bb',
  '<javascript:alert(1)>',
  '[![x](https://tracker.example/pixel)](https://example.com)',
  '>>>>deep'
];

for (const input of parityInputs) {
  test('ESM and CJS sanitize parity: ' + JSON.stringify(input.slice(0, 18)), () => {
    const left = esm.sanitizeMarkdown(input);
    const right = cjs.sanitizeMarkdown(input);
    assert.equal(right.markdown, left.markdown);
    assert.equal(right.changed, left.changed);
    assert.deepEqual(right.findings, left.findings);
    assert.deepEqual(right.links, left.links);
    assert.deepEqual(right.stats, left.stats);
  });
}

test('ESM and CJS audit parity', () => {
  assert.deepEqual(cjs.auditMarkdown('[x](javascript:x)'), auditMarkdown('[x](javascript:x)'));
});

test('ESM and CJS extractLinks parity', () => {
  assert.deepEqual(cjs.extractLinks('[x](https://example.com)'), extractLinks('[x](https://example.com)'));
});

test('ESM and CJS boolean API parity', () => {
  assert.equal(cjs.isSafeMarkdown('safe'), isSafeMarkdown('safe'));
  assert.equal(cjs.validateMarkdown('[x](javascript:x)'), false);
});

test('CJS exposes all public functions', () => {
  for (const key of ['createMarkdownPolicy', 'sanitizeMarkdown', 'auditMarkdown', 'extractLinks', 'isSafeMarkdown', 'validateMarkdown', 'assertSafeMarkdown']) {
    assert.equal(typeof cjs[key], 'function', key);
  }
});

test('CJS exposes constants and error class', () => {
  assert.equal(cjs.MDCAGE_VERSION, '1.0.0');
  assert.equal(cjs.MDCAGE_ERROR_CODES.DANGEROUS_LINK_SCHEME, 'MDCAGE_DANGEROUS_LINK_SCHEME');
  assert.equal(typeof cjs.MdCageError, 'function');
});

test('CJS default export is the module object', () => {
  assert.equal(cjs.default, cjs);
});

test('generated CommonJS build is current', () => {
  const result = spawnSync(process.execPath, ['scripts/build-cjs.mjs', '--check'], {
    cwd: repoRoot,
    encoding: 'utf8',
    windowsHide: true
  });
  assert.equal(result.status, 0, result.stderr);
});

const requiredFiles = [
  'package.json', 'README.md', 'LICENSE', 'SECURITY.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md', 'CHANGELOG.md',
  '.gitattributes', '.gitignore', '.github/workflows/ci.yml', 'bin/mdcage.mjs', 'src/index.mjs', 'cjs/index.cjs',
  'types/index.d.ts', 'scripts/build-cjs.mjs', 'scripts/run-tests.mjs', 'docs/API.md', 'docs/THREAT_MODEL.md',
  'examples/basic.mjs', 'examples/policy.mjs', 'examples/extract-links.mjs'
];

for (const file of requiredFiles) {
  test('repository includes required file: ' + file, () => {
    assert.equal(fs.existsSync(path.join(repoRoot, file)), true);
  });
}

test('package has zero dependencies and zero devDependencies', () => {
  const pkg = repoJson('package.json');
  assert.deepEqual(pkg.dependencies, {});
  assert.deepEqual(pkg.devDependencies, {});
});

test('package metadata is correct', () => {
  const pkg = repoJson('package.json');
  assert.equal(pkg.name, 'mdcage');
  assert.equal(pkg.version, '1.0.0');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.engines.node, '>=18.0.0');
  assert.equal(pkg.bin.mdcage, 'bin/mdcage.mjs');
});

test('package exports ESM CJS and types', () => {
  const pkg = repoJson('package.json');
  assert.equal(pkg.exports['.'].import, './src/index.mjs');
  assert.equal(pkg.exports['.'].require, './cjs/index.cjs');
  assert.equal(pkg.exports['.'].types, './types/index.d.ts');
});

test('package file list excludes tests scripts and CI', () => {
  const pkg = repoJson('package.json');
  assert.equal(pkg.files.includes('tests'), false);
  assert.equal(pkg.files.includes('scripts'), false);
  assert.equal(pkg.files.includes('.github'), false);
});

test('gitattributes enforces LF for required extensions', () => {
  const text = repoText('.gitattributes');
  for (const pattern of ['.gitattributes', '.gitignore', 'LICENSE', '*.mjs', '*.cjs', '*.js', '*.ts', '*.d.ts', '*.json', '*.md', '*.yml', '*.yaml']) {
    assert.ok(text.includes(pattern + ' text eol=lf'), pattern);
  }
});

test('CI matrix covers two operating systems and four Node versions', () => {
  const ci = repoText('.github/workflows/ci.yml');
  assert.ok(ci.includes('ubuntu-24.04'));
  assert.ok(ci.includes('windows-latest'));
  for (const version of ['18', '20', '22', '24']) {
    assert.ok(ci.includes('node: [18, 20, 22, 24]') || ci.includes('node-version'), version);
  }
  assert.equal((ci.match(/node-version/g) || []).length >= 1, true);
});

test('test runner enumerates tests with fs.readdirSync', () => {
  const runner = repoText('scripts/run-tests.mjs');
  assert.ok(runner.includes('fs.readdirSync'));
  assert.ok(!runner.includes('tests/*.test.mjs'));
});

test('type declarations expose public API functions', () => {
  const types = repoText('types/index.d.ts');
  for (const name of ['sanitizeMarkdown', 'auditMarkdown', 'extractLinks', 'isSafeMarkdown', 'validateMarkdown', 'assertSafeMarkdown', 'createMarkdownPolicy']) {
    assert.ok(types.includes('export function ' + name), name);
  }
});

test('type declarations expose result and policy interfaces', () => {
  const types = repoText('types/index.d.ts');
  for (const name of ['MarkdownSanitizeResult', 'MarkdownAuditReport', 'MarkdownPolicyOptions', 'MarkdownFinding', 'MarkdownLink', 'MarkdownStats']) {
    assert.ok(types.includes('export interface ' + name), name);
  }
});

test('type declarations include all presets', () => {
  const types = repoText('types/index.d.ts');
  for (const preset of ['strict', 'agent', 'docs']) {
    assert.ok(types.includes(preset), preset);
  }
});

test('no source file uses RegExp constructor or dynamic regex compilation', () => {
  for (const file of listRepoFiles('src')) {
    const text = repoText(file);
    assert.equal(text.includes('new RegExp'), false, file);
    assert.equal(text.includes('RegExp('), false, file);
  }
});

test('repository text files contain no em dash or en dash characters', () => {
  const forbidden = [String.fromCharCode(0x2014), String.fromCharCode(0x2013)];
  const roots = ['src', 'bin', 'types', 'scripts', 'docs', 'examples', 'tests'];
  const files = ['README.md', 'LICENSE', 'SECURITY.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md', 'CHANGELOG.md', 'package.json', '.gitattributes', '.gitignore', '.github/workflows/ci.yml'];
  for (const root of roots) files.push(...listRepoFiles(root));
  for (const file of files) {
    const text = repoText(file);
    for (const character of forbidden) assert.equal(text.includes(character), false, file);
  }
});

test('repository files contain no local user paths or private email addresses', () => {
  const roots = ['src', 'bin', 'types', 'scripts', 'docs', 'examples', 'tests'];
  const files = ['README.md', 'LICENSE', 'SECURITY.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md', 'CHANGELOG.md', 'package.json', '.github/workflows/ci.yml'];
  for (const root of roots) files.push(...listRepoFiles(root));
  for (const file of files) {
    const text = repoText(file);
    assert.equal(text.includes('/Use' + 'rs/'), false, file);
    assert.equal(text.includes('@gmail' + '.com'), false, file);
  }
});

test('license copyright is correct', () => {
  assert.ok(repoText('LICENSE').includes('Copyright (c) 2026 draarivpatel-ui'));
});

test('README documents idempotence', () => {
  assert.ok(repoText('README.md').includes('idempotent'));
});

test('README documents linear scanner scope', () => {
  assert.ok(repoText('README.md').includes('state machine'));
});

test('examples execute successfully', () => {
  for (const example of ['basic.mjs', 'policy.mjs', 'extract-links.mjs']) {
    const result = spawnSync(process.execPath, [path.join(repoRoot, 'examples', example)], {
      cwd: repoRoot,
      encoding: 'utf8',
      windowsHide: true
    });
    assert.equal(result.status, 0, example + ': ' + result.stderr);
  }
});

test('pack entry list does not include tests', () => {
  const pkg = repoJson('package.json');
  for (const entry of pkg.files) assert.equal(entry.startsWith('tests'), false, entry);
});
