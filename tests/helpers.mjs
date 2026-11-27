import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  auditMarkdown,
  extractLinks,
  isSafeMarkdown,
  sanitizeMarkdown,
  validateMarkdown
} from '../src/index.mjs';

export { assert };
export const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const cliPath = path.join(repoRoot, 'bin', 'mdcage.mjs');

export function codes(value) {
  return value.findings.map((finding) => finding.code);
}

export function hasCode(value, code) {
  return codes(value).includes(code);
}

export function assertFinding(value, code) {
  assert.ok(hasCode(value, code), 'expected ' + code + ' in ' + codes(value).join(','));
}

export function assertNoFinding(value, code) {
  assert.ok(!hasCode(value, code), 'unexpected ' + code + ' in ' + codes(value).join(','));
}

export function expectUnsafe(input, code, options) {
  const report = auditMarkdown(input, options);
  assert.equal(report.safe, false, 'audit should be unsafe for ' + JSON.stringify(input));
  assertFinding(report, code);
  assert.equal(isSafeMarkdown(input, options), false);
  assert.equal(validateMarkdown(input, options), false);
  const result = sanitizeMarkdown(input, options);
  assertFinding(result, code);
  const second = sanitizeMarkdown(result.markdown, options);
  assert.equal(second.markdown, result.markdown, 'sanitized output must be idempotent');
  return result;
}

export function expectNeutralized(input, code, forbiddenFragments, options) {
  const result = expectUnsafe(input, code, options);
  for (const fragment of forbiddenFragments) {
    assert.ok(!result.markdown.includes(fragment), 'output still contains ' + fragment + ': ' + result.markdown);
  }
  return result;
}

export function expectSafe(input, options) {
  const report = auditMarkdown(input, options);
  assert.deepEqual(report.findings, [], 'expected no findings for ' + JSON.stringify(input));
  assert.equal(report.safe, true);
  assert.equal(isSafeMarkdown(input, options), true);
  assert.equal(validateMarkdown(input, options), true);
  const result = sanitizeMarkdown(input, options);
  assert.deepEqual(result.findings, []);
  assert.equal(result.markdown, input);
  assert.equal(result.changed, false);
  const second = sanitizeMarkdown(result.markdown, options);
  assert.equal(second.markdown, result.markdown, 'safe output must be idempotent');
  return result;
}

export function runCli(args, input, extra) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    input,
    encoding: 'utf8',
    windowsHide: true,
    ...(extra || {})
  });
}

export function makeTempDir(prefix) {
  const scratchRoot = process.platform === 'win32' ? path.join(os.tmpdir(), 'agent-work') : '/private/tmp/agent-work';
  fs.mkdirSync(scratchRoot, { recursive: true });
  return fs.mkdtempSync(path.join(scratchRoot, prefix || 'L1489-mdcage-'));
}

export function cleanupTempDir(directory) {
  fs.rmSync(directory, { recursive: true, force: true });
}

export function repoText(relative) {
  return fs.readFileSync(path.join(repoRoot, relative), 'utf8');
}

export function repoJson(relative) {
  return JSON.parse(repoText(relative));
}

export function listRepoFiles(relative) {
  const root = path.join(repoRoot, relative);
  const output = [];
  const walk = (directory) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) output.push(path.relative(repoRoot, full));
    }
  };
  walk(root);
  return output.sort();
}
export { auditMarkdown, extractLinks, isSafeMarkdown, sanitizeMarkdown, validateMarkdown };
