import test from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  assert,
  cleanupTempDir,
  cliPath,
  makeTempDir,
  runCli
} from './helpers.mjs';

test('CLI help exits zero', () => {
  const result = runCli(['--help']);
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('mdcage audit'));
});

test('CLI version exits zero', () => {
  const result = runCli(['--version']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), '1.0.0');
});

test('CLI without arguments is a usage error', () => {
  const result = runCli([]);
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('Usage:'));
});

test('CLI unknown command is a usage error', () => {
  const result = runCli(['wat']);
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('unknown command'));
});

test('CLI unknown option is a usage error', () => {
  const result = runCli(['audit', '-', '--wat'], '');
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('unknown option'));
});

test('CLI requires exactly one input', () => {
  const result = runCli(['audit'], '');
  assert.equal(result.status, 2);
});

test('audit safe stdin exits zero', () => {
  const result = runCli(['audit', '-'], '[x](https://example.com)\n');
  assert.equal(result.status, 0);
  assert.ok(result.stdout.startsWith('safe\n'));
});

test('audit unsafe stdin exits one', () => {
  const result = runCli(['audit', '-'], '[x](javascript:alert(1))\n');
  assert.equal(result.status, 1);
  assert.ok(result.stdout.startsWith('unsafe\n'));
  assert.ok(result.stdout.includes('MDCAGE_DANGEROUS_LINK_SCHEME'));
});

test('audit json output is parseable', () => {
  const result = runCli(['audit', '-', '--json'], '[x](javascript:alert(1))\n');
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout);
  assert.equal(report.safe, false);
  assert.equal(report.findings[0].code, 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('audit json safe output is parseable', () => {
  const result = runCli(['audit', '-', '--json'], 'safe\n');
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).safe, true);
});

test('sanitize safe stdin exits zero and preserves input', () => {
  const result = runCli(['sanitize', '-'], 'safe\n');
  assert.equal(result.status, 0);
  assert.equal(result.stdout, 'safe\n');
});

test('sanitize unsafe stdin exits one and writes clean markdown', () => {
  const result = runCli(['sanitize', '-'], '[x](javascript:alert(1))\n');
  assert.equal(result.status, 1);
  assert.equal(result.stdout, 'x\n');
});

test('sanitize strips html comments from stdin', () => {
  const result = runCli(['sanitize', '-'], 'a <!-- hidden --> b\n');
  assert.equal(result.status, 1);
  assert.equal(result.stdout, 'a  b\n');
});

test('extract-links human output contains fields', () => {
  const result = runCli(['extract-links', '-'], '[x](https://example.com)\n');
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('link\thttps\tsafe'));
});

test('extract-links json output is parseable', () => {
  const result = runCli(['extract-links', '-', '--json'], '[x](https://example.com)\n');
  assert.equal(result.status, 0);
  const links = JSON.parse(result.stdout);
  assert.equal(links[0].destination, 'https://example.com');
});

test('extract-links unsafe input exits one but still emits links', () => {
  const result = runCli(['extract-links', '-', '--json'], '[x](javascript:x)\n');
  assert.equal(result.status, 1);
  assert.equal(JSON.parse(result.stdout)[0].risk, 'blocked-scheme');
});

test('CLI reads a file input', () => {
  const dir = makeTempDir('L1481-cli-file-');
  try {
    const file = path.join(dir, 'input.md');
    fs.writeFileSync(file, '[x](https://example.com)\n', 'utf8');
    const result = runCli(['audit', file]);
    assert.equal(result.status, 0);
  } finally {
    cleanupTempDir(dir);
  }
});

test('sanitize writes an output file', () => {
  const dir = makeTempDir('L1481-cli-out-');
  try {
    const inputFile = path.join(dir, 'input.md');
    const outputFile = path.join(dir, 'output.md');
    fs.writeFileSync(inputFile, '[x](javascript:alert(1))\n', 'utf8');
    const result = runCli(['sanitize', inputFile, '--out', outputFile]);
    assert.equal(result.status, 1);
    assert.equal(fs.readFileSync(outputFile, 'utf8'), 'x\n');
  } finally {
    cleanupTempDir(dir);
  }
});

test('--out is rejected for audit', () => {
  const result = runCli(['audit', '-', '--out', 'x'], '');
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('--out is only valid'));
});

test('--preset docs allows public image in audit', () => {
  const result = runCli(['audit', '-', '--preset', 'docs'], '![x](https://cdn.example.com/x.png)\n');
  assert.equal(result.status, 0);
});

test('--preset agent rejects http link', () => {
  const result = runCli(['audit', '-', '--preset', 'agent'], '[x](http://example.com)\n');
  assert.equal(result.status, 1);
});

test('invalid preset is a clean error', () => {
  const result = runCli(['audit', '-', '--preset', 'nope'], 'x');
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('MDCAGE_INVALID_OPTIONS'));
});

test('--max-bytes enforces truncation', () => {
  const result = runCli(['audit', '-', '--max-bytes', '5'], '123456789');
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MDCAGE_MAX_BYTES'));
});

test('invalid --max-bytes is a usage error', () => {
  const result = runCli(['audit', '-', '--max-bytes', 'nan'], 'x');
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('--max-bytes'));
});

test('missing input file is a clean error', () => {
  const result = runCli(['audit', '/private/tmp/agent-work/L1481-no-such-file.md']);
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('cannot read input'));
});

test('invalid UTF-8 input is rejected cleanly', () => {
  const result = spawnSync(process.execPath, [cliPath, 'audit', '-'], {
    input: Buffer.from([0xff, 0xfe, 0xfd]),
    encoding: 'buffer',
    windowsHide: true
  });
  assert.equal(result.status, 2);
  assert.ok(result.stderr.toString('utf8').includes('not valid UTF-8'));
});

test('stderr neutralizes bidirectional controls in user supplied arguments', () => {
  const result = runCli(['wat\u202eabc']);
  assert.equal(result.status, 2);
  assert.ok(!result.stderr.includes('\u202e'));
});

test('stderr neutralizes C0 controls in user supplied arguments', () => {
  const result = runCli(['wat\u0007abc']);
  assert.equal(result.status, 2);
  assert.ok(!result.stderr.includes('\u0007'));
});

test('CLI handles CRLF input', () => {
  const result = runCli(['audit', '-'], 'one\r\n[x](https://example.com)\r\n');
  assert.equal(result.status, 0);
});

test('CLI handles empty input', () => {
  const result = runCli(['audit', '-'], '');
  assert.equal(result.status, 0);
});

test('CLI sanitize empty input writes empty output', () => {
  const result = runCli(['sanitize', '-'], '');
  assert.equal(result.status, 0);
  assert.equal(result.stdout, '');
});

test('CLI bin file exists', () => {
  assert.equal(fs.existsSync(cliPath), true);
});

if (process.platform !== 'win32') {
  test('CLI bin is executable on POSIX', () => {
    const mode = fs.statSync(cliPath).mode;
    assert.notEqual(mode & 0o111, 0);
  });
}

test('CLI usage documents exit codes', () => {
  const result = runCli(['--help']);
  assert.ok(result.stdout.includes('0 safe'));
  assert.ok(result.stdout.includes('1 unsafe'));
  assert.ok(result.stdout.includes('2 usage'));
});

test('stdin byte cap stays bounded and truncates oversized input', () => {
  const result = runCli(['audit', '-', '--max-bytes', '10'], 'x'.repeat(200000));
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MDCAGE_MAX_BYTES'));
});

test('stderr neutralizes format controls in user supplied arguments', () => {
  const result = runCli(['wat\u00adabc']);
  assert.equal(result.status, 2);
  assert.ok(!result.stderr.includes('\u00ad'));
});
