import test from 'node:test';
import {
  assert,
  assertFinding,
  auditMarkdown,
  codes,
  expectSafe,
  expectUnsafe,
  extractLinks,
  isSafeMarkdown,
  sanitizeMarkdown
} from './helpers.mjs';
import {
  CODE,
  MDCAGE_ERROR_CODES,
  MARKDOWN_POLICY_PRESETS,
  MdCageError,
  assertSafeMarkdown,
  createMarkdownPolicy,
  validateMarkdown
} from '../src/index.mjs';

test('sanitizeMarkdown returns the documented top-level shape', () => {
  const result = sanitizeMarkdown('[x](https://example.com)');
  assert.deepEqual(Object.keys(result).sort(), ['changed', 'findings', 'links', 'markdown', 'stats']);
  assert.equal(typeof result.markdown, 'string');
  assert.equal(typeof result.changed, 'boolean');
  assert.ok(Array.isArray(result.findings));
  assert.ok(Array.isArray(result.links));
  assert.equal(typeof result.stats, 'object');
});

test('auditMarkdown returns the documented top-level shape', () => {
  const report = auditMarkdown('[x](https://example.com)');
  assert.deepEqual(Object.keys(report).sort(), ['findings', 'links', 'safe', 'stats']);
  assert.equal(report.safe, true);
});

test('sanitize result is frozen', () => {
  const result = sanitizeMarkdown('[x](https://example.com)');
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.findings), true);
  assert.equal(Object.isFrozen(result.links), true);
  assert.equal(Object.isFrozen(result.links[0]), true);
  assert.equal(Object.isFrozen(result.stats), true);
});

test('audit result is frozen', () => {
  const report = auditMarkdown('[x](https://example.com)');
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.findings), true);
  assert.equal(Object.isFrozen(report.links), true);
  assert.equal(Object.isFrozen(report.stats), true);
});

test('extractLinks returns a frozen array of frozen records', () => {
  const links = extractLinks('[x](https://example.com)');
  assert.equal(Object.isFrozen(links), true);
  assert.equal(Object.isFrozen(links[0]), true);
});

test('createMarkdownPolicy returns a frozen policy', () => {
  const policy = createMarkdownPolicy();
  assert.equal(Object.isFrozen(policy), true);
  assert.equal(Object.isFrozen(policy.allowedImageHosts), true);
  assert.equal(Object.isFrozen(policy.allowedSchemes), true);
});

test('strict preset exists and is frozen', () => {
  assert.equal(MARKDOWN_POLICY_PRESETS.strict.preset, 'strict');
  assert.equal(Object.isFrozen(MARKDOWN_POLICY_PRESETS.strict), true);
});

test('agent preset exists and narrows schemes', () => {
  assert.equal(MARKDOWN_POLICY_PRESETS.agent.preset, 'agent');
  assert.deepEqual([...MARKDOWN_POLICY_PRESETS.agent.allowedSchemes], ['https', 'mailto']);
});

test('docs preset exists and allows public external images', () => {
  assert.equal(MARKDOWN_POLICY_PRESETS.docs.preset, 'docs');
  assert.equal(MARKDOWN_POLICY_PRESETS.docs.allowExternalImages, true);
});

test('string preset name is accepted directly', () => {
  expectSafe('![x](https://cdn.example.com/x.png)', 'docs');
});

test('preset object form is accepted', () => {
  expectSafe('![x](https://cdn.example.com/x.png)', { preset: 'docs' });
});

test('preset can be combined with overrides', () => {
  const result = sanitizeMarkdown('[a](https://a) [b](https://b)', { preset: 'docs', maxLinks: 1 });
  assertFinding(result, 'MDCAGE_MAX_LINKS');
});

test('created policy can be reused', () => {
  const policy = createMarkdownPolicy({ preset: 'docs', allowedImageHosts: ['cdn.example.com'] });
  expectSafe('![x](https://cdn.example.com/x.png)', policy);
});

test('options object is not mutated', () => {
  const options = { preset: 'docs', maxLinks: 10 };
  const before = JSON.stringify(options);
  sanitizeMarkdown('[x](https://example.com)', options);
  assert.equal(JSON.stringify(options), before);
});

test('CODE and MDCAGE_ERROR_CODES are the same object', () => {
  assert.equal(CODE, MDCAGE_ERROR_CODES);
});

for (const input of [undefined, null, 0, 1, false, true, {}, [], Buffer.from('x')]) {
  test('non-string input throws typed MdCageError: ' + Object.prototype.toString.call(input), () => {
    assert.throws(() => sanitizeMarkdown(input), (error) => {
      assert.equal(error instanceof MdCageError, true);
      assert.equal(error.code, 'MDCAGE_INVALID_INPUT');
      return true;
    });
  });
}

const invalidOptions = [
  ['unknown key', { noSuchOption: true }, 'noSuchOption'],
  ['unknown preset', { preset: 'nope' }, 'preset'],
  ['boolean as object', { allowHtml: 1 }, 'allowHtml'],
  ['negative maxBytes', { maxBytes: -1 }, 'maxBytes'],
  ['fraction maxLinks', { maxLinks: 1.5 }, 'maxLinks'],
  ['zero maxLines', { maxLines: 0 }, 'maxLines'],
  ['allowedSchemes not array', { allowedSchemes: 'https' }, 'allowedSchemes'],
  ['invalid scheme entry', { allowedSchemes: ['1bad'] }, 'allowedSchemes'],
  ['allowed hosts not array', { allowedImageHosts: 'example.com' }, 'allowedImageHosts'],
  ['invalid host entry', { allowedImageHosts: ['bad host'] }, 'allowedImageHosts']
];

for (const [name, options, key] of invalidOptions) {
  test('invalid options throw typed MdCageError: ' + name, () => {
    assert.throws(() => auditMarkdown('x', options), (error) => {
      assert.equal(error instanceof MdCageError, true);
      assert.equal(error.code, 'MDCAGE_INVALID_OPTIONS');
      assert.equal(error.key, key);
      return true;
    });
  });
}

test('isSafeMarkdown and validateMarkdown agree', () => {
  assert.equal(isSafeMarkdown('safe'), validateMarkdown('safe'));
  assert.equal(isSafeMarkdown('[x](javascript:x)'), validateMarkdown('[x](javascript:x)'));
});

test('assertSafeMarkdown returns report for safe input', () => {
  const report = assertSafeMarkdown('safe');
  assert.equal(report.safe, true);
});

test('assertSafeMarkdown throws first finding for unsafe input', () => {
  assert.throws(() => assertSafeMarkdown('[x](javascript:x)'), (error) => {
    assert.equal(error instanceof MdCageError, true);
    assert.equal(error.code, 'MDCAGE_DANGEROUS_LINK_SCHEME');
    assert.ok(Array.isArray(error.findings));
    return true;
  });
});

test('critical finding has critical severity', () => {
  const report = auditMarkdown('[x](javascript:x)');
  assert.equal(report.findings[0].severity, 'critical');
});

test('private image finding has high severity', () => {
  const report = auditMarkdown('![x](http://127.0.0.1/x)', { allowExternalImages: true });
  assert.equal(report.findings.find((finding) => finding.code === 'MDCAGE_PRIVATE_IMAGE_HOST').severity, 'high');
});

test('unused reference finding has low severity', () => {
  const report = auditMarkdown('[u]: https://example.com\ntext');
  assert.equal(report.findings[0].severity, 'low');
});

test('maxBytes truncates oversized input and reports the limit', () => {
  const input = 'a'.repeat(100) + '[x](javascript:x)';
  const result = expectUnsafe(input, 'MDCAGE_MAX_BYTES', { maxBytes: 100 });
  assert.equal(result.stats.inputBytes, input.length);
  assert.equal(result.stats.processedBytes, 100);
  assert.ok(!result.markdown.includes('javascript'));
});

test('maxBytes handles multibyte characters without splitting a pair', () => {
  const input = '😀'.repeat(50);
  const result = sanitizeMarkdown(input, { maxBytes: 21 });
  assert.equal(result.markdown, '😀'.repeat(5));
  assertFinding(result, 'MDCAGE_MAX_BYTES');
});

test('maxLines removes later lines and reports the limit', () => {
  const result = expectUnsafe('one\ntwo\nthree\nfour', 'MDCAGE_MAX_LINES', { maxLines: 2 });
  assert.equal(result.markdown, 'one\ntwo\n');
  assert.equal(result.stats.lines, 2);
});

test('maxLinks neutralizes links after the configured cap', () => {
  const input = '[a](https://a.example) [b](https://b.example) [c](https://c.example)';
  const result = expectUnsafe(input, 'MDCAGE_MAX_LINKS', { maxLinks: 2 });
  assert.equal(result.links.length, 3);
  assert.equal(result.links[2].risk, 'blocked-resource-limit');
  assert.ok(result.markdown.includes('[a](https://a.example)'));
  assert.ok(result.markdown.includes('[b](https://b.example)'));
  assert.ok(!result.markdown.includes('[c](https://c.example)'));
});

test('maxLinks includes autolinks', () => {
  const input = '<https://a.example> <https://b.example>';
  expectUnsafe(input, 'MDCAGE_MAX_LINKS', { maxLinks: 1 });
});

test('maxReferenceDefs strips definitions after the cap', () => {
  const input = '[a]: https://a.example\n[b]: https://b.example\ntext';
  const result = expectUnsafe(input, 'MDCAGE_MAX_REFERENCE_DEFS', { maxReferenceDefs: 1, stripUnusedReferenceDefinitions: false });
  assert.ok(result.markdown.includes('[a]: https://a.example'));
  assert.ok(!result.markdown.includes('[b]: https://b.example'));
});

test('maxNestingDepth neutralizes excess blockquote markers', () => {
  const result = expectUnsafe('>>>>deep', 'MDCAGE_MAX_NESTING_DEPTH', { maxNestingDepth: 2 });
  assert.equal(result.markdown, 'deep');
});

test('maxNestingDepth neutralizes excess list indentation', () => {
  const input = '      - deep';
  const result = expectUnsafe(input, 'MDCAGE_MAX_NESTING_DEPTH', { maxNestingDepth: 2 });
  assert.ok(result.markdown.includes('- deep'));
});

test('maxOutputBytes returns empty output rather than an unstable fragment', () => {
  const input = 'a'.repeat(100);
  const result = expectUnsafe(input, 'MDCAGE_MAX_OUTPUT_BYTES', { maxOutputBytes: 20 });
  assert.equal(result.markdown, '');
  assert.equal(result.stats.outputBytes, 0);
});

test('maxFindings caps the returned report length', () => {
  const input = '\u200b'.repeat(200);
  const report = auditMarkdown(input, { maxFindings: 10 });
  assert.equal(report.findings.length, 10);
  assert.ok(report.stats.findingsTruncated > 0);
});

test('stats report link and image counts', () => {
  const report = auditMarkdown('[a](../a) ![b](../b) <https://example.com>');
  assert.equal(report.stats.links, 3);
  assert.equal(report.stats.images, 1);
  assert.equal(report.stats.autolinks, 1);
});

test('stats report fenced and inline code counts', () => {
  const report = auditMarkdown('```\nx\n```\n\n`y`');
  assert.equal(report.stats.fencedCodeBlocks, 1);
  assert.equal(report.stats.inlineCodeSpans, 1);
});

test('stats report hidden character counts', () => {
  const report = auditMarkdown('a\u200bb\u202ec');
  assert.equal(report.stats.hiddenCharacters, 2);
});

test('stats report control character counts', () => {
  const report = auditMarkdown('a\u0000b\u007fc');
  assert.equal(report.stats.controlCharacters, 2);
});

test('positions are reported in original input after invisible characters', () => {
  const report = auditMarkdown('a\u200b[x](javascript:x)');
  const link = report.links[0];
  assert.equal(link.position, 2);
  assert.equal(link.column, 3);
});

test('line and column are reported for later lines', () => {
  const report = auditMarkdown('one\n\n[x](javascript:x)');
  assert.equal(report.links[0].line, 3);
  assert.equal(report.links[0].column, 1);
});

test('allowedSchemes can remove http', () => {
  expectUnsafe('[x](http://example.com)', 'MDCAGE_DANGEROUS_LINK_SCHEME', { allowedSchemes: ['https', 'mailto'] });
});

test('allowedSchemes can add tel explicitly', () => {
  expectSafe('[x](tel:+15555550123)', { allowedSchemes: ['https', 'http', 'mailto', 'tel'] });
});

test('empty link destination is safe', () => {
  expectSafe('[x]()');
});

test('plain prose is unchanged', () => {
  expectSafe('# Title\n\nOrdinary text with *emphasis* and **strong**.');
});

test('CRLF line endings are preserved in safe input', () => {
  expectSafe('# Title\r\n\r\n[x](https://example.com)\r\n');
});

test('sanitize empty string is safe and unchanged', () => {
  expectSafe('');
});

test('audit empty string is safe', () => {
  const report = auditMarkdown('');
  assert.equal(report.safe, true);
  assert.equal(report.stats.lines, 0);
});

const idempotenceInputs = [
  '[x](javascript:alert(1))',
  '![x](https://tracker.example/pixel)',
  '<script>alert(1)</script>',
  '<!-- hidden -->text',
  '[//]: # (hidden)\ntext',
  '```\n[x](javascript:alert(1))\n',
  'a\u200bb\u202ec',
  '[x][r]\n\n[r]: javascript:alert(1)',
  '<javascript:alert(1)>',
  '[![x](https://tracker.example/p)](https://example.com)',
  '<div onclick="x()">text</div>',
  '>>>>deep',
  '[a](https://a) [b](https://b)'
];

for (const input of idempotenceInputs) {
  test('sanitizer idempotence matrix: ' + JSON.stringify(input.slice(0, 20)), () => {
    const once = sanitizeMarkdown(input, { maxLinks: 1 });
    const twice = sanitizeMarkdown(once.markdown, { maxLinks: 1 });
    assert.equal(twice.markdown, once.markdown);
  });
}

test('findings include code severity message position line and column', () => {
  const finding = auditMarkdown('[x](javascript:x)').findings[0];
  for (const key of ['code', 'severity', 'message', 'position', 'line', 'column']) {
    assert.notEqual(finding[key], undefined, key);
  }
});

test('default allowed schemes are https http and mailto', () => {
  const policy = createMarkdownPolicy();
  assert.deepEqual([...policy.allowedSchemes], ['https', 'http', 'mailto']);
});

test('unknown ftp scheme is blocked by default', () => {
  expectUnsafe('[x](ftp://example.com/file)', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('audit and sanitize expose the same link records', () => {
  const input = '[x](javascript:x)';
  const audit = auditMarkdown(input);
  const clean = sanitizeMarkdown(input);
  assert.deepEqual(audit.links, clean.links);
});

test('safe document with no security transformation has changed false', () => {
  const result = sanitizeMarkdown('plain');
  assert.equal(result.changed, false);
});

test('unsafe document has changed true', () => {
  const result = sanitizeMarkdown('[x](javascript:x)');
  assert.equal(result.changed, true);
});

test('maxFindings replaces the final slot with a fail closed sentinel', () => {
  const report = auditMarkdown('\u200b'.repeat(20), { maxFindings: 3 });
  assert.equal(report.findings.length, 3);
  assert.equal(report.findings[2].code, 'MDCAGE_MAX_FINDINGS');
  assert.equal(report.findings[2].severity, 'high');
  assert.ok(report.stats.findingsTruncated > 0);
});

test('unstable transformation finding has high severity', () => {
  const report = auditMarkdown('<<script>alert(1)</script>');
  const finding = report.findings.find((item) => item.code === 'MDCAGE_UNSTABLE_TRANSFORMATION');
  assert.equal(finding.severity, 'high');
});
