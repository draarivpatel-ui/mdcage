import test from 'node:test';
import { performance } from 'node:perf_hooks';
import { assert, sanitizeMarkdown } from './helpers.mjs';

function repeatToLength(piece, minimumLength) {
  return piece.repeat(Math.ceil(minimumLength / piece.length));
}

function timedSanitize(input, options) {
  const started = performance.now();
  const result = sanitizeMarkdown(input, options);
  const elapsed = performance.now() - started;
  return { result, elapsed };
}

function bestTimedSanitize(input, options) {
  let best = null;
  for (let index = 0; index < 2; index += 1) {
    const measurement = timedSanitize(input, options);
    if (best === null || measurement.elapsed < best.elapsed) best = measurement;
  }
  return best;
}

function expectLinearishBehavior(name, input, options) {
  assert.ok(input.length >= 100000, name + ' fixture length is ' + input.length);
  const first = timedSanitize(input, options);
  assert.ok(first.elapsed < 5000, name + ' took ' + first.elapsed + 'ms');
  const second = timedSanitize(first.result.markdown, options);
  assert.equal(second.result.markdown, first.result.markdown, name + ' must remain idempotent');
  return first;
}


test('required hostile opener shapes complete in under 100ms at 100k', () => {
  const shapes = [
    ['open brackets', '[ [ [ [ '],
    ['open parentheses', '((('],
    ['open angles', '<<<'],
    ['emphasis stars', '***'],
    ['blockquote markers', '>>>']
  ];
  for (const [name, piece] of shapes) {
    const input = repeatToLength(piece, 100000);
    timedSanitize(input);
    const measurement = timedSanitize(input);
    assert.ok(measurement.elapsed < 100, name + ' took ' + measurement.elapsed + 'ms');
  }
});

test('linear scan: overlapping malformed link openers at 100k', () => {
  expectLinearishBehavior('malformed links', repeatToLength('[x]((a', 100000));
});

test('linear scan: repeated bracket openers at 100k', () => {
  expectLinearishBehavior('bracket openers', repeatToLength('[]()[](', 100000));
});

test('linear scan: nested parenthesis destinations at 100k', () => {
  expectLinearishBehavior('nested parentheses', repeatToLength('[x]((((((', 100000));
});

test('linear scan: malformed html open tags at 100k', () => {
  expectLinearishBehavior('malformed html', repeatToLength('<script ', 100000));
});

test('linear scan: many complete html tags at 100k', () => {
  expectLinearishBehavior('html tags', repeatToLength('<b>x</b>', 100000));
});

test('linear scan: repeated comment openers at 100k', () => {
  expectLinearishBehavior('comment openers', repeatToLength('<!-- x', 100000));
});

test('linear scan: backtick runs at 100k', () => {
  expectLinearishBehavior('backticks', repeatToLength('`a``b', 100000));
});

test('linear scan: zero-width characters at 100k', () => {
  expectLinearishBehavior('zero-width characters', repeatToLength('\u200b', 100000));
});

test('linear scan: bidi controls at 100k', () => {
  expectLinearishBehavior('bidi controls', repeatToLength('\u202e', 100000));
});

test('linear scan: dangerous links at 100k', () => {
  expectLinearishBehavior('dangerous links', repeatToLength('[x](javascript:alert(1)) ', 100000), { maxLinks: 10000 });
});

test('linear scan: reference definitions at 100k', () => {
  expectLinearishBehavior('reference definitions', repeatToLength('[a]: https://example.com\n', 100000), { maxReferenceDefs: 10000 });
});

test('linear scan: deep blockquote markers at 100k', () => {
  expectLinearishBehavior('blockquote markers', repeatToLength('> deep\n', 100000));
});

test('linear scan: mixed hostile markdown at 100k', () => {
  const piece = '`x` [a](javascript:x) <script>x</script> <!-- h --> ![i](http://127.0.0.1/x)\u200b\n';
  expectLinearishBehavior('mixed hostile markdown', repeatToLength(piece, 100000), { maxLinks: 10000 });
});

test('linear scan: angle destinations at 100k', () => {
  expectLinearishBehavior('angle destinations', repeatToLength('[x](<javascript:alert(1)>) ', 100000), { maxLinks: 10000 });
});

test('linear scan: utf16 surrogate noise at 100k', () => {
  expectLinearishBehavior('surrogate noise', repeatToLength(String.fromCharCode(0xd800), 100000));
});

test('scaling ratio stays sub-quadratic for overlapping malformed links', () => {
  const smallInput = repeatToLength('[x]((a', 100000);
  const largeInput = repeatToLength('[x]((a', 400000);
  const small = bestTimedSanitize(smallInput);
  const large = bestTimedSanitize(largeInput);
  assert.ok(large.elapsed < 5000, 'large input took ' + large.elapsed + 'ms');
  const ratio = large.elapsed / Math.max(1, small.elapsed);
  assert.ok(ratio < 8, 'scaling ratio ' + ratio + ' suggests nonlinear behavior');
});

test('scaling ratio stays sub-quadratic for backtick runs', () => {
  const smallInput = repeatToLength('`a``b', 100000);
  const largeInput = repeatToLength('`a``b', 400000);
  const small = bestTimedSanitize(smallInput);
  const large = bestTimedSanitize(largeInput);
  assert.ok(large.elapsed < 5000, 'large input took ' + large.elapsed + 'ms');
  const ratio = large.elapsed / Math.max(1, small.elapsed);
  assert.ok(ratio < 8, 'scaling ratio ' + ratio + ' suggests nonlinear behavior');
});

test('findings remain capped under hostile amplification', () => {
  const input = repeatToLength('\u200b[x](javascript:x) ', 100000);
  const report = sanitizeMarkdown(input, { maxFindings: 64, maxLinks: 10000 });
  assert.ok(report.findings.length <= 64);
  assert.ok(report.stats.findingsTruncated > 0);
});

test('output byte cap is enforced under expansion attack', () => {
  const input = repeatToLength('<x ', 100000);
  const result = sanitizeMarkdown(input, { maxOutputBytes: 120000 });
  assert.equal(result.markdown, '');
  assert.equal(result.stats.outputBytes, 0);
});
