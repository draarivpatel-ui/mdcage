import test from 'node:test';
import {
  assert,
  expectSafe,
  expectUnsafe,
  sanitizeMarkdown
} from './helpers.mjs';

const validFences = [
  ['plain backtick fence', '```\ncode\n```'],
  ['backtick fence with info', '```js\nconst x = 1;\n```'],
  ['tilde fence', '~~~\ncode\n~~~'],
  ['tilde fence with info', '~~~text\nhello\n~~~'],
  ['four backticks', '````\ncode with ``` inside\n````'],
  ['longer closing fence', '````\ncode\n`````'],
  ['indented one space', ' ```\ncode\n ```'],
  ['indented two spaces', '  ```\ncode\n  ```'],
  ['indented three spaces', '   ```\ncode\n   ```'],
  ['closing fence trailing spaces', '```\ncode\n```   '],
  ['empty fence', '```\n```'],
  ['fence with blank lines', '```\n\n\n```'],
  ['two sequential fences', '```\na\n```\n\n~~~\nb\n~~~']
];

for (const [name, input] of validFences) {
  test('valid fenced code block is preserved: ' + name, () => {
    expectSafe(input);
  });
}

test('fenced code preserves a literal dangerous link example', () => {
  expectSafe('```md\n[x](javascript:alert(1))\n```');
});

test('fenced code preserves a literal html example', () => {
  expectSafe('```html\n<script>alert(1)</script>\n```');
});

test('fenced code preserves a literal comment example', () => {
  expectSafe('```html\n<!-- explanation -->\n```');
});

test('fenced code preserves a literal image example', () => {
  expectSafe('```md\n![x](https://tracker.example/pixel)\n```');
});

test('fenced code preserves reference definition example', () => {
  expectSafe('```md\n[unused]: https://example.com\n```');
});

test('inline code span is preserved', () => {
  expectSafe('before `code span` after');
});

test('inline code preserves a literal dangerous link example', () => {
  expectSafe('`[x](javascript:alert(1))`');
});

test('inline code preserves a literal html example', () => {
  expectSafe('`<script>alert(1)</script>`');
});

test('inline code preserves a literal image example', () => {
  expectSafe('`![x](https://tracker.example/pixel)`');
});

test('double backtick span can contain one backtick', () => {
  expectSafe('``code ` inner``');
});

test('multiline inline code span is preserved', () => {
  expectSafe('`line one\n[x](javascript:alert(1))\nline three`');
});

test('two independent inline code spans are preserved', () => {
  expectSafe('`one` and `two`');
});

test('escaped opening backtick does not create a protective code span', () => {
  const result = expectUnsafe('\\`not code [x](javascript:alert(1))`', 'MDCAGE_DANGEROUS_LINK_SCHEME');
  assert.ok(!result.markdown.includes('javascript:alert'));
});

test('unmatched backtick does not hide a dangerous link', () => {
  const result = expectUnsafe('`unclosed [x](javascript:alert(1))', 'MDCAGE_DANGEROUS_LINK_SCHEME');
  assert.ok(!result.markdown.includes('javascript:alert'));
});

test('unmatched double backtick does not hide html', () => {
  expectUnsafe('``unclosed <script>alert(1)</script>', 'MDCAGE_DANGEROUS_HTML_TAG');
});

test('code span in ordinary text does not suppress scanning after it', () => {
  expectUnsafe('`safe` [x](javascript:alert(1))', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('code span in link text is preserved for a safe outer link', () => {
  expectSafe('[a `code` b](https://example.com)');
});

test('unclosed backtick fence is reported', () => {
  expectUnsafe('```\n[x](javascript:alert(1))\n', 'MDCAGE_UNCLOSED_FENCED_CODE_BLOCK');
});

test('dangerous content after unclosed fence is still neutralized', () => {
  const result = expectUnsafe('```\n[x](javascript:alert(1))\n', 'MDCAGE_DANGEROUS_LINK_SCHEME');
  assert.ok(!result.markdown.includes('javascript:alert'));
});

test('unclosed fence sanitization is idempotent', () => {
  const input = '```\n[x](javascript:alert(1))\n~~~\nmore\n';
  const result = sanitizeMarkdown(input);
  const second = sanitizeMarkdown(result.markdown);
  assert.equal(second.markdown, result.markdown);
});

test('wrong fence character does not close a backtick fence', () => {
  expectUnsafe('```\ncode\n~~~\n[x](javascript:alert(1))', 'MDCAGE_UNCLOSED_FENCED_CODE_BLOCK');
});

test('shorter closing fence does not close a longer opening fence', () => {
  expectUnsafe('````\ncode\n```\n[x](javascript:alert(1))', 'MDCAGE_UNCLOSED_FENCED_CODE_BLOCK');
});

test('closing fence with trailing text is treated as unreliable', () => {
  expectUnsafe('```\ncode\n``` trailing\n[x](javascript:alert(1))', 'MDCAGE_UNCLOSED_FENCED_CODE_BLOCK');
});

test('fence indented four spaces is treated as spoofed and scanned conservatively', () => {
  expectUnsafe('    ```\n    [x](javascript:alert(1))', 'MDCAGE_SPOOFED_FENCED_CODE_BLOCK');
});

test('backtick fence info containing another backtick is spoofed', () => {
  expectUnsafe('```js`x\ncode\n```', 'MDCAGE_SPOOFED_FENCED_CODE_BLOCK');
});

test('tilde fence info containing another tilde is spoofed conservatively', () => {
  expectUnsafe('~~~txt~x\ncode\n~~~', 'MDCAGE_SPOOFED_FENCED_CODE_BLOCK');
});

test('fence marker inside valid fenced code does not open inline code scanning', () => {
  expectSafe('```\n``` inside text but still in outer fence?\n```');
});

test('inline code across a line boundary does not make following safe text disappear', () => {
  const result = sanitizeMarkdown('`code\ntail` safe');
  assert.equal(result.markdown, '`code\ntail` safe');
});

test('backtick run in unclosed fence does not pair as inline code and hide payload', () => {
  const input = '```\n[x](javascript:alert(1))\n``\nmore\n';
  const result = sanitizeMarkdown(input);
  assert.ok(!result.markdown.includes('javascript:alert'));
  const second = sanitizeMarkdown(result.markdown);
  assert.equal(second.markdown, result.markdown);
});

test('valid fence followed by dangerous markdown still scans the later markdown', () => {
  expectUnsafe('```\ncode\n```\n[x](javascript:alert(1))', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('valid inline code followed by dangerous markdown still scans the later markdown', () => {
  expectUnsafe('`code` [x](javascript:alert(1))', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

const mixedIdempotenceCases = [
  '```\n[x](javascript:alert(1))\n',
  '    ```\n<script>x</script>\n',
  '`a` [x](javascript:alert(1)) `<b>`',
  '~~~txt~x\ncode\n~~~',
  '````\n```\n[x](javascript:alert(1))',
  '``\n[x](javascript:alert(1))\n``',
  '\\`x` [x](javascript:alert(1))',
  '```js`x\n[x](javascript:alert(1))\n```'
];

for (const input of mixedIdempotenceCases) {
  test('mixed code and markdown case is idempotent: ' + JSON.stringify(input.slice(0, 18)), () => {
    const once = sanitizeMarkdown(input);
    const twice = sanitizeMarkdown(once.markdown);
    assert.equal(twice.markdown, once.markdown);
  });
}

test('inline code cannot cross a blank line to hide a dangerous link', () => {
  const result = expectUnsafe('`foo\n\n[x](javascript:alert(1))`', 'MDCAGE_DANGEROUS_LINK_SCHEME');
  assert.ok(!result.markdown.includes('javascript:alert'));
});

test('inline code cannot cross a blank line to hide raw html', () => {
  expectUnsafe('`foo\n\n<script>alert(1)</script>`', 'MDCAGE_DANGEROUS_HTML_TAG');
});

test('inline code cannot cross a heading boundary to hide a dangerous link', () => {
  expectUnsafe('`foo\n# [x](javascript:alert(1))`', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('inline code cannot cross a blockquote boundary to hide a dangerous link', () => {
  expectUnsafe('`foo\n> [x](javascript:alert(1))`', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('inline code cannot cross a list boundary to hide a dangerous link', () => {
  expectUnsafe('`foo\n- [x](javascript:alert(1))`', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('inline code can still cross plain continuation lines in one paragraph', () => {
  expectSafe('`foo\nbar\n[x](javascript:alert(1))`');
});

test('overlapping html mutation input fails closed and remains idempotent', () => {
  const result = expectUnsafe('<<script>alert(1)</script>', 'MDCAGE_UNSTABLE_TRANSFORMATION');
  assert.equal(result.markdown, '');
  const second = sanitizeMarkdown(result.markdown);
  assert.equal(second.markdown, '');
});


test('inline code cannot cross a table delimiter boundary to hide a dangerous link', () => {
  expectUnsafe('`foo\n| --- |\n[x](javascript:alert(1))`', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});
