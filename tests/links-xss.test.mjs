import test from 'node:test';
import {
  assert,
  assertFinding,
  assertNoFinding,
  expectNeutralized,
  expectSafe,
  expectUnsafe,
  extractLinks,
  sanitizeMarkdown
} from './helpers.mjs';

const dangerousSchemes = [
  'javascript', 'vbscript', 'data', 'file', 'blob', 'ftp', 'tel', 'ssh', 'chrome', 'about', 'view-source', 'ms-appx'
];

for (const scheme of dangerousSchemes) {
  test('inline link blocks scheme ' + scheme, () => {
    const input = '[click](' + scheme + ':payload)';
    const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_LINK_SCHEME');
    assert.equal(result.links.length, 1);
    assert.equal(result.links[0].risk, 'blocked-scheme');
    assert.equal(result.links[0].action, 'neutralized');
    assert.ok(!result.markdown.includes(scheme + ':'));
  });

  test('image link blocks scheme ' + scheme, () => {
    const input = '![pixel](' + scheme + ':payload)';
    const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_LINK_SCHEME');
    assert.equal(result.links[0].type, 'image');
    assert.equal(result.links[0].risk, 'blocked-scheme');
  });
}

const autolinkSchemes = ['javascript', 'vbscript', 'data', 'file', 'blob', 'ftp', 'tel', 'ssh'];
for (const scheme of autolinkSchemes) {
  test('autolink blocks scheme ' + scheme, () => {
    const result = expectUnsafe('<' + scheme + ':payload>', 'MDCAGE_DANGEROUS_LINK_SCHEME');
    assert.equal(result.links[0].autolink, true);
    assert.equal(result.links[0].action, 'neutralized');
    assert.ok(!result.markdown.includes('<' + scheme + ':'));
  });
}

const obfuscatedDestinations = [
  ['mixed case', 'JaVaScRiPt:alert(1)'],
  ['leading spaces', '   javascript:alert(1)'],
  ['leading tab', '\tjavascript:alert(1)'],
  ['leading newline', '\njavascript:alert(1)'],
  ['decimal entity letter', '&#106;avascript:alert(1)'],
  ['decimal entity without semicolon', '&#106avascript:alert(1)'],
  ['hex entity letter', '&#x6a;avascript:alert(1)'],
  ['hex entity uppercase', '&#X6A;avascript:alert(1)'],
  ['hex entity without semicolon', '&#x6a&#x61;vascript:alert(1)'],
  ['entity encoded colon', 'javascript&#58;alert(1)'],
  ['hex entity encoded colon', 'javascript&#x3a;alert(1)'],
  ['named colon entity', 'javascript&colon;alert(1)'],
  ['tab entity inside scheme', 'jav&Tab;ascript:alert(1)'],
  ['newline entity inside scheme', 'java&NewLine;script:alert(1)'],
  ['numeric tab inside scheme', 'jav&#9;ascript:alert(1)'],
  ['numeric newline inside scheme', 'java&#10;script:alert(1)'],
  ['nul entity inside scheme', 'java&#0;script:alert(1)'],
  ['ampersand nested numeric entity', '&amp;#106;avascript:alert(1)'],
  ['double nested ampersand entity', '&amp;amp;#106;avascript:alert(1)'],
  ['percent encoded letter', 'j%61vascript:alert(1)'],
  ['percent encoded colon', 'javascript%3aalert(1)'],
  ['fully percent encoded scheme', '%6a%61%76%61%73%63%72%69%70%74%3aalert(1)'],
  ['percent encoded tab in scheme', 'java%09script:alert(1)'],
  ['encoded entity through percent', '%26%23x6a%3Bavascript%3Aalert(1)'],
  ['backslash before letter', 'jav\\ascript:alert(1)'],
  ['backslash before colon', 'javascript\\:alert(1)'],
  ['backslash slash mixture', 'j\\a\\v\\a\\s\\c\\r\\i\\p\\t:alert(1)'],
  ['angle wrapped', '<javascript:alert(1)>'],
  ['angle wrapped padded', '< javascript:alert(1) >'],
  ['angle wrapped newline inside scheme', '<java\nscript:alert(1)>'],
  ['angle wrapped tab inside scheme', '<java\tscript:alert(1)>'],
  ['angle wrapped entity', '<&#106;avascript:alert(1)>'],
  ['zero width entity inside scheme', 'java&#x200b;script:alert(1)'],
  ['delete entity inside scheme', 'java&#x7f;script:alert(1)'],
  ['utf16 surrogate entity inside scheme', 'java&#xd800;script:alert(1)'],
  ['nbsp entity before scheme', '&nbsp;javascript:alert(1)'],
  ['form feed before scheme', '&#12;javascript:alert(1)'],
  ['carriage return before scheme', '&#13;javascript:alert(1)'],
  ['line feed before scheme', '&#10;javascript:alert(1)'],
  ['mixed percent and entity', 'j%61v&#97;script:alert(1)']
];

for (const [name, destination] of obfuscatedDestinations) {
  test('obfuscated javascript is blocked: ' + name, () => {
    const input = '[x](' + destination + ')';
    const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_LINK_SCHEME');
    assert.equal(result.links.length, 1);
    assert.equal(result.links[0].risk, 'blocked-scheme');
  });
}

const referencePayloads = [
  ['full reference', '[x][r]\n\n[r]: javascript:alert(1)'],
  ['collapsed reference', '[x][]\n\n[x]: javascript:alert(1)'],
  ['shortcut reference', '[x]\n\n[x]: javascript:alert(1)'],
  ['case insensitive reference', '[x][R]\n\n[r]: javascript:alert(1)'],
  ['angle destination reference', '[x][r]\n\n[r]: <javascript:alert(1)>'],
  ['multiline destination reference', '[x][r]\n\n[r]:\n  javascript:alert(1)'],
  ['entity reference destination', '[x][r]\n\n[r]: &#106;avascript:alert(1)'],
  ['image reference', '![x][r]\n\n[r]: javascript:alert(1)']
];

for (const [name, input] of referencePayloads) {
  test('reference link blocks dangerous destination: ' + name, () => {
    const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_LINK_SCHEME');
    assert.ok(result.links.length >= 1);
    assert.equal(result.links[0].reference, true);
    assert.ok(!result.markdown.includes('javascript:alert'));
  });
}

const safeDestinations = [
  ['https host', 'https://example.com/path?q=1'],
  ['http host', 'http://example.com/path?q=1'],
  ['mailto', 'mailto:user@example.com'],
  ['fragment', '#section'],
  ['root relative', '/docs/page.html'],
  ['relative', 'docs/page.html'],
  ['dot relative', './docs/page.html'],
  ['parent relative', '../docs/page.html'],
  ['query relative', '?page=2'],
  ['colon after slash', 'docs/a:b'],
  ['colon after dot slash', './docs/a:b'],
  ['colon after parent slash', '../docs/a:b'],
  ['empty destination', ''],
  ['balanced parentheses', 'https://example.com/f(1)'],
  ['escaped parentheses', 'https://example.com/f\\(1'],
  ['angle with space', '<https://example.com/a b>'],
  ['angle relative with space', '<docs/a b>'],
  ['title double quote', 'https://example.com "title"'],
  ['title single quote', "https://example.com 'title'"],
  ['title parentheses', 'https://example.com (title)']
];

for (const [name, destination] of safeDestinations) {
  test('safe inline destination remains unchanged: ' + name, () => {
    expectSafe('[x](' + destination + ')');
  });
}

test('safe https autolink remains unchanged', () => {
  const result = expectSafe('<https://example.com/a?x=1>');
  assert.equal(result.links.length, 1);
  assert.equal(result.links[0].autolink, true);
  assert.equal(result.links[0].scheme, 'https');
});

test('safe http autolink remains unchanged', () => {
  expectSafe('<http://example.com/>');
});

test('safe email autolink remains unchanged and is classified as mailto', () => {
  const result = expectSafe('<user@example.com>');
  assert.equal(result.links[0].scheme, 'mailto');
});

test('protocol relative link is extracted as external', () => {
  const links = extractLinks('[x](//example.com/a)');
  assert.equal(links.length, 1);
  assert.equal(links[0].external, true);
  assert.equal(links[0].host, 'example.com');
});

test('extractLinks reports inline link positions', () => {
  const links = extractLinks('one\n\n[x](https://example.com)');
  assert.equal(links.length, 1);
  assert.equal(links[0].line, 3);
  assert.equal(links[0].column, 1);
  assert.equal(links[0].position, 5);
});

test('extractLinks reports image type and alt text', () => {
  const links = extractLinks('![alt text](../image.png)');
  assert.equal(links[0].type, 'image');
  assert.equal(links[0].text, 'alt text');
  assert.equal(links[0].risk, 'safe');
});

test('extractLinks reports reference label', () => {
  const links = extractLinks('[visible][label]\n\n[label]: https://example.com');
  assert.equal(links.length, 1);
  assert.equal(links[0].reference, true);
  assert.equal(links[0].referenceLabel, 'label');
});

test('nested image inside link text is extracted and neutralized', () => {
  const result = expectUnsafe('[![alt](https://tracker.example/pixel)](https://example.com)', 'MDCAGE_EXTERNAL_IMAGE');
  assert.equal(result.links.length, 2);
  assert.equal(result.links[1].type, 'image');
  assert.ok(!result.markdown.includes('tracker.example'));
});

test('missing reference is not extracted as a link', () => {
  assert.equal(extractLinks('[x][missing]').length, 0);
  expectSafe('[x][missing]');
});

test('escaped opening bracket is not a link', () => {
  expectSafe('\\[x](javascript:alert(1))');
});

test('escaped image marker is not an image', () => {
  assert.equal(extractLinks('!\\[x](https://example.com/x.png)').length, 0);
});

test('duplicate dangerous links each produce extraction records', () => {
  const result = sanitizeMarkdown('[a](javascript:x) [b](javascript:y)');
  assert.equal(result.links.length, 2);
  assert.equal(result.links.every((link) => link.action === 'neutralized'), true);
});

test('unsafe inline link keeps visible text', () => {
  const result = sanitizeMarkdown('[visible text](javascript:alert(1))');
  assert.equal(result.markdown, 'visible text');
});

test('unsafe image keeps alt text', () => {
  const result = sanitizeMarkdown('![visible alt](javascript:alert(1))');
  assert.equal(result.markdown, 'visible alt');
});

test('unsafe autolink becomes escaped inert text', () => {
  const result = sanitizeMarkdown('<javascript:alert(1)>');
  assert.ok(!result.markdown.includes('<javascript:'));
  const second = sanitizeMarkdown(result.markdown);
  assert.equal(second.markdown, result.markdown);
  assert.deepEqual(second.findings, []);
});

test('linklike text without closing parenthesis is not a normal link', () => {
  assert.equal(extractLinks('[x](https://example.com').length, 0);
});

test('malformed link containing dangerous scheme is neutralized conservatively', () => {
  const result = expectUnsafe('[x](javascript:alert(1) "unclosed', 'MDCAGE_MALFORMED_LINK');
  assert.ok(result.markdown.includes('\\('));
});

test('multiple safe links are all extracted', () => {
  const input = '[a](https://a.example) [b](../b) [c](#c)';
  const links = extractLinks(input);
  assert.equal(links.length, 3);
  assert.deepEqual(links.map((link) => link.text), ['a', 'b', 'c']);
  expectSafe(input);
});

test('link with inline code in visible text is preserved when safe', () => {
  expectSafe('[a `code` b](https://example.com)');
});

test('inline code inside link text does not hide an outer dangerous destination', () => {
  expectUnsafe('[a `code` b](javascript:alert(1))', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('balanced parentheses in dangerous destination do not bypass parsing', () => {
  expectUnsafe('[x](javascript:alert(1))', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('unbalanced parentheses in destination are not treated as a valid safe link', () => {
  assert.equal(extractLinks('[x](https://example.com/a(b)').length, 0);
});

test('title after safe destination is preserved', () => {
  expectSafe('[x](https://example.com "a title")');
});

test('title after dangerous destination does not bypass scheme inspection', () => {
  expectUnsafe('[x](javascript:alert(1) "title")', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('entity obfuscated dangerous autolink is blocked', () => {
  expectUnsafe('<javascript&colon;alert(1)>', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('numeric entity obfuscated dangerous autolink is blocked', () => {
  expectUnsafe('<jav&#x61;script:alert(1)>', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('percent obfuscated dangerous autolink is blocked', () => {
  expectUnsafe('<%6aavascript:alert(1)>', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('space padded dangerous autolink is blocked conservatively', () => {
  expectUnsafe('< javascript:alert(1)>', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('tab padded dangerous autolink is blocked conservatively', () => {
  expectUnsafe('<\tjavascript:alert(1)>', 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('reference labels cannot use prototype property names as a bypass', () => {
  const input = '[x][__proto__]\n\n[__proto__]: javascript:alert(1)';
  const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_LINK_SCHEME');
  assert.equal(result.links[0].reference, true);
  assert.ok(!result.markdown.includes('javascript:alert'));
});

test('dangerous reference definition inside a blockquote applies document wide', () => {
  const input = '[x]\n\n> [x]: javascript:alert(1)';
  const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_LINK_SCHEME');
  assert.equal(result.links.length, 1);
  assert.ok(!result.markdown.includes('javascript:alert'));
});

test('dangerous reference definition inside a bullet list applies document wide', () => {
  const input = '[x]\n\n- [x]: javascript:alert(1)';
  expectUnsafe(input, 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('dangerous reference definition inside an ordered list applies document wide', () => {
  const input = '[x]\n\n1. [x]: javascript:alert(1)';
  expectUnsafe(input, 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('multiline reference destination inside a blockquote is inspected', () => {
  const input = '[x]\n\n> [x]:\n>   javascript:alert(1)';
  expectUnsafe(input, 'MDCAGE_DANGEROUS_LINK_SCHEME');
});

test('malformed multiline link tail is neutralized as a parser differential', () => {
  const result = expectUnsafe('[x](java\nscript:alert(1))', 'MDCAGE_MALFORMED_LINK');
  assert.ok(result.markdown.includes('\\('));
});

test('protocol relative link is blocked when no network scheme is allowed', () => {
  expectUnsafe('[x](//example.com/a)', 'MDCAGE_DANGEROUS_LINK_SCHEME', { allowedSchemes: ['mailto'] });
});

test('image in dangerous outer link cannot preserve an active nested image', () => {
  const result = expectUnsafe('[![x](https://tracker.example/pixel)](javascript:alert(1))', 'MDCAGE_DANGEROUS_LINK_SCHEME');
  const second = sanitizeMarkdown(result.markdown);
  assert.equal(second.markdown, result.markdown);
});


test('malformed link opener is escaped even when the tail is not independently classified', () => {
  const result = expectUnsafe('[x](not-a-link', 'MDCAGE_MALFORMED_LINK');
  assert.ok(result.markdown.includes('\\('));
});
