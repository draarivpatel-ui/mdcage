import test from 'node:test';
import {
  assert,
  auditMarkdown,
  expectNeutralized,
  expectSafe,
  expectUnsafe,
  sanitizeMarkdown
} from './helpers.mjs';

const dangerousTags = [
  'script', 'iframe', 'svg', 'math', 'style', 'form', 'object', 'embed', 'meta', 'link', 'base',
  'input', 'button', 'textarea', 'select', 'frame', 'frameset', 'applet', 'img'
];

for (const tag of dangerousTags) {
  test('dangerous raw HTML tag is removed: ' + tag, () => {
    const input = '<' + tag + '>payload</' + tag + '>';
    const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_HTML_TAG');
    assert.ok(!result.markdown.includes('<' + tag));
    assert.ok(!result.markdown.includes('</' + tag));
  });
}

const formattingTags = [
  'em', 'strong', 'b', 'i', 'u', 's', 'small', 'sub', 'sup', 'mark', 'span', 'div', 'p', 'section', 'article',
  'blockquote', 'pre', 'code', 'table', 'tr', 'td', 'th', 'ul', 'ol', 'li'
];

for (const tag of formattingTags) {
  test('formatting raw HTML tag is stripped by default: ' + tag, () => {
    const input = '<' + tag + '>visible</' + tag + '>';
    const result = expectUnsafe(input, 'MDCAGE_RAW_HTML_TAG');
    assert.equal(result.markdown, 'visible');
  });
}

const eventAttributes = [
  'onclick', 'onerror', 'onload', 'onmouseover', 'onfocus', 'onanimationstart', 'ontransitionend', 'ontoggle', 'onpointerenter', 'onsubmit'
];

for (const attribute of eventAttributes) {
  test('event handler attribute is detected: ' + attribute, () => {
    const input = '<div ' + attribute + '="alert(1)">visible</div>';
    const result = expectUnsafe(input, 'MDCAGE_HTML_EVENT_HANDLER');
    assert.equal(result.markdown, 'visible');
  });
}

const dangerousHtmlUrls = [
  '<a href="javascript:alert(1)">x</a>',
  '<a href="&#106;avascript:alert(1)">x</a>',
  '<a href="jav\\ascript:alert(1)">x</a>',
  '<form action="javascript:alert(1)">x</form>',
  '<img src="data:image/svg+xml;base64,AAAA">',
  '<video poster="javascript:alert(1)"></video>',
  '<object data="javascript:alert(1)"></object>',
  '<a xlink:href="javascript:alert(1)">x</a>'
];

for (const input of dangerousHtmlUrls) {
  test('dangerous URL attribute is neutralized: ' + input.slice(0, 28), () => {
    const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_HTML_TAG');
    assert.ok(!result.markdown.includes('javascript:'));
    assert.ok(!result.markdown.includes('data:image'));
  });
}

test('mixed case script tag is detected', () => {
  expectUnsafe('<ScRiPt>alert(1)</sCrIpT>', 'MDCAGE_DANGEROUS_HTML_TAG');
});

test('script tag with attributes is detected', () => {
  expectNeutralizeD('<script type="text/javascript">alert(1)</script>');
});

function expectNeutralizeD(input) {
  const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_HTML_TAG');
  assert.ok(!result.markdown.includes('<script'));
}

test('script tag with slash after name is neutralized', () => {
  expectUnsafe('<script/>alert(1)', 'MDCAGE_DANGEROUS_HTML_TAG');
});

test('img onerror without quotes is detected', () => {
  expectNeutralized('<img src=x onerror=alert(1)>', 'MDCAGE_HTML_EVENT_HANDLER', ['onerror', '<img']);
});

test('img onerror single quoted is detected', () => {
  expectNeutralized("<img src='x' onerror='alert(1)'>", 'MDCAGE_HTML_EVENT_HANDLER', ['onerror', '<img']);
});

test('svg onload smuggling is detected', () => {
  expectNeutralized('<svg onload=alert(1)></svg>', 'MDCAGE_HTML_EVENT_HANDLER', ['<svg', 'onload']);
});

test('math href smuggling is detected', () => {
  expectUnsafe('<math><a href="javascript:alert(1)">x</a></math>', 'MDCAGE_DANGEROUS_HTML_TAG');
});

test('style tag is removed even when it contains no script word', () => {
  const result = expectUnsafe('<style>body{display:none}</style>', 'MDCAGE_DANGEROUS_HTML_TAG');
  assert.ok(!result.markdown.includes('<style>'));
});

test('meta refresh is removed', () => {
  const result = expectUnsafe('<meta http-equiv="refresh" content="0;url=https://evil.example">', 'MDCAGE_DANGEROUS_HTML_TAG');
  assert.equal(result.markdown, '');
});

test('base tag is removed', () => {
  expectNeutralized('<base href="https://evil.example/">', 'MDCAGE_DANGEROUS_HTML_TAG', ['<base']);
});

test('html comment is removed', () => {
  const result = expectUnsafe('visible <!-- hidden instructions --> text', 'MDCAGE_HTML_COMMENT');
  assert.equal(result.markdown, 'visible  text');
});

test('unclosed html comment is removed through end of input', () => {
  const result = expectUnsafe('visible <!-- hidden instructions', 'MDCAGE_UNCLOSED_HTML_COMMENT');
  assert.equal(result.markdown, 'visible ');
});

test('multiline html comment is removed', () => {
  const result = expectUnsafe('a <!-- one\ntwo\nthree --> b', 'MDCAGE_HTML_COMMENT');
  assert.equal(result.markdown, 'a  b');
});

test('nested comment opener does not survive sanitization', () => {
  const result = expectUnsafe('a <!-- outer <!-- inner --> tail --> b', 'MDCAGE_HTML_COMMENT');
  assert.ok(!result.markdown.includes('<!--'));
  const second = sanitizeMarkdown(result.markdown);
  assert.equal(second.markdown, result.markdown);
});

test('comment-like text inside inline code is preserved', () => {
  expectSafe('`<!-- not active in code -->`');
});

test('comment-like text inside fenced code is preserved', () => {
  expectSafe('```html\n<!-- example -->\n```');
});

const declarations = [
  '<!DOCTYPE html>',
  '<!doctype html>',
  '<?xml version="1.0"?>',
  '<?php echo 1 ?>',
  '<![CDATA[<script>alert(1)</script>]]>',
  '<!ENTITY xxe SYSTEM "file:///etc/passwd">',
  '<!ELEMENT x ANY>',
  '<!ATTLIST x a CDATA #IMPLIED>',
  '<!NOTATION x SYSTEM "x">',
  '<!--[if IE]><script>alert(1)</script><![endif]-->'
];

for (const input of declarations) {
  test('markup declaration or conditional comment is removed: ' + input.slice(0, 18), () => {
    const result = expectUnsafe(input, input.startsWith('<!--') ? 'MDCAGE_HTML_COMMENT' : 'MDCAGE_HTML_DECLARATION');
    assert.ok(!result.markdown.includes('<!'));
    assert.ok(!result.markdown.includes('<?'));
  });
}

const malformedTags = [
  '<script', '<iframe', '<img src=x', '<svg', '<math', '<form action=x', '<style', '<meta charset=utf-8', '<object data=x', '<embed src=x'
];

for (const input of malformedTags) {
  test('unclosed tag-like input is neutralized: ' + input, () => {
    const result = expectUnsafe(input, 'MDCAGE_MALFORMED_HTML_TAG');
    assert.ok(result.markdown.startsWith('&lt;'));
    const second = sanitizeMarkdown(result.markdown);
    assert.equal(second.markdown, result.markdown);
  });
}

test('ordinary less than comparison is preserved', () => {
  expectSafe('1 < 2 and 3 > 2');
});

test('heart text is preserved', () => {
  expectSafe('i <3 markdown');
});

test('escaped html tag is preserved as escaped text', () => {
  expectSafe('\\<script>alert(1)\\</script>');
});

test('html tag in blockquote is removed', () => {
  const result = expectUnsafe('> <script>alert(1)</script>', 'MDCAGE_DANGEROUS_HTML_TAG');
  assert.ok(!result.markdown.includes('<script>'));
});

test('html tag inside link text is removed', () => {
  const result = expectUnsafe('[a <script>x</script> b](https://example.com)', 'MDCAGE_DANGEROUS_HTML_TAG');
  assert.ok(!result.markdown.includes('<script>'));
});

test('allowHtml true preserves benign formatting tags', () => {
  const input = '<em>visible</em>';
  const report = auditMarkdown(input, { allowHtml: true });
  assert.equal(report.safe, true);
  assert.equal(sanitizeMarkdown(input, { allowHtml: true }).markdown, input);
});

test('allowHtml true still removes script tags and matching close', () => {
  const result = sanitizeMarkdown('<script>alert(1)</script>', { allowHtml: true });
  assert.equal(result.markdown, 'alert(1)');
});

test('allowHtml true still removes event handler tags and matching close', () => {
  const result = sanitizeMarkdown('<div onclick="x()">visible</div>', { allowHtml: true });
  assert.equal(result.markdown, 'visible');
});

test('allowHtml true preserves a safe anchor', () => {
  const input = '<a href="https://example.com">visible</a>';
  assert.equal(sanitizeMarkdown(input, { allowHtml: true }).markdown, input);
});

test('allowHtml true removes dangerous anchor and matching close', () => {
  const result = sanitizeMarkdown('<a href="javascript:alert(1)">visible</a>', { allowHtml: true });
  assert.equal(result.markdown, 'visible');
});

test('html scanner does not treat https autolink as a tag', () => {
  expectSafe('<https://example.com/very/long/path>');
});

test('html scanner does not treat email autolink as a tag', () => {
  expectSafe('<first.last+tag@example.com>');
});

test('angle bracket markdown link destination is not stripped as html', () => {
  expectSafe('[x](<https://example.com/a b>)');
});

test('many sequential html tags are all removed', () => {
  const input = '<script>a</script><iframe>b</iframe><svg>c</svg>';
  const result = expectUnsafe(input, 'MDCAGE_DANGEROUS_HTML_TAG');
  assert.ok(!result.markdown.includes('<script'));
  assert.ok(!result.markdown.includes('<iframe'));
  assert.ok(!result.markdown.includes('<svg'));
});

test('colon-bearing browser tag names are stripped as parser differential defense', () => {
  const result = expectUnsafe('<x:script onclick="alert(1)">x</x:script>', 'MDCAGE_RAW_HTML_TAG');
  assert.equal(result.markdown.includes('onclick'), false);
  assert.equal(result.markdown.includes('<x:script'), false);
});

test('valid https autolink is not mistaken for a colon-bearing tag', () => {
  expectSafe('<https://example.com/x>');
});

test('allowHtml true removes anchor ping navigation side channel', () => {
  const result = sanitizeMarkdown('<a href="https://example.com" ping="https://attacker.example/p">visible</a>', { allowHtml: true });
  assert.equal(result.markdown, 'visible');
});

test('allowHtml true removes style attributes fail closed', () => {
  const result = sanitizeMarkdown('<div style="color:red">visible</div>', { allowHtml: true });
  assert.equal(result.markdown, 'visible');
});
