import { buildNextGreaterThan, createCappedFindingsArray, isAsciiAlphanumeric, isAsciiLetter, isAsciiWhitespace, isUnicodeWhitespace, isEscaped } from './text-utils.mjs';
import { classifyDestination, inspectDestination, schemeFromCanonicalUrl } from './url-security.mjs';

const DANGEROUS_TAGS = new Set([
  'script', 'iframe', 'svg', 'math', 'style', 'form', 'object', 'embed', 'meta', 'link', 'base',
  'input', 'button', 'textarea', 'select', 'option', 'frame', 'frameset', 'applet', 'portal', 'img'
]);
const URL_ATTRIBUTES = new Set([
  'href', 'src', 'action', 'formaction', 'poster', 'background', 'xlink:href', 'data', 'data-src'
]);
const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'
]);

function startsWithAt(text, position, value) {
  return text.slice(position, position + value.length) === value;
}

function fillMask(mask, start, end) {
  const stop = Math.min(end, mask.length);
  for (let index = start; index < stop; index += 1) mask[index] = 1;
}

function scanCommentEnd(text, position) {
  let index = position + 4;
  while (index + 2 < text.length) {
    if (text.charCodeAt(index) === 0x2d && text.charCodeAt(index + 1) === 0x2d && text.charCodeAt(index + 2) === 0x3e) {
      return { end: index + 3, closed: true };
    }
    index += 1;
  }
  return { end: text.length, closed: false };
}

function scanCdataEnd(text, position) {
  let index = position + 9;
  while (index + 2 < text.length) {
    if (text.charCodeAt(index) === 0x5d && text.charCodeAt(index + 1) === 0x5d && text.charCodeAt(index + 2) === 0x3e) {
      return { end: index + 3, closed: true };
    }
    index += 1;
  }
  return { end: text.length, closed: false };
}

function isTagNameContinuation(code) {
  return isAsciiAlphanumeric(code) || code === 0x2d;
}

function tagLikeAt(text, position) {
  let index = position + 1;
  if (index < text.length && text.charCodeAt(index) === 0x2f) index += 1;
  return index < text.length && isAsciiLetter(text.charCodeAt(index));
}

export function looksLikeAutolink(text, position, nextGreaterThan) {
  const close = nextGreaterThan[position];
  if (close === 0xffffffff || close <= position + 1) return false;
  const content = text.slice(position + 1, close);
  if (content.length === 0 || content.length > 2048) return false;
  let start = 0;
  let end = content.length;
  const whitespace = (code) => isAsciiWhitespace(code) || isUnicodeWhitespace(code);
  while (start < end && whitespace(content.charCodeAt(start))) start += 1;
  while (end > start && whitespace(content.charCodeAt(end - 1))) end -= 1;
  if (start >= end) return false;
  const trimmed = content.slice(start, end);
  for (let index = 0; index < trimmed.length; index += 1) {
    const code = trimmed.charCodeAt(index);
    if (whitespace(code) || (code < 0x20 && !isAsciiWhitespace(code))) return false;
    if (code === 0x3c || code === 0x3e) return false;
  }
  const inspection = inspectDestination(trimmed);
  const schemeInfo = schemeFromCanonicalUrl(inspection.canonical);
  if (schemeInfo.explicit && schemeInfo.scheme.length >= 2 && schemeInfo.scheme.length <= 32) return true;
  const at = content.indexOf('@');
  if (at > 0 && at < content.length - 1 && content.indexOf('@', at + 1) === -1) {
    let simple = true;
    for (let index = 0; index < content.length; index += 1) {
      const code = content.charCodeAt(index);
      if (!isAsciiAlphanumeric(code) && '._%+-@'.indexOf(content[index]) === -1) simple = false;
    }
    if (simple) return true;
  }
  return false;
}

function parseTagDetails(text, start, end) {
  let position = start + 1;
  let closing = false;
  if (text.charCodeAt(position) === 0x2f) {
    closing = true;
    position += 1;
  }
  const nameStart = position;
  while (position < end && isTagNameContinuation(text.charCodeAt(position))) position += 1;
  const name = text.slice(nameStart, position).toLowerCase();
  const attributes = [];
  const tokenEnd = Math.max(position, end - 1);
  while (position < tokenEnd) {
    while (position < tokenEnd && (isAsciiWhitespace(text.charCodeAt(position)) || text.charCodeAt(position) === 0x2f)) position += 1;
    if (position >= tokenEnd) break;
    const attributeStart = position;
    while (position < tokenEnd) {
      const code = text.charCodeAt(position);
      if (isAsciiWhitespace(code) || code === 0x3d || code === 0x2f || code === 0x3e) break;
      position += 1;
    }
    const attributeName = text.slice(attributeStart, position).toLowerCase();
    while (position < tokenEnd && isAsciiWhitespace(text.charCodeAt(position))) position += 1;
    let value = '';
    let quoted = false;
    if (text.charCodeAt(position) === 0x3d) {
      position += 1;
      while (position < tokenEnd && isAsciiWhitespace(text.charCodeAt(position))) position += 1;
      const quote = text.charCodeAt(position);
      if (quote === 0x22 || quote === 0x27) {
        quoted = true;
        position += 1;
        const valueStart = position;
        while (position < tokenEnd && text.charCodeAt(position) !== quote) position += 1;
        value = text.slice(valueStart, position);
        if (position < tokenEnd) position += 1;
      } else {
        const valueStart = position;
        while (position < tokenEnd && !isAsciiWhitespace(text.charCodeAt(position)) && text.charCodeAt(position) !== 0x2f) position += 1;
        value = text.slice(valueStart, position);
      }
    }
    if (attributeName.length > 0) attributes.push({ name: attributeName, value, quoted });
  }
  return { name, closing, attributes };
}

function tagAttributeRisks(details, policy) {
  let eventHandler = false;
  let dangerousUrl = false;
  let dangerousStyle = false;
  for (const attribute of details.attributes) {
    if (attribute.name.startsWith('on')) eventHandler = true;
    if (URL_ATTRIBUTES.has(attribute.name) || attribute.name === 'srcset') {
      const classification = classifyDestination(attribute.value, 'link', policy);
      if (classification.blocked || attribute.name === 'srcset') dangerousUrl = true;
    }
    if (attribute.name === 'style') {
      const lowered = attribute.value.toLowerCase();
      if (lowered.indexOf('expression') !== -1 || lowered.indexOf('url') !== -1 || lowered.indexOf('javascript') !== -1) dangerousStyle = true;
    }
  }
  return { eventHandler, dangerousUrl, dangerousStyle };
}


export function buildAngleDestinationMask(text, protectedMask, referenceMask, nextGreaterThan) {
  const mask = new Uint8Array(text.length);
  const reversePairs = new Int32Array(text.length);
  reversePairs.fill(-1);
  const stack = [];
  for (let position = 0; position < text.length; position += 1) {
    if (protectedMask[position] !== 0 || referenceMask[position] !== 0 || isEscaped(text, position)) continue;
    const code = text.charCodeAt(position);
    if (code === 0x5b) stack.push(position);
    else if (code === 0x5d && stack.length > 0) reversePairs[position] = stack.pop();
  }
  for (let close = 0; close + 1 < text.length; close += 1) {
    if (reversePairs[close] === -1 || text.charCodeAt(close + 1) !== 0x28) continue;
    let position = close + 2;
    while (position < text.length && isAsciiWhitespace(text.charCodeAt(position))) position += 1;
    if (text.charCodeAt(position) !== 0x3c) continue;
    const end = nextGreaterThan[position];
    if (end === 0xffffffff) continue;
    for (let index = position; index <= end; index += 1) mask[index] = 1;
  }
  return mask;
}

export function scanHtmlConstructs(text, protectedMask, referenceMask, policy) {
  const nextGreaterThan = buildNextGreaterThan(text);
  const angleDestinationMask = buildAngleDestinationMask(text, protectedMask, referenceMask, nextGreaterThan);
  const htmlMask = new Uint8Array(text.length);
  const findings = createCappedFindingsArray(policy.maxFindings + 1);
  const edits = [];
  let htmlTags = 0;
  let htmlComments = 0;
  const htmlStack = [];
  let position = 0;
  while (position < text.length) {
    if (protectedMask[position] !== 0 || angleDestinationMask[position] !== 0) {
      position += 1;
      continue;
    }
    if (text.charCodeAt(position) !== 0x3c || isEscaped(text, position)) {
      position += 1;
      continue;
    }
    const inReferenceDefinition = referenceMask[position] !== 0;
    if (startsWithAt(text, position, '<!--')) {
      const scanned = scanCommentEnd(text, position);
      findings.push({
        code: 'MDCAGE_HTML_COMMENT',
        message: 'HTML comments can carry hidden prompt injection content',
        position,
        details: {}
      });
      if (!scanned.closed) {
        findings.push({
          code: 'MDCAGE_UNCLOSED_HTML_COMMENT',
          message: 'unclosed HTML comment reaches end of document',
          position,
          details: {}
        });
      }
      if (policy.stripHtmlComments) {
        edits.push({ start: position, end: scanned.end, replacement: '', priority: 5, kind: 'html-comment' });
      }
      fillMask(htmlMask, position, scanned.end);
      htmlComments += 1;
      position = scanned.end;
      continue;
    }
    if (inReferenceDefinition) {
      position += 1;
      continue;
    }
    if (startsWithAt(text, position, '<![CDATA[')) {
      const scanned = scanCdataEnd(text, position);
      findings.push({
        code: 'MDCAGE_HTML_DECLARATION',
        message: 'CDATA or markup declaration is not allowed in Markdown',
        position,
        details: {}
      });
      edits.push({ start: position, end: scanned.end, replacement: '', priority: 5, kind: 'html-declaration' });
      fillMask(htmlMask, position, scanned.end);
      position = scanned.end;
      continue;
    }
    if ((position + 1 < text.length && text.charCodeAt(position + 1) === 0x21) ||
        (position + 1 < text.length && text.charCodeAt(position + 1) === 0x3f)) {
      const close = nextGreaterThan[position];
      const end = close === 0xffffffff ? text.length : close + 1;
      findings.push({
        code: 'MDCAGE_HTML_DECLARATION',
        message: 'markup declaration or processing instruction is not allowed in Markdown',
        position,
        details: {}
      });
      edits.push({ start: position, end, replacement: '', priority: 5, kind: 'html-declaration' });
      fillMask(htmlMask, position, end);
      position = end;
      continue;
    }
    if (looksLikeAutolink(text, position, nextGreaterThan)) {
      position += 1;
      continue;
    }
    if (!tagLikeAt(text, position)) {
      position += 1;
      continue;
    }
    const close = nextGreaterThan[position];
    if (close === 0xffffffff) {
      findings.push({
        code: 'MDCAGE_MALFORMED_HTML_TAG',
        message: 'tag-like input has no closing angle bracket',
        position,
        details: {}
      });
      edits.push({ start: position, end: position + 1, replacement: '&lt;', priority: 6, kind: 'malformed-html' });
      position += 1;
      continue;
    }
    const end = close + 1;
    const details = parseTagDetails(text, position, end);
    const risks = tagAttributeRisks(details, policy);
    const dangerousTag = DANGEROUS_TAGS.has(details.name) || risks.dangerousUrl || risks.dangerousStyle;
    htmlTags += 1;
    let removeToken = !policy.allowHtml || dangerousTag || risks.eventHandler;
    if (details.closing) {
      const top = htmlStack.pop();
      if (!policy.allowHtml) removeToken = true;
      else if (!top || top.name !== details.name || top.removed) removeToken = true;
    } else if (!VOID_TAGS.has(details.name)) {
      htmlStack.push({ name: details.name, removed: removeToken });
      if (htmlStack.length > 64) htmlStack.shift();
    }
    if (!policy.allowHtml || removeToken) {
      findings.push({
        code: 'MDCAGE_RAW_HTML_TAG',
        message: 'raw HTML tag appears outside a code span',
        position,
        details: { tag: details.name }
      });
    }
    if (DANGEROUS_TAGS.has(details.name) || risks.dangerousUrl || risks.dangerousStyle) {
      findings.push({
        code: 'MDCAGE_DANGEROUS_HTML_TAG',
        message: 'active or navigation-capable HTML tag appears outside a code span',
        position,
        details: { tag: details.name }
      });
    }
    if (risks.eventHandler) {
      findings.push({
        code: 'MDCAGE_HTML_EVENT_HANDLER',
        message: 'HTML event handler attribute appears outside a code span',
        position,
        details: { tag: details.name }
      });
    }
    if (removeToken) {
      edits.push({ start: position, end, replacement: '', priority: 5, kind: 'html-tag' });
    }
    fillMask(htmlMask, position, end);
    position = end;
  }
  return { htmlMask, findings, edits, stats: { htmlTags, htmlComments, findingsSuppressed: findings.suppressedCount }, nextGreaterThan };
}
