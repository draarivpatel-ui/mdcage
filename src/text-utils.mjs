const HEX_DIGITS = '0123456789abcdefABCDEF';
const ASCII_PUNCTUATION = '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~';

export function isUnicodeFormatControlCodePoint(codePoint) {
  return codePoint === 0x00ad ||
    (codePoint >= 0x0600 && codePoint <= 0x0605) ||
    codePoint === 0x061c ||
    codePoint === 0x06dd ||
    codePoint === 0x070f ||
    (codePoint >= 0x0890 && codePoint <= 0x0891) ||
    codePoint === 0x08e2 ||
    codePoint === 0x180e ||
    (codePoint >= 0x200b && codePoint <= 0x200f) ||
    (codePoint >= 0x202a && codePoint <= 0x202e) ||
    (codePoint >= 0x2060 && codePoint <= 0x2064) ||
    (codePoint >= 0x2066 && codePoint <= 0x206f) ||
    codePoint === 0xfeff ||
    (codePoint >= 0xfff9 && codePoint <= 0xfffb) ||
    codePoint === 0x110bd ||
    codePoint === 0x110cd ||
    (codePoint >= 0x13430 && codePoint <= 0x1343f) ||
    (codePoint >= 0x1bca0 && codePoint <= 0x1bca3) ||
    (codePoint >= 0x1d173 && codePoint <= 0x1d17a) ||
    codePoint === 0xe0001 ||
    (codePoint >= 0xe0020 && codePoint <= 0xe007f);
}

export function utf8ByteLength(value) {
  return Buffer.byteLength(value, 'utf8');
}

export function isHighSurrogate(code) {
  return code >= 0xd800 && code <= 0xdbff;
}

export function isLowSurrogate(code) {
  return code >= 0xdc00 && code <= 0xdfff;
}

export function utf8LengthForCodePoint(codePoint, paired) {
  if (!paired) return 3;
  if (codePoint <= 0x7f) return 1;
  if (codePoint <= 0x7ff) return 2;
  if (codePoint <= 0xffff) return 3;
  return 4;
}

export function truncateToUtf8Bytes(input, maxBytes) {
  if (utf8ByteLength(input) <= maxBytes) return { text: input, truncated: false };
  let used = 0;
  let index = 0;
  while (index < input.length) {
    const first = input.charCodeAt(index);
    let codePoint = first;
    let width = 1;
    let paired = !isHighSurrogate(first) && !isLowSurrogate(first);
    if (isHighSurrogate(first) && index + 1 < input.length && isLowSurrogate(input.charCodeAt(index + 1))) {
      codePoint = input.codePointAt(index);
      width = 2;
      paired = true;
    }
    const cost = utf8LengthForCodePoint(codePoint, paired);
    if (used + cost > maxBytes) break;
    used += cost;
    index += width;
  }
  return { text: input.slice(0, index), truncated: true };
}

export function isAsciiWhitespace(code) {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d || code === 0x0b || code === 0x0c;
}

export function isUnicodeWhitespace(codePoint) {
  return isAsciiWhitespace(codePoint) ||
    codePoint === 0x00a0 ||
    codePoint === 0x1680 ||
    (codePoint >= 0x2000 && codePoint <= 0x200a) ||
    codePoint === 0x2028 ||
    codePoint === 0x2029 ||
    codePoint === 0x202f ||
    codePoint === 0x205f ||
    codePoint === 0x3000;
}

export function isAsciiLetter(code) {
  return (code >= 0x61 && code <= 0x7a) || (code >= 0x41 && code <= 0x5a);
}

export function isAsciiDigit(code) {
  return code >= 0x30 && code <= 0x39;
}

export function isAsciiAlphanumeric(code) {
  return isAsciiLetter(code) || isAsciiDigit(code);
}

export function isHexDigit(code) {
  return HEX_DIGITS.indexOf(String.fromCharCode(code)) !== -1;
}

export function hexValue(code) {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  return -1;
}

export function isAsciiPunctuation(code) {
  return code < 0x80 && ASCII_PUNCTUATION.indexOf(String.fromCharCode(code)) !== -1;
}

export function isEscaped(text, position) {
  let count = 0;
  let index = position - 1;
  while (index >= 0 && text.charCodeAt(index) === 0x5c) {
    count += 1;
    index -= 1;
  }
  return count % 2 === 1;
}

export function scanLines(text) {
  const lines = [];
  let start = 0;
  let index = 0;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code === 0x0a || code === 0x0d) {
      const end = index;
      if (code === 0x0d && index + 1 < text.length && text.charCodeAt(index + 1) === 0x0a) index += 1;
      const newlineEnd = index + 1;
      lines.push({ index: lines.length, start, end, newlineEnd });
      start = newlineEnd;
    }
    index += 1;
  }
  if (start < text.length) lines.push({ index: lines.length, start, end: text.length, newlineEnd: text.length });
  return lines;
}

export function countLines(text) {
  if (text.length === 0) return 0;
  let count = 1;
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 0x0a) count += 1;
    else if (code === 0x0d) {
      count += 1;
      if (index + 1 < text.length && text.charCodeAt(index + 1) === 0x0a) index += 1;
    }
  }
  if (text.length > 0) {
    const last = text.charCodeAt(text.length - 1);
    if (last === 0x0a || last === 0x0d) count -= 1;
  }
  return count;
}

export function lineStartAfterMaxLines(text, maxLines) {
  if (maxLines < 1) return 0;
  let seen = 0;
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 0x0a || code === 0x0d) {
      if (code === 0x0d && index + 1 < text.length && text.charCodeAt(index + 1) === 0x0a) index += 1;
      seen += 1;
      if (seen >= maxLines) return index + 1;
    }
  }
  return text.length;
}

export function createLineIndexer(text) {
  const starts = [0];
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 0x0a) starts.push(index + 1);
    else if (code === 0x0d) {
      if (index + 1 < text.length && text.charCodeAt(index + 1) === 0x0a) index += 1;
      starts.push(index + 1);
    }
  }
  return {
    position(position) {
      let low = 0;
      let high = starts.length - 1;
      while (low <= high) {
        const middle = (low + high) >> 1;
        if (starts[middle] <= position) low = middle + 1;
        else high = middle - 1;
      }
      const lineIndex = Math.max(0, high);
      return { line: lineIndex + 1, column: position - starts[lineIndex] + 1 };
    }
  };
}

export function buildNextGreaterThan(text) {
  const missing = 0xffffffff;
  const result = new Uint32Array(text.length + 1);
  let next = missing;
  result[text.length] = missing;
  for (let index = text.length - 1; index >= 0; index -= 1) {
    if (text.charCodeAt(index) === 0x3e) next = index;
    result[index] = next;
  }
  return result;
}

const NAMED_ENTITIES = Object.freeze({
  amp: '&', AMP: '&',
  lt: '<', LT: '<',
  gt: '>', GT: '>',
  quot: '"', QUOT: '"',
  apos: '\'',
  colon: ':',
  sol: '/',
  bsol: '\\',
  semi: ';',
  period: '.',
  plus: '+',
  equals: '=',
  excl: '!',
  num: '#',
  dollar: '$',
  percnt: '%',
  ast: '*',
  commat: '@',
  quest: '?',
  lpar: '(',
  rpar: ')',
  lsqb: '[',
  rsqb: ']',
  lcub: '{',
  rcub: '}',
  verbar: '|',
  Tab: '\t',
  NewLine: '\n',
  nbsp: '\u00a0'
});

const LEGACY_SEMICOLONLESS = new Set(['amp', 'AMP', 'lt', 'LT', 'gt', 'GT', 'quot', 'QUOT']);

function decodeNumericEntity(text, position) {
  let index = position + 2;
  if (index >= text.length) return null;
  let base = 10;
  if (text.charCodeAt(index) === 0x78 || text.charCodeAt(index) === 0x58) {
    base = 16;
    index += 1;
  }
  const digitsStart = index;
  let value = 0;
  let digits = 0;
  while (index < text.length && digits < 12) {
    const code = text.charCodeAt(index);
    const digit = base === 16 ? hexValue(code) : (isAsciiDigit(code) ? code - 0x30 : -1);
    if (digit < 0 || digit >= base) break;
    value = value * base + digit;
    digits += 1;
    index += 1;
  }
  if (digits === 0) return null;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    const digit = base === 16 ? hexValue(code) : (isAsciiDigit(code) ? code - 0x30 : -1);
    if (digit < 0 || digit >= base) break;
    value = 0x110000;
    index += 1;
  }
  if (text.charCodeAt(index) === 0x3b) {
    index += 1;
  }
  if (value === 0 || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) value = 0xfffd;
  return { end: index, value: String.fromCodePoint(value) };
}

function decodeNamedEntity(text, position) {
  const start = position + 1;
  let scan = start;
  while (scan < text.length && scan - start <= 64 && isAsciiAlphanumeric(text.charCodeAt(scan))) scan += 1;
  for (let end = scan; end > start; end -= 1) {
    const name = text.slice(start, end);
    if (text.charCodeAt(end) === 0x3b && Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, name)) {
      return { end: end + 1, value: NAMED_ENTITIES[name] };
    }
    if (LEGACY_SEMICOLONLESS.has(name)) {
      return { end, value: NAMED_ENTITIES[name] };
    }
  }
  return null;
}

export function decodeHtmlEntitiesOnce(text) {
  if (text.indexOf('&') === -1) return { text, changed: false };
  let output = '';
  let changed = false;
  let index = 0;
  while (index < text.length) {
    if (text.charCodeAt(index) !== 0x26) {
      output += text[index];
      index += 1;
      continue;
    }
    let decoded = null;
    if (index + 1 < text.length && text.charCodeAt(index + 1) === 0x23) {
      decoded = decodeNumericEntity(text, index);
    } else {
      decoded = decodeNamedEntity(text, index);
    }
    if (decoded === null) {
      output += text[index];
      index += 1;
    } else {
      output += decoded.value;
      index = decoded.end;
      changed = true;
    }
  }
  return { text: output, changed };
}

export function decodeHtmlEntities(text, maximumPasses) {
  let current = text;
  const passes = maximumPasses || 4;
  for (let pass = 0; pass < passes; pass += 1) {
    const decoded = decodeHtmlEntitiesOnce(current);
    current = decoded.text;
    if (!decoded.changed) break;
  }
  return current;
}

export function decodeBackslashEscapes(text) {
  if (text.indexOf('\\') === -1) return text;
  let output = '';
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) === 0x5c && index + 1 < text.length) {
      index += 1;
      output += text[index];
    } else if (text.charCodeAt(index) !== 0x5c) {
      output += text[index];
    }
  }
  return output;
}

const percentEncoder = new TextEncoder();
const percentDecoder = new TextDecoder('utf-8', { fatal: false });

export function percentDecodeLoose(text) {
  if (text.indexOf('%') === -1) return text;
  const bytes = [];
  let encoded = false;
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) === 0x25 && index + 2 < text.length) {
      const high = hexValue(text.charCodeAt(index + 1));
      const low = hexValue(text.charCodeAt(index + 2));
      if (high !== -1 && low !== -1) {
        bytes.push(high * 16 + low);
        index += 2;
        encoded = true;
        continue;
      }
    }
    const encodedCharacter = percentEncoder.encode(text[index]);
    for (let byteIndex = 0; byteIndex < encodedCharacter.length; byteIndex += 1) bytes.push(encodedCharacter[byteIndex]);
  }
  if (!encoded) return text;
  return percentDecoder.decode(Uint8Array.from(bytes));
}

export function isInvisibleSecurityCharacter(codePoint) {
  return (codePoint >= 0x200b && codePoint <= 0x200f) ||
    (codePoint >= 0x202a && codePoint <= 0x202e) ||
    (codePoint >= 0x2060 && codePoint <= 0x206f) ||
    (codePoint >= 0xe0000 && codePoint <= 0xe007f) ||
    isUnicodeFormatControlCodePoint(codePoint) ||
    codePoint === 0x061c ||
    codePoint === 0xfeff;
}

export function compactForSecurityInspection(text) {
  let output = '';
  for (let index = 0; index < text.length; index += 1) {
    const first = text.charCodeAt(index);
    let codePoint = first;
    let width = 1;
    if (isHighSurrogate(first) && index + 1 < text.length && isLowSurrogate(text.charCodeAt(index + 1))) {
      codePoint = text.codePointAt(index);
      width = 2;
    } else if (isHighSurrogate(first) || isLowSurrogate(first)) {
      index += width - 1;
      continue;
    }
    if (isAsciiWhitespace(codePoint) || isUnicodeWhitespace(codePoint) || isInvisibleSecurityCharacter(codePoint) ||
        codePoint === 0xfffd || codePoint < 0x20 || (codePoint >= 0x7f && codePoint <= 0x9f)) {
      index += width - 1;
      continue;
    }
    output += text.slice(index, index + width);
    index += width - 1;
  }
  return output;
}

export function canonicalizeForSecurityInspection(raw) {
  let current = raw;
  for (let pass = 0; pass < 4; pass += 1) {
    const before = current;
    current = decodeBackslashEscapes(current);
    current = decodeHtmlEntities(current, 1);
    current = percentDecodeLoose(current);
    if (current === before) break;
  }
  return compactForSecurityInspection(current).toLowerCase();
}

export function normalizeReferenceLabel(text) {
  const decoded = decodeHtmlEntities(decodeBackslashEscapes(text), 2);
  let output = '';
  let pendingSpace = false;
  for (let index = 0; index < decoded.length; index += 1) {
    const code = decoded.charCodeAt(index);
    if (isAsciiWhitespace(code) || isUnicodeWhitespace(code)) {
      pendingSpace = output.length > 0;
      continue;
    }
    if (pendingSpace) {
      output += ' ';
      pendingSpace = false;
    }
    output += decoded[index];
  }
  return output.toLowerCase();
}

export function skipAsciiWhitespace(text, position, end) {
  let index = position;
  const stop = end === undefined ? text.length : end;
  while (index < stop && isAsciiWhitespace(text.charCodeAt(index))) index += 1;
  return index;
}

export function escapeMarkdownVisibleText(text) {
  let output = '';
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 0x5b || code === 0x5d || code === 0x5c || code === 0x3c || code === 0x3e) output += '\\';
    output += text[index];
  }
  return output;
}

export function escapeAutolinkVisibleText(text) {
  let output = '';
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (isAsciiPunctuation(code)) output += '\\';
    output += text[index];
  }
  return output;
}


export function createCappedFindingsArray(limit) {
  const findings = [];
  let suppressed = 0;
  const realPush = Array.prototype.push.bind(findings);
  Object.defineProperty(findings, 'suppressedCount', {
    get() { return suppressed; }
  });
  findings.push = (...items) => {
    for (const item of items) {
      if (findings.length < limit) realPush(item);
      else suppressed += 1;
    }
    return findings.length;
  };
  return findings;
}

export function applyEdits(text, edits) {
  if (edits.length === 0) return { text, applied: 0, droppedOverlaps: 0 };
  const ordered = edits.slice().sort((left, right) => {
    if (left.start !== right.start) return left.start - right.start;
    if (left.end !== right.end) return right.end - left.end;
    return (left.priority || 0) - (right.priority || 0);
  });
  let output = '';
  let cursor = 0;
  let applied = 0;
  let droppedOverlaps = 0;
  for (const edit of ordered) {
    if (edit.start < cursor) {
      droppedOverlaps += 1;
      continue;
    }
    output += text.slice(cursor, edit.start);
    output += edit.replacement;
    cursor = edit.end;
    applied += 1;
  }
  output += text.slice(cursor);
  return { text: output, applied, droppedOverlaps };
}

export function sanitizeConsoleText(text) {
  let output = '';
  for (let index = 0; index < text.length; index += 1) {
    const first = text.charCodeAt(index);
    let codePoint = first;
    let width = 1;
    if (isHighSurrogate(first) && index + 1 < text.length && isLowSurrogate(text.charCodeAt(index + 1))) {
      codePoint = text.codePointAt(index);
      width = 2;
    }
    if (first === 0x0a || first === 0x0d || first === 0x09) output += ' ';
    else if (first < 0x20 || (first >= 0x7f && first <= 0x9f) || isUnicodeFormatControlCodePoint(codePoint)) output += '?';
    else output += text.slice(index, index + width);
    index += width - 1;
  }
  return output;
}
