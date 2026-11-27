import { looksLikeAutolink } from './html-scanner.mjs';
import {
  createCappedFindingsArray,
  escapeAutolinkVisibleText,
  escapeMarkdownVisibleText,
  isAsciiWhitespace,
  isEscaped,
  normalizeReferenceLabel,
  skipAsciiWhitespace
} from './text-utils.mjs';
import { classifyDestination, inspectDestination } from './url-security.mjs';

function combinedSkips(protectedMask, referenceMask, htmlMask, position) {
  return protectedMask[position] !== 0 || referenceMask[position] !== 0 || htmlMask[position] !== 0;
}

function buildBracketPairs(text, protectedMask, referenceMask, htmlMask) {
  const pairs = new Int32Array(text.length);
  pairs.fill(-1);
  const stack = [];
  for (let position = 0; position < text.length; position += 1) {
    if (combinedSkips(protectedMask, referenceMask, htmlMask, position) || isEscaped(text, position)) continue;
    const code = text.charCodeAt(position);
    if (code === 0x5b) stack.push(position);
    else if (code === 0x5d && stack.length > 0) {
      const open = stack.pop();
      pairs[open] = position;
    }
  }
  return pairs;
}

function createScanBudget(text) {
  return { remaining: text.length * 2 + 1024 };
}

function spend(budget, amount) {
  budget.remaining -= amount;
  return budget.remaining >= 0;
}

function skipWhitespaceWithBudget(text, position, budget) {
  let index = position;
  while (index < text.length && isAsciiWhitespace(text.charCodeAt(index))) {
    if (!spend(budget, 1)) return { position: index, exhausted: true };
    index += 1;
  }
  return { position: index, exhausted: false };
}

function scanQuotedWithBudget(text, position, budget) {
  const opener = text.charCodeAt(position);
  const closer = opener === 0x28 ? 0x29 : opener;
  if (opener !== 0x22 && opener !== 0x27 && opener !== 0x28) return null;
  let index = position + 1;
  while (index < text.length) {
    if (!spend(budget, 1)) return { exhausted: true, end: index };
    const code = text.charCodeAt(index);
    if (code === 0x5c && index + 1 < text.length) {
      if (!spend(budget, 1)) return { exhausted: true, end: index + 1 };
      index += 2;
      continue;
    }
    if (code === closer && !isEscaped(text, index)) return { end: index + 1, exhausted: false };
    index += 1;
  }
  return { end: index, exhausted: false, unclosed: true };
}

function parseInlineDestinationAndTitle(text, closeBracket, budget) {
  const openParen = closeBracket + 1;
  let position = openParen + 1;
  let whitespace = skipWhitespaceWithBudget(text, position, budget);
  if (whitespace.exhausted) return { valid: false, exhausted: true, scanStart: openParen + 1, scanEnd: position };
  position = whitespace.position;
  let destinationStart = position;
  let destinationEnd = position;
  let rawDestination = '';
  if (position < text.length && text.charCodeAt(position) === 0x29) {
    return { valid: true, rawDestination, destinationStart, destinationEnd, end: position + 1, openParen };
  }
  if (position < text.length && text.charCodeAt(position) === 0x3c) {
    destinationStart = position + 1;
    let index = destinationStart;
    let closed = false;
    while (index < text.length) {
      if (!spend(budget, 1)) return { valid: false, exhausted: true, scanStart: openParen + 1, scanEnd: index };
      if (text.charCodeAt(index) === 0x3e && !isEscaped(text, index)) {
        closed = true;
        break;
      }
      index += 1;
    }
    if (!closed) return { valid: false, scanStart: openParen + 1, scanEnd: index };
    destinationEnd = index;
    rawDestination = text.slice(destinationStart, destinationEnd);
    position = index + 1;
  } else {
    let index = position;
    let depth = 0;
    while (index < text.length) {
      if (!spend(budget, 1)) return { valid: false, exhausted: true, scanStart: openParen + 1, scanEnd: index };
      const code = text.charCodeAt(index);
      if (isAsciiWhitespace(code)) break;
      if (code === 0x5c && index + 1 < text.length) {
        if (!spend(budget, 1)) return { valid: false, exhausted: true, scanStart: openParen + 1, scanEnd: index + 1 };
        index += 2;
        continue;
      }
      if (code === 0x28) depth += 1;
      else if (code === 0x29) {
        if (depth === 0) break;
        depth -= 1;
      }
      index += 1;
    }
    if (index === position || depth !== 0) return { valid: false, scanStart: openParen + 1, scanEnd: index };
    destinationStart = position;
    destinationEnd = index;
    rawDestination = text.slice(destinationStart, destinationEnd);
    position = index;
  }
  whitespace = skipWhitespaceWithBudget(text, position, budget);
  if (whitespace.exhausted) return { valid: false, exhausted: true, scanStart: openParen + 1, scanEnd: position };
  position = whitespace.position;
  if (position < text.length && text.charCodeAt(position) !== 0x29) {
    const quoted = scanQuotedWithBudget(text, position, budget);
    if (quoted === null || quoted.unclosed) return { valid: false, scanStart: openParen + 1, scanEnd: position };
    if (quoted.exhausted) return { valid: false, exhausted: true, scanStart: openParen + 1, scanEnd: quoted.end };
    position = quoted.end;
    whitespace = skipWhitespaceWithBudget(text, position, budget);
    if (whitespace.exhausted) return { valid: false, exhausted: true, scanStart: openParen + 1, scanEnd: position };
    position = whitespace.position;
  }
  if (position >= text.length || text.charCodeAt(position) !== 0x29) {
    return { valid: false, scanStart: openParen + 1, scanEnd: position };
  }
  return { valid: true, rawDestination, destinationStart, destinationEnd, end: position + 1, openParen };
}

function makeLinkRecord(type, textValue, destination, start, end, position, extra) {
  return {
    type,
    text: textValue,
    destination,
    start,
    end,
    position,
    reference: false,
    autolink: false,
    scheme: '',
    external: false,
    host: '',
    hostIsPrivate: false,
    risk: 'safe',
    action: 'none',
    ...extra
  };
}

function emailAutolink(content) {
  const scheme = inspectDestination(content);
  if (scheme.explicitScheme) return false;
  const at = content.indexOf('@');
  return at > 0 && at === content.lastIndexOf('@') && at < content.length - 1;
}

function visibleReplacement(record) {
  if (record.autolink) return escapeAutolinkVisibleText(record.text);
  return escapeMarkdownVisibleText(record.text);
}

function neutralizationEdit(record) {
  return {
    start: record.start,
    end: record.end,
    replacement: visibleReplacement(record),
    priority: 8,
    kind: 'neutralize-link'
  };
}

function tryParseBracketLink(text, position, bracketPosition, pairMap, definitionsByLabel, budget) {
  const close = pairMap[bracketPosition];
  if (close === -1) return null;
  const labelText = text.slice(bracketPosition + 1, close);
  const type = bracketPosition > 0 && text.charCodeAt(bracketPosition - 1) === 0x21 && !isEscaped(text, bracketPosition - 1) ? 'image' : 'link';
  const start = type === 'image' ? bracketPosition - 1 : bracketPosition;
  if (close + 1 < text.length && text.charCodeAt(close + 1) === 0x28) {
    const inline = parseInlineDestinationAndTitle(text, close, budget);
    if (!inline.valid) {
      return { malformed: true, type, text: labelText, start, end: close + 1, position, close, inline };
    }
    return {
      malformed: false,
      type,
      text: labelText,
      destination: inline.rawDestination,
      start,
      end: inline.end,
      position,
      close,
      inline,
      reference: false,
      definition: null
    };
  }
  let referenceLabel = null;
  let end = close + 1;
  if (close + 1 < text.length && text.charCodeAt(close + 1) === 0x5b && !isEscaped(text, close + 1)) {
    const secondClose = pairMap[close + 1];
    if (secondClose === -1) return null;
    const explicitLabel = text.slice(close + 2, secondClose);
    referenceLabel = explicitLabel.length === 0 ? labelText : explicitLabel;
    end = secondClose + 1;
  } else {
    referenceLabel = labelText;
  }
  const normalized = normalizeReferenceLabel(referenceLabel);
  const definition = definitionsByLabel.get(normalized);
  if (!definition) return null;
  return {
    malformed: false,
    type,
    text: labelText,
    destination: definition.rawDestination,
    start,
    end,
    position,
    close,
    inline: null,
    reference: true,
    referenceLabel: normalized,
    definition
  };
}

function malformedLooksDangerous(text, parsed) {
  if (!parsed.inline) return false;
  const start = parsed.inline.scanStart;
  if (start >= text.length) return false;
  const limit = Math.min(text.length, start + 2048);
  let end = Math.max(start, Math.min(parsed.inline.scanEnd, limit));
  while (end < limit) {
    const code = text.charCodeAt(end);
    if (code === 0x29) {
      end += 1;
      break;
    }
    if ((code === 0x0a || code === 0x0d) && end + 1 < limit) {
      const next = text.charCodeAt(end + 1);
      if (next === 0x0a || next === 0x0d) break;
    }
    end += 1;
  }
  if (end <= start) return false;
  const inspection = inspectDestination(text.slice(start, end));
  if (!inspection.explicitScheme) return false;
  return inspection.scheme === 'javascript' || inspection.scheme === 'vbscript' || inspection.scheme === 'data' ||
    inspection.scheme === 'file' || inspection.scheme === 'blob';
}

export function scanMarkdownLinks(text, protectedMask, referenceMask, htmlMask, nextGreaterThan, definitionsData, policy) {
  const pairMap = buildBracketPairs(text, protectedMask, referenceMask, htmlMask);
  const budget = createScanBudget(text);
  const findings = createCappedFindingsArray(policy.maxFindings + 1);
  const edits = [];
  const links = [];
  const linkSyntaxMask = new Uint8Array(text.length);
  let linkCount = 0;
  let imageCount = 0;
  let autolinkCount = 0;
  let maxLinksReported = false;
  let position = 0;
  while (position < text.length) {
    if (combinedSkips(protectedMask, referenceMask, htmlMask, position) || linkSyntaxMask[position] !== 0 || isEscaped(text, position)) {
      position += 1;
      continue;
    }
    const code = text.charCodeAt(position);
    if (code === 0x3c && looksLikeAutolink(text, position, nextGreaterThan)) {
      const close = nextGreaterThan[position];
      const end = close + 1;
      const content = text.slice(position + 1, close);
      linkCount += 1;
      autolinkCount += 1;
      const isEmail = emailAutolink(content);
      const classification = isEmail ? {
        scheme: 'mailto', external: false, host: '', hostIsPrivate: false, blocked: false, risk: 'safe', findingCode: '', validUrl: true
      } : classifyDestination(content, 'link', policy);
      const record = makeLinkRecord('link', content, content, position, end, position, {
        autolink: true,
        scheme: classification.scheme,
        external: classification.external,
        host: classification.host,
        hostIsPrivate: classification.hostIsPrivate,
        risk: classification.risk
      });
      let neutralize = classification.blocked;
      if (!isEmail && classification.blocked) {
        findings.push({
          code: classification.findingCode,
          message: 'autolink uses a URL scheme that is not allowed',
          position,
          details: { scheme: classification.scheme }
        });
      }
      if (linkCount > policy.maxLinks) {
        neutralize = true;
        if (!maxLinksReported) {
          findings.push({
            code: 'MDCAGE_MAX_LINKS',
            message: 'number of links exceeds the configured bound',
            position,
            details: { limit: policy.maxLinks }
          });
          maxLinksReported = true;
        }
        record.risk = 'blocked-resource-limit';
      }
      if (neutralize) {
        record.action = 'neutralized';
        edits.push(neutralizationEdit(record));
      }
      links.push(record);
      position = end;
      continue;
    }
    let bracketPosition = -1;
    if (code === 0x5b) bracketPosition = position;
    else if (code === 0x21 && position + 1 < text.length && text.charCodeAt(position + 1) === 0x5b && !isEscaped(text, position + 1)) bracketPosition = position + 1;
    if (bracketPosition === -1) {
      position += 1;
      continue;
    }
    const parsed = tryParseBracketLink(text, position, bracketPosition, pairMap, definitionsData.byLabel, budget);
    if (parsed === null) {
      position = bracketPosition + 1;
      continue;
    }
    if (parsed.malformed) {
      if (parsed.inline && (parsed.inline.exhausted || malformedLooksDangerous(text, parsed))) {
        findings.push({
          code: 'MDCAGE_MALFORMED_LINK',
          message: 'malformed link-like construct contains a scanner differential or unsafe scheme',
          position: parsed.start,
          details: {}
        });
        const paren = parsed.close + 1;
        if (paren < text.length && text.charCodeAt(paren) === 0x28) {
          edits.push({ start: paren, end: paren + 1, replacement: '\\(', priority: 7, kind: 'malformed-link' });
        }
      }
      position = bracketPosition + 1;
      continue;
    }
    linkCount += 1;
    if (parsed.type === 'image') imageCount += 1;
    if (parsed.definition) parsed.definition.used = true;
    const classification = classifyDestination(parsed.destination, parsed.type, policy);
    const record = makeLinkRecord(parsed.type, parsed.text, parsed.destination, parsed.start, parsed.end, parsed.start, {
      reference: parsed.reference,
      referenceLabel: parsed.reference ? parsed.referenceLabel : undefined,
      scheme: classification.scheme,
      external: classification.external,
      host: classification.host,
      hostIsPrivate: classification.hostIsPrivate,
      risk: classification.risk
    });
    let neutralize = classification.blocked;
    if (classification.blocked) {
      findings.push({
        code: classification.findingCode,
        message: parsed.type === 'image' ? 'image destination is blocked by the Markdown security policy' : 'link uses a URL scheme that is not allowed',
        position: parsed.start,
        details: { scheme: classification.scheme, host: classification.host, reason: classification.reason }
      });
    }
    if (linkCount > policy.maxLinks) {
      neutralize = true;
      record.risk = 'blocked-resource-limit';
      if (!maxLinksReported) {
        findings.push({
          code: 'MDCAGE_MAX_LINKS',
          message: 'number of links exceeds the configured bound',
          position: parsed.start,
          details: { limit: policy.maxLinks }
        });
        maxLinksReported = true;
      }
    }
    if (parsed.definition) {
      if (neutralize) parsed.definition.neutralizedUseCount += 1;
      else parsed.definition.safeUseCount += 1;
    }
    if (neutralize) {
      record.action = 'neutralized';
      edits.push(neutralizationEdit(record));
    }
    links.push(record);
    const syntaxEnd = Math.min(parsed.end, text.length);
    for (let syntaxIndex = parsed.close; syntaxIndex < syntaxEnd; syntaxIndex += 1) linkSyntaxMask[syntaxIndex] = 1;
    position = bracketPosition + 1;
  }
  return {
    findings,
    edits,
    links,
    stats: {
      links: linkCount,
      images: imageCount,
      autolinks: autolinkCount,
      scanBudgetRemaining: budget.remaining,
      findingsSuppressed: findings.suppressedCount
    }
  };
}
