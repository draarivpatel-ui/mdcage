import { MDCAGE_ERROR_CODES } from './constants.mjs';
import { MdCageError } from './errors.mjs';
import { scanHtmlConstructs } from './html-scanner.mjs';
import { scanMarkdownLinks } from './link-scanner.mjs';
import { buildReferenceDefinitionMask, parseReferenceDefinitions } from './references.mjs';
import { scanMarkdownStructure } from './structure.mjs';
import {
  countLines,
  createLineIndexer,
  isHighSurrogate,
  isLowSurrogate,
  lineStartAfterMaxLines,
  applyEdits,
  isUnicodeFormatControlCodePoint,
  truncateToUtf8Bytes,
  utf8ByteLength
} from './text-utils.mjs';
import { classifyDestination, inspectDestination } from './url-security.mjs';

function controlCategory(text, index) {
  const first = text.charCodeAt(index);
  if (isHighSurrogate(first)) {
    if (index + 1 < text.length && isLowSurrogate(text.charCodeAt(index + 1))) {
      const codePoint = text.codePointAt(index);
      if (codePoint >= 0xe0000 && codePoint <= 0xe007f) return { kind: 'tag', width: 2, codePoint };
      if (isUnicodeFormatControlCodePoint(codePoint)) return { kind: 'zero-width', width: 2, codePoint };
      return { kind: 'keep', width: 2, codePoint };
    }
    return { kind: 'surrogate', width: 1, codePoint: first };
  }
  if (isLowSurrogate(first)) return { kind: 'surrogate', width: 1, codePoint: first };
  const codePoint = first;
  if (codePoint === 0xfeff && index !== 0) return { kind: 'bom', width: 1, codePoint };
  if ((codePoint >= 0x200e && codePoint <= 0x200f) || (codePoint >= 0x202a && codePoint <= 0x202e) ||
      (codePoint >= 0x2066 && codePoint <= 0x2069) || codePoint === 0x061c) {
    return { kind: 'bidi', width: 1, codePoint };
  }
  if ((codePoint >= 0x200b && codePoint <= 0x200d) || (codePoint >= 0x2060 && codePoint <= 0x2065) ||
      (codePoint >= 0x206a && codePoint <= 0x206f)) {
    return { kind: 'zero-width', width: 1, codePoint };
  }
  if (codePoint !== 0xfeff && isUnicodeFormatControlCodePoint(codePoint)) return { kind: 'zero-width', width: 1, codePoint };
  if ((codePoint >= 0x00 && codePoint <= 0x08) || codePoint === 0x0b || codePoint === 0x0c ||
      (codePoint >= 0x0e && codePoint <= 0x1f) || (codePoint >= 0x7f && codePoint <= 0x9f)) {
    return { kind: 'control', width: 1, codePoint };
  }
  return { kind: 'keep', width: 1, codePoint };
}

function normalizeInvisibleAndControlCharacters(text, findingLimit) {
  const parts = [];
  const positionMap = [];
  const findings = [];
  let suppressedFindings = 0;
  const counts = {
    control: 0,
    zeroWidth: 0,
    bidi: 0,
    unicodeTag: 0,
    unpairedSurrogate: 0,
    midDocumentBom: 0
  };
  let outputLength = 0;
  let segmentStart = 0;
  let removedAny = false;
  const flushKeptSegment = (end) => {
    if (end <= segmentStart) return;
    if (removedAny) {
      for (let position = segmentStart; position < end; position += 1) {
        positionMap[outputLength + position - segmentStart] = position;
      }
    }
    parts.push(text.slice(segmentStart, end));
    outputLength += end - segmentStart;
    segmentStart = end;
  };
  let index = 0;
  while (index < text.length) {
    const category = controlCategory(text, index);
    if (category.kind === 'keep') {
      index += category.width;
      continue;
    }
    if (!removedAny) {
      removedAny = true;
      const identityEnd = outputLength + index - segmentStart;
      for (let position = 0; position < identityEnd; position += 1) positionMap[position] = position;
    }
    flushKeptSegment(index);
    let code = MDCAGE_ERROR_CODES.CONTROL_CHARACTER;
    let message = 'invisible or non-printing control character removed';
    let countKey = 'control';
    if (category.kind === 'zero-width') {
      code = MDCAGE_ERROR_CODES.ZERO_WIDTH_CHARACTER;
      message = 'zero-width or invisible Unicode character removed';
      countKey = 'zeroWidth';
    } else if (category.kind === 'bidi') {
      code = MDCAGE_ERROR_CODES.BIDI_CONTROL;
      message = 'bidirectional override or isolate control removed';
      countKey = 'bidi';
    } else if (category.kind === 'tag') {
      code = MDCAGE_ERROR_CODES.UNICODE_TAG_CHARACTER;
      message = 'Unicode Tags block character removed';
      countKey = 'unicodeTag';
    } else if (category.kind === 'surrogate') {
      code = MDCAGE_ERROR_CODES.UNPAIRED_SURROGATE;
      message = 'unpaired UTF-16 surrogate removed';
      countKey = 'unpairedSurrogate';
    } else if (category.kind === 'bom') {
      code = MDCAGE_ERROR_CODES.MID_DOCUMENT_BOM;
      message = 'mid-document byte order mark removed';
      countKey = 'midDocumentBom';
    }
    counts[countKey] += 1;
    if (findings.length < findingLimit) {
      findings.push({
        code,
        message,
        position: index,
        originalPosition: true,
        details: { codePoint: category.codePoint }
      });
    } else {
      suppressedFindings += 1;
    }
    index += category.width;
    segmentStart = index;
  }
  flushKeptSegment(text.length);
  if (removedAny) positionMap[outputLength] = text.length;
  return { text: parts.join(''), positionMap, findings, counts, suppressedFindings };
}

function prepareMarkdownInput(input, policy) {
  if (typeof input !== 'string') {
    throw new MdCageError(MDCAGE_ERROR_CODES.INVALID_INPUT, 'Markdown input must be a string', { actual: typeof input });
  }
  const originalBytes = utf8ByteLength(input);
  const preliminaryFindings = [];
  let working = input;
  const byteTruncation = truncateToUtf8Bytes(working, policy.maxBytes);
  if (byteTruncation.truncated) {
    working = byteTruncation.text;
    preliminaryFindings.push({
      code: MDCAGE_ERROR_CODES.MAX_BYTES,
      message: 'input exceeds maxBytes and was truncated before parsing',
      position: working.length,
      originalPosition: true,
      details: { limit: policy.maxBytes, actual: originalBytes }
    });
  }
  const normalized = normalizeInvisibleAndControlCharacters(working, policy.maxFindings);
  let text = normalized.text;
  let positionMap = normalized.positionMap;
  const lineCount = countLines(text);
  if (lineCount > policy.maxLines) {
    const cutoff = lineStartAfterMaxLines(text, policy.maxLines);
    preliminaryFindings.push({
      code: MDCAGE_ERROR_CODES.MAX_LINES,
      message: 'input exceeds maxLines and later lines were removed',
      position: positionMap[cutoff] === undefined ? cutoff : positionMap[cutoff],
      originalPosition: true,
      details: { limit: policy.maxLines, actual: lineCount }
    });
    text = text.slice(0, cutoff);
    positionMap = positionMap.slice(0, cutoff + 1);
    if (positionMap.length === cutoff) positionMap[cutoff] = working.length;
  }
  return {
    originalInput: input,
    originalBytes,
    inputAfterByteLimit: working,
    text,
    positionMap,
    findings: preliminaryFindings.concat(normalized.findings),
    counts: normalized.counts,
    suppressedFindings: normalized.suppressedFindings,
    processedBytes: utf8ByteLength(text)
  };
}

function createFindingRecorder(policy, lineIndexer, initiallyTruncated) {
  const findings = [];
  let truncatedFindings = initiallyTruncated || 0;
  const add = (code, message, position, details) => {
    if (findings.length >= policy.maxFindings) {
      truncatedFindings += 1;
      return;
    }
    const boundedPosition = Math.max(0, position || 0);
    const location = lineIndexer.position(boundedPosition);
    const finding = {
      code,
      severity: severityForFindingCode(code),
      message,
      position: boundedPosition,
      line: location.line,
      column: location.column
    };
    if (details && typeof details === 'object') {
      for (const key of Object.keys(details)) {
        if (details[key] === undefined || key === 'line' || key === 'column' || key === 'position') continue;
        finding[key] = details[key];
      }
    }
    findings.push(finding);
  };
  return { findings, add, truncatedCount: () => truncatedFindings };
}

function severityForFindingCode(code) {
  if (code === MDCAGE_ERROR_CODES.DANGEROUS_LINK_SCHEME || code === MDCAGE_ERROR_CODES.DANGEROUS_HTML_TAG ||
      code === MDCAGE_ERROR_CODES.HTML_EVENT_HANDLER || code === MDCAGE_ERROR_CODES.UNICODE_TAG_CHARACTER) return 'critical';
  if (code === MDCAGE_ERROR_CODES.INVALID_INPUT || code === MDCAGE_ERROR_CODES.INVALID_OPTIONS ||
      code === MDCAGE_ERROR_CODES.INVALID_UTF8 || code === MDCAGE_ERROR_CODES.MAX_BYTES ||
      code === MDCAGE_ERROR_CODES.MAX_OUTPUT_BYTES || code === MDCAGE_ERROR_CODES.MAX_LINES ||
      code === MDCAGE_ERROR_CODES.MAX_LINKS || code === MDCAGE_ERROR_CODES.MAX_REFERENCE_DEFS ||
      code === MDCAGE_ERROR_CODES.MAX_NESTING_DEPTH || code === MDCAGE_ERROR_CODES.MAX_FINDINGS ||
      code === MDCAGE_ERROR_CODES.PRIVATE_IMAGE_HOST || code === MDCAGE_ERROR_CODES.HIDDEN_REFERENCE_COMMENT ||
      code === MDCAGE_ERROR_CODES.BIDI_CONTROL || code === MDCAGE_ERROR_CODES.UNPAIRED_SURROGATE ||
      code === MDCAGE_ERROR_CODES.UNSTABLE_TRANSFORMATION) return 'high';
  if (code === MDCAGE_ERROR_CODES.UNUSED_REFERENCE_DEFINITION || code === MDCAGE_ERROR_CODES.DUPLICATE_REFERENCE_DEFINITION ||
      code === MDCAGE_ERROR_CODES.MID_DOCUMENT_BOM) return 'low';
  return 'medium';
}

function mapBasePosition(positionMap, position) {
  if (positionMap.length === 0) return position;
  const bounded = Math.max(0, Math.min(position, positionMap.length - 1));
  const mapped = positionMap[bounded];
  return mapped === undefined ? position : mapped;
}

function ensureMaxFindingsSentinel(recorder, policy, lineIndexer, position, suppressedTotal) {
  if (suppressedTotal === 0 || recorder.findings.some((finding) => finding.code === MDCAGE_ERROR_CODES.MAX_FINDINGS)) return;
  const boundedPosition = Math.max(0, position || 0);
  const location = lineIndexer.position(boundedPosition);
  const sentinel = {
    code: MDCAGE_ERROR_CODES.MAX_FINDINGS,
    severity: severityForFindingCode(MDCAGE_ERROR_CODES.MAX_FINDINGS),
    message: 'finding count exceeds the configured bound; remaining findings were suppressed',
    position: boundedPosition,
    line: location.line,
    column: location.column,
    limit: policy.maxFindings,
    suppressed: suppressedTotal
  };
  if (recorder.findings.length === 0) recorder.findings.push(sentinel);
  else recorder.findings[recorder.findings.length - 1] = sentinel;
}

function isHiddenReferenceComment(definition) {
  if (definition.looseHiddenComment) return true;
  if (definition.labelNormalized !== '//') return false;
  if (definition.rawDestination.length === 0) return true;
  const inspection = inspectDestination(definition.rawDestination);
  return inspection.fragment || inspection.canonical.startsWith('#');
}

function referenceDefinitionEditsAndFindings(definitions, policy, addBaseFinding) {
  const edits = [];
  let referenceLimitReported = false;
  for (const definition of definitions) {
    let strip = false;
    if (definition.index >= policy.maxReferenceDefs) {
      strip = true;
      if (!referenceLimitReported) {
        addBaseFinding(
          MDCAGE_ERROR_CODES.MAX_REFERENCE_DEFS,
          'number of Markdown reference definitions exceeds the configured bound',
          definition.start,
          { limit: policy.maxReferenceDefs }
        );
        referenceLimitReported = true;
      }
    }
    if (definition.duplicate) {
      strip = true;
      addBaseFinding(
        MDCAGE_ERROR_CODES.DUPLICATE_REFERENCE_DEFINITION,
        'duplicate reference definition is hidden and unreachable',
        definition.start,
        { label: definition.labelNormalized }
      );
    }
    if (isHiddenReferenceComment(definition)) {
      strip = true;
      addBaseFinding(
        MDCAGE_ERROR_CODES.HIDDEN_REFERENCE_COMMENT,
        'reference-style comment definition can carry hidden instructions',
        definition.start,
        { label: definition.labelNormalized }
      );
    } else if ((!definition.used && policy.stripUnusedReferenceDefinitions) ||
               (definition.used && definition.safeUseCount === 0 && definition.neutralizedUseCount > 0)) {
      strip = true;
      if (!definition.used) {
        addBaseFinding(
          MDCAGE_ERROR_CODES.UNUSED_REFERENCE_DEFINITION,
          'unused reference definition is hidden Markdown metadata and was removed',
          definition.start,
          { label: definition.labelNormalized }
        );
      }
    } else if (definition.used) {
      const classification = classifyDestination(definition.rawDestination, 'link', policy);
      if (classification.blocked) {
        strip = true;
        addBaseFinding(
          classification.findingCode,
          'reference definition destination uses a URL scheme that is not allowed',
          definition.destinationStart,
          { scheme: classification.scheme, host: classification.host, reason: classification.reason }
        );
      }
    }
    if (strip) edits.push({ start: definition.start, end: definition.end, replacement: '', priority: 4, kind: 'reference-definition' });
  }
  return edits;
}

function decorateLinks(links, positionMap, lineIndexer) {
  return links.map((link) => {
    const originalPosition = mapBasePosition(positionMap, link.position);
    const location = lineIndexer.position(originalPosition);
    const output = {
      type: link.type,
      text: link.text,
      destination: link.destination,
      scheme: link.scheme,
      external: link.external,
      host: link.host,
      hostIsPrivate: link.hostIsPrivate,
      reference: link.reference,
      autolink: link.autolink,
      risk: link.risk,
      action: link.action,
      position: originalPosition,
      line: location.line,
      column: location.column
    };
    if (link.referenceLabel !== undefined) output.referenceLabel = link.referenceLabel;
    return output;
  });
}

export function analyzeMarkdown(input, options) {
  return analyzeMarkdownWithVerification(input, options, true);
}

function analyzeMarkdownWithVerification(input, options, verifyOutput) {
  const policy = options;
  const prepared = prepareMarkdownInput(input, policy);
  const lineIndexer = createLineIndexer(prepared.inputAfterByteLimit);
  const recorder = createFindingRecorder(policy, lineIndexer, prepared.suppressedFindings);
  const addFinding = recorder.add;
  const addBaseFinding = (code, message, position, details) => {
    addFinding(code, message, mapBasePosition(prepared.positionMap, position), details);
  };
  for (const finding of prepared.findings) {
    addFinding(finding.code, finding.message, finding.position, finding.details);
  }

  const structure = scanMarkdownStructure(prepared.text, policy);
  for (const finding of structure.findings) addBaseFinding(finding.code, finding.message, finding.position, finding.details);

  const references = parseReferenceDefinitions(prepared.text, structure.lines, structure.fenceMask);
  const referenceMask = buildReferenceDefinitionMask(prepared.text, references.definitions);
  const html = scanHtmlConstructs(prepared.text, structure.protectedMask, referenceMask, policy);
  for (const finding of html.findings) addBaseFinding(finding.code, finding.message, finding.position, finding.details);

  const linksScan = scanMarkdownLinks(
    prepared.text,
    structure.protectedMask,
    referenceMask,
    html.htmlMask,
    html.nextGreaterThan,
    references,
    policy
  );
  for (const finding of linksScan.findings) addBaseFinding(finding.code, finding.message, finding.position, finding.details);

  const referenceEdits = referenceDefinitionEditsAndFindings(references.definitions, policy, addBaseFinding);
  const allEdits = structure.edits.concat(html.edits, linksScan.edits, referenceEdits);
  const applied = applyEditsToMarkdown(prepared.text, allEdits);
  let markdown = applied.text;
  let outputBytes = utf8ByteLength(markdown);
  if (outputBytes > policy.maxOutputBytes) {
    addFinding(MDCAGE_ERROR_CODES.MAX_OUTPUT_BYTES, 'sanitized output exceeds maxOutputBytes and was replaced with empty output', prepared.originalInput.length, {
      limit: policy.maxOutputBytes,
      actual: outputBytes
    });
    markdown = '';
    outputBytes = 0;
  }
  if (verifyOutput && markdown.length > 0 && markdown !== prepared.originalInput) {
    const verification = analyzeMarkdownWithVerification(markdown, policy, false);
    if (verification.markdown !== markdown) {
      addFinding(
        MDCAGE_ERROR_CODES.UNSTABLE_TRANSFORMATION,
        'sanitized output was not idempotent and was replaced with empty output',
        prepared.originalInput.length,
        {}
      );
      markdown = '';
      outputBytes = 0;
    }
  }

  const scannerSuppressed = recorder.truncatedCount() + (html.stats.findingsSuppressed || 0) + (linksScan.stats.findingsSuppressed || 0);
  ensureMaxFindingsSentinel(recorder, policy, lineIndexer, prepared.originalInput.length, scannerSuppressed);
  const referenceLinks = linksScan.links.reduce((count, link) => count + (link.reference ? 1 : 0), 0);
  const stats = {
    inputBytes: prepared.originalBytes,
    processedBytes: prepared.processedBytes,
    outputBytes,
    characters: prepared.text.length,
    lines: countLines(prepared.text),
    links: linksScan.stats.links,
    images: linksScan.stats.images,
    autolinks: linksScan.stats.autolinks,
    referenceLinks,
    referenceDefinitions: references.definitions.length,
    fencedCodeBlocks: structure.stats.fencedCodeBlocks,
    inlineCodeSpans: structure.stats.inlineCodeSpans,
    htmlTags: html.stats.htmlTags,
    htmlComments: html.stats.htmlComments,
    hiddenCharacters: prepared.counts.zeroWidth + prepared.counts.bidi + prepared.counts.unicodeTag + prepared.counts.midDocumentBom,
    controlCharacters: prepared.counts.control,
    unpairedSurrogates: prepared.counts.unpairedSurrogate,
    maxNestingDepthObserved: structure.stats.maxNestingDepthObserved,
    editsApplied: applied.applied,
    overlappingEditsDropped: applied.droppedOverlaps,
    findingsTruncated: scannerSuppressed
  };

  return {
    markdown,
    changed: markdown !== prepared.originalInput,
    findings: recorder.findings,
    links: decorateLinks(linksScan.links, prepared.positionMap, lineIndexer),
    stats,
    policy
  };
}

function applyEditsToMarkdown(text, edits) {
  return applyEdits(text, edits);
}
