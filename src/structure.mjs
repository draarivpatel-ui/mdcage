import { isAsciiDigit, isAsciiLetter, isEscaped, scanLines } from './text-utils.mjs';

function parseFenceLine(text, line) {
  let position = line.start;
  let spaces = 0;
  while (position < line.end && text.charCodeAt(position) === 0x20 && spaces <= 4) {
    spaces += 1;
    position += 1;
  }
  if (position >= line.end) return null;
  const marker = text.charCodeAt(position);
  if (marker !== 0x60 && marker !== 0x7e) return null;
  const runStart = position;
  while (position < line.end && text.charCodeAt(position) === marker) position += 1;
  const runLength = position - runStart;
  if (runLength < 3) return null;
  const rest = text.slice(position, line.end);
  return {
    marker,
    markerCharacter: text[runStart],
    indent: spaces,
    runStart,
    runEnd: position,
    runLength,
    rest,
    restStart: position,
    line
  };
}

function maskRange(mask, start, end, value) {
  const stop = Math.min(end, mask.length);
  for (let index = Math.max(0, start); index < stop; index += 1) mask[index] = value;
}

function restIsBlank(rest) {
  for (let index = 0; index < rest.length; index += 1) {
    const code = rest.charCodeAt(index);
    if (code !== 0x20 && code !== 0x09) return false;
  }
  return true;
}

function restContainsMarker(rest, marker) {
  return rest.indexOf(String.fromCharCode(marker)) !== -1;
}

function scanFencedBlocks(text, lines) {
  const mask = new Uint8Array(text.length);
  const delimiterMask = new Uint8Array(text.length);
  const findings = [];
  const edits = [];
  const fenceRanges = [];
  let open = null;
  let fencedCodeBlocks = 0;
  const noteDelimiter = (fence) => {
    fenceRanges.push({ start: fence.runStart, end: fence.runEnd });
    maskRange(delimiterMask, fence.runStart, fence.runEnd, 1);
  };

  for (const line of lines) {
    const fence = parseFenceLine(text, line);
    if (open === null) {
      if (fence !== null) {
        noteDelimiter(fence);
        const spoofed = fence.indent > 3 || restContainsMarker(fence.rest, fence.marker);
        if (spoofed) {
          findings.push({
            code: 'MDCAGE_SPOOFED_FENCED_CODE_BLOCK',
            message: 'fence-like line is not a reliable Markdown code fence',
            position: fence.runStart,
            details: { line: line.index + 1 }
          });
          edits.push({ start: fence.runStart, end: fence.runEnd, replacement: '', priority: 20, kind: 'spoofed-fence' });
        } else {
          open = { fence, line, candidates: [] };
        }
      }
      continue;
    }

    if (fence !== null) {
      noteDelimiter(fence);
      open.candidates.push(fence);
      const validClose = fence.indent <= 3 && fence.marker === open.fence.marker &&
        fence.runLength >= open.fence.runLength && restIsBlank(fence.rest);
      if (validClose) {
        const start = open.line.start;
        const end = line.newlineEnd;
        maskRange(mask, start, end, 1);
        fencedCodeBlocks += 1;
        open = null;
      }
    }
  }

  if (open !== null) {
    findings.push({
      code: 'MDCAGE_UNCLOSED_FENCED_CODE_BLOCK',
      message: 'fenced code block has no reliable closing fence',
      position: open.fence.runStart,
      details: { line: open.line.index + 1 }
    });
    edits.push({ start: open.fence.runStart, end: open.fence.runEnd, replacement: '', priority: 20, kind: 'unclosed-fence' });
    for (const candidate of open.candidates) {
      if (candidate.indent <= 3) {
        edits.push({ start: candidate.runStart, end: candidate.runEnd, replacement: '', priority: 20, kind: 'unclosed-fence-candidate' });
      }
    }
  }

  return { fenceMask: mask, delimiterMask, findings, edits, fencedCodeBlocks, fenceRanges };
}

function collectBacktickRuns(text, fenceMask, delimiterMask) {
  const runs = [];
  let index = 0;
  while (index < text.length) {
    if (fenceMask[index] !== 0 || delimiterMask[index] !== 0 || text.charCodeAt(index) !== 0x60 || isEscaped(text, index)) {
      index += 1;
      continue;
    }
    const start = index;
    while (index < text.length && text.charCodeAt(index) === 0x60 && fenceMask[index] === 0 && delimiterMask[index] === 0) index += 1;
    runs.push({ start, end: index, length: index - start });
  }
  return runs;
}

function lineIsBlank(text, line) {
  for (let position = line.start; position < line.end; position += 1) {
    const code = text.charCodeAt(position);
    if (code !== 0x20 && code !== 0x09) return false;
  }
  return true;
}

function lineIndent(text, line) {
  let position = line.start;
  let spaces = 0;
  while (position < line.end && text.charCodeAt(position) === 0x20 && spaces <= 4) {
    spaces += 1;
    position += 1;
  }
  return { position, spaces, tooMuch: spaces > 3 };
}

function isAtxHeadingLine(text, line, position) {
  if (text.charCodeAt(position) !== 0x23) return false;
  let index = position;
  let count = 0;
  while (index < line.end && text.charCodeAt(index) === 0x23 && count <= 6) {
    count += 1;
    index += 1;
  }
  if (count < 1 || count > 6) return false;
  if (index >= line.end) return true;
  const next = text.charCodeAt(index);
  return next === 0x20 || next === 0x09;
}

function isListBoundaryLine(text, line, position) {
  const code = text.charCodeAt(position);
  if ((code === 0x2d || code === 0x2b || code === 0x2a) && position + 1 < line.end) {
    const next = text.charCodeAt(position + 1);
    if (next === 0x20 || next === 0x09) return true;
  }
  let index = position;
  let digits = 0;
  while (index < line.end && isAsciiDigit(text.charCodeAt(index)) && digits < 10) {
    digits += 1;
    index += 1;
  }
  if (digits === 0 || digits > 9 || index >= line.end) return false;
  const delimiter = text.charCodeAt(index);
  if (delimiter !== 0x2e && delimiter !== 0x29) return false;
  if (index + 1 >= line.end) return false;
  const next = text.charCodeAt(index + 1);
  return next === 0x20 || next === 0x09;
}

function isThematicOrSetextLine(text, line, position) {
  const marker = text.charCodeAt(position);
  if (marker !== 0x2d && marker !== 0x2a && marker !== 0x5f && marker !== 0x3d) return false;
  const needed = marker === 0x3d ? 1 : 3;
  let count = 0;
  for (let index = position; index < line.end; index += 1) {
    const code = text.charCodeAt(index);
    if (code === marker) {
      count += 1;
      continue;
    }
    if (code !== 0x20 && code !== 0x09) return false;
  }
  return count >= needed;
}

function isTableDelimiterLine(text, line, position) {
  if (text.charCodeAt(position) !== 0x7c) return false;
  let hyphens = 0;
  for (let index = position; index < line.end; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 0x2d) hyphens += 1;
    else if (code !== 0x7c && code !== 0x3a && code !== 0x20 && code !== 0x09) return false;
  }
  return hyphens >= 3;
}

function isHtmlBoundaryLine(text, line, position) {
  if (text.charCodeAt(position) !== 0x3c || position + 1 >= line.end) return false;
  const next = text.charCodeAt(position + 1);
  if (next === 0x21 || next === 0x3f || isAsciiLetter(next)) return true;
  return next === 0x2f && position + 2 < line.end && isAsciiLetter(text.charCodeAt(position + 2));
}

function isReferenceDefinitionBoundaryLine(text, line, position) {
  if (text.charCodeAt(position) !== 0x5b) return false;
  for (let index = position + 1; index < line.end; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 0x5b && !isEscaped(text, index)) return false;
    if (code === 0x5d && !isEscaped(text, index)) {
      return index + 1 < line.end && text.charCodeAt(index + 1) === 0x3a;
    }
  }
  return false;
}

function isInlineBlockBoundary(text, line) {
  if (lineIsBlank(text, line)) return true;
  const indent = lineIndent(text, line);
  if (indent.tooMuch || indent.position >= line.end) return false;
  const position = indent.position;
  const fence = parseFenceLine(text, line);
  if (fence !== null) return true;
  return isAtxHeadingLine(text, line, position) ||
    text.charCodeAt(position) === 0x3e ||
    isListBoundaryLine(text, line, position) ||
    isThematicOrSetextLine(text, line, position) ||
    isTableDelimiterLine(text, line, position) ||
    isHtmlBoundaryLine(text, line, position) ||
    isReferenceDefinitionBoundaryLine(text, line, position);
}

function buildInlineSegments(text, lines) {
  const segments = new Int32Array(text.length);
  let segment = 0;
  for (const line of lines) {
    let lineSegment = segment;
    if (isInlineBlockBoundary(text, line)) {
      segment += 1;
      lineSegment = segment;
      segment += 1;
    }
    const end = Math.min(line.newlineEnd, text.length);
    for (let position = line.start; position < end; position += 1) segments[position] = lineSegment;
  }
  return segments;
}

function scanInlineCode(text, fenceMask, delimiterMask, lines) {
  const mask = new Uint8Array(text.length);
  const runs = collectBacktickRuns(text, fenceMask, delimiterMask);
  const segments = buildInlineSegments(text, lines);
  const nextSame = new Int32Array(runs.length);
  nextSame.fill(-1);
  const seen = new Map();
  for (let index = runs.length - 1; index >= 0; index -= 1) {
    const segment = runs[index].start < text.length ? segments[runs[index].start] : -1;
    const key = runs[index].length + ':' + segment;
    runs[index].segment = segment;
    if (seen.has(key)) nextSame[index] = seen.get(key);
    seen.set(key, index);
  }
  const consumed = new Uint8Array(runs.length);
  let inlineCodeSpans = 0;
  let index = 0;
  while (index < runs.length) {
    if (consumed[index] !== 0) {
      index += 1;
      continue;
    }
    let closeIndex = nextSame[index];
    while (closeIndex !== -1 && consumed[closeIndex] !== 0) closeIndex = nextSame[closeIndex];
    if (closeIndex !== -1) {
      for (let nested = index; nested <= closeIndex; nested += 1) consumed[nested] = 1;
      maskRange(mask, runs[index].start, runs[closeIndex].end, 2);
      inlineCodeSpans += 1;
      index = closeIndex + 1;
    } else {
      consumed[index] = 1;
      index += 1;
    }
  }
  return { inlineMask: mask, inlineCodeSpans };
}

function isListMarker(text, position, end) {
  if (position >= end) return { marker: false, end: position };
  const code = text.charCodeAt(position);
  if ((code === 0x2d || code === 0x2b || code === 0x2a) && position + 1 < end && text.charCodeAt(position + 1) === 0x20) {
    return { marker: true, end: position + 2 };
  }
  let index = position;
  let digits = 0;
  while (index < end && isAsciiDigit(text.charCodeAt(index)) && digits < 10) {
    digits += 1;
    index += 1;
  }
  if (digits > 0 && index < end && (text.charCodeAt(index) === 0x2e || text.charCodeAt(index) === 0x29) &&
      index + 1 < end && text.charCodeAt(index + 1) === 0x20) {
    return { marker: true, end: index + 2 };
  }
  return { marker: false, end: position };
}

function analyzeNesting(text, lines, protectedMask, policy) {
  const findings = [];
  const edits = [];
  let maximumObserved = 0;
  for (const line of lines) {
    if (line.start >= text.length || protectedMask[line.start] !== 0) continue;
    let position = line.start;
    let leadingSpaces = 0;
    while (position < line.end && text.charCodeAt(position) === 0x20) {
      leadingSpaces += 1;
      position += 1;
    }
    let quoteDepth = 0;
    let scan = position;
    for (;;) {
      while (scan < line.end && text.charCodeAt(scan) === 0x20) scan += 1;
      if (scan < line.end && text.charCodeAt(scan) === 0x3e) {
        quoteDepth += 1;
        scan += 1;
        if (scan < line.end && text.charCodeAt(scan) === 0x20) scan += 1;
        continue;
      }
      break;
    }
    const list = isListMarker(text, scan, line.end);
    const listDepth = list.marker ? Math.floor(leadingSpaces / 2) + 1 : 0;
    const depth = quoteDepth + listDepth;
    if (depth > maximumObserved) maximumObserved = depth;
    if (depth > policy.maxNestingDepth) {
      findings.push({
        code: 'MDCAGE_MAX_NESTING_DEPTH',
        message: 'Markdown blockquote or list nesting exceeds the configured depth',
        position: line.start,
        details: { depth, limit: policy.maxNestingDepth }
      });
      const replacementEnd = Math.max(scan, list.marker ? scan : scan);
      edits.push({ start: line.start, end: replacementEnd, replacement: '', priority: 15, kind: 'nesting' });
    }
  }
  return { findings, edits, maximumObserved };
}

export function scanMarkdownStructure(text, policy) {
  const lines = scanLines(text);
  const fenced = scanFencedBlocks(text, lines);
  const inline = scanInlineCode(text, fenced.fenceMask, fenced.delimiterMask, lines);
  const protectedMask = new Uint8Array(text.length);
  for (let index = 0; index < text.length; index += 1) {
    protectedMask[index] = fenced.fenceMask[index] !== 0 ? 1 : inline.inlineMask[index];
  }
  const nesting = analyzeNesting(text, lines, protectedMask, policy);
  return {
    lines,
    fenceMask: fenced.fenceMask,
    inlineMask: inline.inlineMask,
    protectedMask,
    delimiterMask: fenced.delimiterMask,
    findings: fenced.findings.concat(nesting.findings),
    edits: fenced.edits.concat(nesting.edits),
    stats: {
      fencedCodeBlocks: fenced.fencedCodeBlocks,
      inlineCodeSpans: inline.inlineCodeSpans,
      maxNestingDepthObserved: nesting.maximumObserved
    }
  };
}
