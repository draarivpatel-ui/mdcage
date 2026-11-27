import { isEscaped, normalizeReferenceLabel } from './text-utils.mjs';

function isSpaceOrTab(code) {
  return code === 0x20 || code === 0x09 || code === 0x00;
}

function isLineBreak(code) {
  return code === 0x0a || code === 0x0d;
}

function consumeLineBreak(text, position) {
  if (text.charCodeAt(position) === 0x0d) {
    if (position + 1 < text.length && text.charCodeAt(position + 1) === 0x0a) return position + 2;
    return position + 1;
  }
  if (text.charCodeAt(position) === 0x0a) return position + 1;
  return position;
}

function skipSpacesTabs(text, position) {
  let index = position;
  while (index < text.length && isSpaceOrTab(text.charCodeAt(index))) index += 1;
  return index;
}

function skipWhitespaceWithoutBlankLine(text, position) {
  let index = position;
  let lineBreaks = 0;
  for (;;) {
    index = skipSpacesTabs(text, index);
    if (!isLineBreak(text.charCodeAt(index))) return { position: index, blank: false };
    if (lineBreaks >= 1) return { position: index, blank: true };
    index = consumeLineBreak(text, index);
    lineBreaks += 1;
    const afterSpaces = skipSpacesTabs(text, index);
    if (isLineBreak(text.charCodeAt(afterSpaces))) return { position: afterSpaces, blank: true };
    index = afterSpaces;
  }
}

function isAsciiDigitLocal(code) {
  return code >= 0x30 && code <= 0x39;
}

function listMarkerEndInContainer(text, position, end) {
  const code = text.charCodeAt(position);
  if ((code === 0x2d || code === 0x2b || code === 0x2a) && position + 1 < end) {
    const next = text.charCodeAt(position + 1);
    if (next === 0x20 || next === 0x09) return position + 1;
  }
  let index = position;
  let digits = 0;
  while (index < end && isAsciiDigitLocal(text.charCodeAt(index)) && digits < 10) {
    digits += 1;
    index += 1;
  }
  if (digits === 0 || digits > 9 || index >= end) return -1;
  const delimiter = text.charCodeAt(index);
  if (delimiter !== 0x2e && delimiter !== 0x29) return -1;
  if (index + 1 >= end) return -1;
  const next = text.charCodeAt(index + 1);
  return next === 0x20 || next === 0x09 ? index + 1 : -1;
}

function containerPrefixEnd(text, line) {
  let position = line.start;
  let prefixEnd = line.start;
  for (;;) {
    let cursor = position;
    let spaces = 0;
    while (cursor < line.end && text.charCodeAt(cursor) === 0x20 && spaces <= 3) {
      spaces += 1;
      cursor += 1;
    }
    if (cursor < line.end && text.charCodeAt(cursor) === 0x3e) {
      position = cursor + 1;
      if (position < line.end) {
        const next = text.charCodeAt(position);
        if (next === 0x20 || next === 0x09) position += 1;
      }
      prefixEnd = position;
      continue;
    }
    if (cursor < line.end) {
      const markerEnd = listMarkerEndInContainer(text, cursor, line.end);
      if (markerEnd !== -1) {
        position = markerEnd;
        while (position < line.end) {
          const next = text.charCodeAt(position);
          if (next !== 0x20 && next !== 0x09) break;
          position += 1;
        }
        prefixEnd = position;
        continue;
      }
    }
    break;
  }
  return prefixEnd;
}

function buildContainerErasedReferenceView(text, lines) {
  let characters = null;
  for (const line of lines) {
    const end = containerPrefixEnd(text, line);
    if (end === line.start) continue;
    if (characters === null) characters = text.split('');
    for (let position = line.start; position < end; position += 1) characters[position] = '\0';
  }
  return characters === null ? text : characters.join('');
}

function parseBareReferenceDestination(text, position) {
  let index = position;
  let depth = 0;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (isSpaceOrTab(code) || isLineBreak(code)) break;
    if (code === 0x5c && index + 1 < text.length) {
      index += 2;
      continue;
    }
    if (code === 0x28) depth += 1;
    else if (code === 0x29) {
      if (depth > 0) depth -= 1;
    }
    index += 1;
  }
  if (index === position || depth !== 0) return null;
  return { start: position, end: index, raw: text.slice(position, index), angle: false };
}

function parseReferenceDestination(text, position) {
  if (text.charCodeAt(position) === 0x3c) {
    let index = position + 1;
    while (index < text.length) {
      const code = text.charCodeAt(index);
      if (code === 0x3e && !isEscaped(text, index)) {
        return { start: position + 1, end: index, raw: text.slice(position + 1, index), angle: true, after: index + 1 };
      }
      if (isLineBreak(code)) return null;
      index += 1;
    }
    return null;
  }
  const bare = parseBareReferenceDestination(text, position);
  if (bare === null) return null;
  return { ...bare, after: bare.end };
}

function scanQuotedTitle(text, position) {
  const opener = text.charCodeAt(position);
  let closer = opener;
  if (opener === 0x28) closer = 0x29;
  if (opener !== 0x22 && opener !== 0x27 && opener !== 0x28) return null;
  let index = position + 1;
  let previousWasLineBreak = false;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code === 0x5c && index + 1 < text.length) {
      index += 2;
      previousWasLineBreak = false;
      continue;
    }
    if (isLineBreak(code)) {
      if (previousWasLineBreak) return null;
      previousWasLineBreak = true;
      if (code === 0x0d && index + 1 < text.length && text.charCodeAt(index + 1) === 0x0a) index += 1;
      index += 1;
      continue;
    }
    if (!isSpaceOrTab(code)) previousWasLineBreak = false;
    if (code === closer && !isEscaped(text, index)) {
      return { end: index + 1, start: position, raw: text.slice(position + 1, index) };
    }
    index += 1;
  }
  return null;
}

function finishDefinitionLine(text, position) {
  const afterSpaces = skipSpacesTabs(text, position);
  if (afterSpaces >= text.length) return { end: afterSpaces, ok: true };
  if (!isLineBreak(text.charCodeAt(afterSpaces))) return { end: afterSpaces, ok: false };
  return { end: consumeLineBreak(text, afterSpaces), ok: true };
}

function parseReferenceDefinitionAtLine(text, lines, lineIndex) {
  const line = lines[lineIndex];
  let position = line.start;
  while (position < line.end && text.charCodeAt(position) === 0x00) position += 1;
  let indent = 0;
  while (position < line.end && text.charCodeAt(position) === 0x20 && indent <= 4) {
    indent += 1;
    position += 1;
  }
  if (indent > 3 || position >= line.end || text.charCodeAt(position) !== 0x5b || isEscaped(text, position)) return null;
  const labelStart = position + 1;
  let labelEnd = -1;
  let scan = labelStart;
  while (scan < line.end) {
    const code = text.charCodeAt(scan);
    if (code === 0x5d && !isEscaped(text, scan)) {
      labelEnd = scan;
      break;
    }
    if (code === 0x5b && !isEscaped(text, scan)) return null;
    scan += 1;
  }
  if (labelEnd === -1 || labelEnd === labelStart) return null;
  if (labelEnd + 1 >= line.end || text.charCodeAt(labelEnd + 1) !== 0x3a) return null;
  const label = text.slice(labelStart, labelEnd);
  let cursor = skipWhitespaceWithoutBlankLine(text, labelEnd + 2).position;
  const destination = parseReferenceDestination(text, cursor);
  if (destination === null) {
    if (normalizeReferenceLabel(label) === '//') {
      return {
        looseHiddenComment: true,
        label,
        labelNormalized: '//',
        rawDestination: '',
        destinationStart: labelEnd + 2,
        destinationEnd: labelEnd + 2,
        start: line.start,
        end: line.newlineEnd,
        lineIndex
      };
    }
    return null;
  }
  cursor = destination.after;
  const beforeTitle = skipWhitespaceWithoutBlankLine(text, cursor);
  cursor = beforeTitle.position;
  let title = null;
  if (cursor < text.length) {
    title = scanQuotedTitle(text, cursor);
    if (title !== null) cursor = title.end;
  }
  const finished = finishDefinitionLine(text, cursor);
  if (!finished.ok) {
    if (title !== null) return null;
    const fallbackFinished = finishDefinitionLine(text, destination.after);
    if (!fallbackFinished.ok) return null;
    return {
      looseHiddenComment: false,
      label,
      labelNormalized: normalizeReferenceLabel(label),
      rawDestination: destination.raw,
      destinationStart: destination.start,
      destinationEnd: destination.end,
      titleRaw: '',
      start: line.start,
      end: fallbackFinished.end,
      lineIndex
    };
  }
  return {
    looseHiddenComment: false,
    label,
    labelNormalized: normalizeReferenceLabel(label),
    rawDestination: destination.raw,
    destinationStart: destination.start,
    destinationEnd: destination.end,
    titleRaw: title === null ? '' : title.raw,
    start: line.start,
    end: finished.end,
    lineIndex
  };
}

export function parseReferenceDefinitions(text, lines, fenceMask) {
  const definitions = [];
  const byLabel = new Map();
  const scanText = buildContainerErasedReferenceView(text, lines);
  let lineIndex = 0;
  while (lineIndex < lines.length) {
    const line = lines[lineIndex];
    if (line.start < text.length && fenceMask[line.start] !== 0) {
      lineIndex += 1;
      continue;
    }
    const parsed = parseReferenceDefinitionAtLine(scanText, lines, lineIndex);
    if (parsed === null) {
      lineIndex += 1;
      continue;
    }
    const duplicate = byLabel.has(parsed.labelNormalized);
    const definition = { ...parsed, duplicate, used: false, safeUseCount: 0, neutralizedUseCount: 0, index: definitions.length };
    definitions.push(definition);
    if (!duplicate) byLabel.set(parsed.labelNormalized, definition);
    if (parsed.end <= line.newlineEnd) {
      lineIndex += 1;
    } else {
      while (lineIndex < lines.length && lines[lineIndex].start < parsed.end) lineIndex += 1;
    }
  }
  return { definitions, byLabel };
}

export function buildReferenceDefinitionMask(text, definitions) {
  const mask = new Uint8Array(text.length);
  for (const definition of definitions) {
    const end = Math.min(definition.end, text.length);
    for (let index = definition.start; index < end; index += 1) mask[index] = 1;
  }
  return mask;
}
