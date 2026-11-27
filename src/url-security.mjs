import { canonicalizeForSecurityInspection, hexValue, isAsciiAlphanumeric, isAsciiDigit } from './text-utils.mjs';

function validSchemePrefix(value, end) {
  if (end < 1) return false;
  const first = value.charCodeAt(0);
  if (!((first >= 0x61 && first <= 0x7a) || (first >= 0x41 && first <= 0x5a))) return false;
  for (let index = 1; index < end; index += 1) {
    const code = value.charCodeAt(index);
    if (!isAsciiAlphanumeric(code) && code !== 0x2b && code !== 0x2d && code !== 0x2e) return false;
  }
  return true;
}

export function schemeFromCanonicalUrl(canonical) {
  let delimiter = -1;
  let delimiterCode = -1;
  for (let index = 0; index < canonical.length; index += 1) {
    const code = canonical.charCodeAt(index);
    if (code === 0x3a || code === 0x2f || code === 0x3f || code === 0x23) {
      delimiter = index;
      delimiterCode = code;
      break;
    }
  }
  if (delimiterCode === 0x3a && validSchemePrefix(canonical, delimiter)) {
    return { scheme: canonical.slice(0, delimiter).toLowerCase(), explicit: true };
  }
  return { scheme: '', explicit: false };
}

function parseIpv4(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (part.length === 0 || part.length > 3) return null;
    let octet = 0;
    for (let index = 0; index < part.length; index += 1) {
      const code = part.charCodeAt(index);
      if (!isAsciiDigit(code)) return null;
      octet = octet * 10 + code - 0x30;
    }
    if (octet > 255) return null;
    value = value * 256 + octet;
  }
  return value >>> 0;
}

function ipv4InRange(value, base, bits) {
  const shift = 32 - bits;
  return (value >>> shift) === (base >>> shift);
}

function classifyIpv4(value) {
  if (ipv4InRange(value, 0x00000000, 8)) return { private: true, reason: 'unspecified-ipv4' };
  if (ipv4InRange(value, 0x0a000000, 8)) return { private: true, reason: 'rfc1918-10' };
  if (ipv4InRange(value, 0x64400000, 10)) return { private: true, reason: 'carrier-grade-nat' };
  if (ipv4InRange(value, 0x7f000000, 8)) return { private: true, reason: 'loopback-ipv4' };
  if (ipv4InRange(value, 0xa9fe0000, 16)) return { private: true, reason: value === 0xa9fea9fe ? 'cloud-metadata' : 'link-local-ipv4' };
  if (ipv4InRange(value, 0xac100000, 12)) return { private: true, reason: 'rfc1918-172' };
  if (ipv4InRange(value, 0xc0a80000, 16)) return { private: true, reason: 'rfc1918-192' };
  if (ipv4InRange(value, 0xc0000200, 24)) return { private: true, reason: 'protocol-ipv4' };
  if (ipv4InRange(value, 0xc0000200, 24)) return { private: true, reason: 'reserved-ipv4' };
  if (ipv4InRange(value, 0xc0006400, 24)) return { private: true, reason: 'documentation-ipv4' };
  if (ipv4InRange(value, 0xc6336400, 24)) return { private: true, reason: 'documentation-ipv4' };
  if (ipv4InRange(value, 0xcb007100, 24)) return { private: true, reason: 'documentation-ipv4' };
  if (ipv4InRange(value, 0xc6120000, 15)) return { private: true, reason: 'benchmark-ipv4' };
  if (ipv4InRange(value, 0xe0000000, 4)) return { private: true, reason: 'multicast-ipv4' };
  if (ipv4InRange(value, 0xf0000000, 4)) return { private: true, reason: 'reserved-ipv4' };
  return { private: false, reason: 'public-ipv4' };
}

function parseHexGroup(text) {
  if (text.length < 1 || text.length > 4) return -1;
  let value = 0;
  for (let index = 0; index < text.length; index += 1) {
    const digit = hexValue(text.charCodeAt(index));
    if (digit === -1) return -1;
    value = value * 16 + digit;
  }
  return value;
}

function parseIpv6(host) {
  let value = host;
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
  const zoneIndex = value.indexOf('%');
  if (zoneIndex !== -1) value = value.slice(0, zoneIndex);
  if (value.length === 0) return null;
  const doubleParts = value.split('::');
  if (doubleParts.length > 2) return null;
  const groups = [];
  const parseSide = (side) => {
    if (side === '') return [];
    const pieces = side.split(':');
    const output = [];
    for (let pieceIndex = 0; pieceIndex < pieces.length; pieceIndex += 1) {
      let piece = pieces[pieceIndex];
      if (piece.indexOf('.') !== -1) {
        if (pieceIndex !== pieces.length - 1) return null;
        const ipv4 = parseIpv4(piece);
        if (ipv4 === null) return null;
        output.push((ipv4 >>> 16) & 0xffff, ipv4 & 0xffff);
        continue;
      }
      const parsed = parseHexGroup(piece);
      if (parsed === -1) return null;
      output.push(parsed);
    }
    return output;
  };
  const left = parseSide(doubleParts[0]);
  if (left === null) return null;
  if (doubleParts.length === 1) {
    if (left.length !== 8) return null;
    return left;
  }
  const right = parseSide(doubleParts[1]);
  if (right === null) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  groups.push(...left);
  for (let index = 0; index < missing; index += 1) groups.push(0);
  groups.push(...right);
  return groups.length === 8 ? groups : null;
}

function embeddedIpv4FromGroups(groups, highIndex) {
  return ((groups[highIndex] << 16) | groups[highIndex + 1]) >>> 0;
}

function classifyEmbeddedIpv4(groups, highIndex, prefixReason) {
  const embedded = embeddedIpv4FromGroups(groups, highIndex);
  const ipv4Result = classifyIpv4(embedded);
  return {
    private: ipv4Result.private,
    reason: prefixReason + '-' + ipv4Result.reason
  };
}

function classifyIpv6(groups) {
  let allZero = true;
  for (const group of groups) if (group !== 0) allZero = false;
  if (allZero) return { private: true, reason: 'unspecified-ipv6' };
  let loopback = true;
  for (let index = 0; index < 7; index += 1) if (groups[index] !== 0) loopback = false;
  if (loopback && groups[7] === 1) return { private: true, reason: 'loopback-ipv6' };
  let zeroThroughFour = true;
  for (let index = 0; index < 5; index += 1) if (groups[index] !== 0) zeroThroughFour = false;
  if (zeroThroughFour && groups[5] === 0xffff) return classifyEmbeddedIpv4(groups, 6, 'ipv4-mapped');
  let zeroThroughThree = true;
  for (let index = 0; index < 4; index += 1) if (groups[index] !== 0) zeroThroughThree = false;
  if (zeroThroughThree && groups[4] === 0xffff && groups[5] === 0) {
    return classifyEmbeddedIpv4(groups, 6, 'ipv4-translated');
  }
  let zeroThroughFive = true;
  for (let index = 0; index < 6; index += 1) if (groups[index] !== 0) zeroThroughFive = false;
  if (zeroThroughFive) return classifyEmbeddedIpv4(groups, 6, 'ipv4-compatible');
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0 && groups[3] === 0 &&
      groups[4] === 0 && groups[5] === 0) {
    return classifyEmbeddedIpv4(groups, 6, 'nat64-well-known');
  }
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 1) {
    return { private: true, reason: 'nat64-local-use-ipv6' };
  }
  if (groups[0] === 0x2002) return classifyEmbeddedIpv4(groups, 1, 'six-to-four');
  if (groups[0] === 0x2001 && groups[1] === 0) return { private: true, reason: 'teredo-ipv6' };
  if ((groups[0] & 0xfe00) === 0xfc00) return { private: true, reason: 'unique-local-ipv6' };
  if ((groups[0] & 0xffc0) === 0xfe80) return { private: true, reason: 'link-local-ipv6' };
  if ((groups[0] & 0xffc0) === 0xfec0) return { private: true, reason: 'site-local-ipv6' };
  if ((groups[0] & 0xff00) === 0xff00) return { private: true, reason: 'multicast-ipv6' };
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return { private: true, reason: 'documentation-ipv6' };
  if (groups[0] === 0x2001 && groups[1] <= 0x01ff) return { private: true, reason: 'ietf-protocol-ipv6' };
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) {
    return { private: true, reason: 'discard-ipv6' };
  }
  if ((groups[0] & 0xe000) !== 0x2000) return { private: true, reason: 'reserved-ipv6' };
  return { private: false, reason: 'public-ipv6' };
}

export function classifyHost(host) {
  let normalized = host.toLowerCase();
  if (normalized.endsWith('.')) normalized = normalized.slice(0, -1);
  const ipv4 = parseIpv4(normalized);
  if (ipv4 !== null) {
    const result = classifyIpv4(ipv4);
    return { host: normalized, isIp: true, isPrivate: result.private, reason: result.reason };
  }
  const ipv6 = parseIpv6(normalized);
  if (ipv6 !== null) {
    const result = classifyIpv6(ipv6);
    return { host: normalized, isIp: true, isPrivate: result.private, reason: result.reason };
  }
  return { host: normalized, isIp: false, isPrivate: false, reason: 'domain' };
}

export function hostMatchesAllowlist(host, allowedHosts) {
  if (!host) return false;
  let normalized = host.toLowerCase();
  if (normalized.endsWith('.')) normalized = normalized.slice(0, -1);
  for (const entry of allowedHosts) {
    let pattern = entry.toLowerCase();
    if (pattern.endsWith('.')) pattern = pattern.slice(0, -1);
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(2);
      if (normalized === suffix || normalized.endsWith('.' + suffix)) return true;
    } else if (pattern.startsWith('.')) {
      const suffix = pattern.slice(1);
      if (normalized === suffix || normalized.endsWith('.' + suffix)) return true;
    } else if (normalized === pattern) {
      return true;
    }
  }
  return false;
}

export function inspectDestination(raw) {
  const canonical = canonicalizeForSecurityInspection(raw);
  const schemeInfo = schemeFromCanonicalUrl(canonical);
  const protocolRelative = canonical.startsWith('//');
  const fragment = canonical.startsWith('#');
  return {
    raw,
    canonical,
    scheme: schemeInfo.scheme,
    explicitScheme: schemeInfo.explicit,
    protocolRelative,
    fragment,
    empty: canonical.length === 0
  };
}

function parseHttpLikeUrl(inspection) {
  let value = inspection.canonical;
  if (inspection.protocolRelative) value = 'https:' + value;
  try {
    const parsed = new URL(value);
    return { parsed, invalid: false };
  } catch {
    return { parsed: null, invalid: true };
  }
}

export function classifyDestination(raw, type, policy) {
  const inspection = inspectDestination(raw);
  const result = {
    destination: raw,
    canonical: inspection.canonical,
    scheme: inspection.scheme,
    explicitScheme: inspection.explicitScheme,
    protocolRelative: inspection.protocolRelative,
    fragment: inspection.fragment,
    external: false,
    host: '',
    hostIsIp: false,
    hostIsPrivate: false,
    hostPrivateReason: '',
    validUrl: true,
    blocked: false,
    risk: 'safe',
    findingCode: '',
    reason: ''
  };
  if (inspection.empty || inspection.fragment) return result;
  if (inspection.protocolRelative && !policy.allowedSchemes.includes('https') && !policy.allowedSchemes.includes('http')) {
    result.blocked = true;
    result.risk = 'blocked-scheme';
    result.findingCode = 'MDCAGE_DANGEROUS_LINK_SCHEME';
    result.reason = 'scheme-not-allowed';
    return result;
  }
  if (inspection.explicitScheme) {
    if (!policy.allowedSchemes.includes(inspection.scheme)) {
      result.blocked = true;
      result.risk = 'blocked-scheme';
      result.findingCode = 'MDCAGE_DANGEROUS_LINK_SCHEME';
      result.reason = 'scheme-not-allowed';
      return result;
    }
  }
  const networkScheme = inspection.scheme === 'http' || inspection.scheme === 'https' || inspection.protocolRelative;
  if (!networkScheme) return result;
  const parsedResult = parseHttpLikeUrl(inspection);
  if (parsedResult.invalid || !parsedResult.parsed.hostname) {
    result.validUrl = false;
    if (type === 'image') {
      result.blocked = true;
      result.risk = 'invalid-url';
      result.findingCode = 'MDCAGE_INVALID_IMAGE_URL';
      result.reason = 'invalid-image-url';
    }
    return result;
  }
  const host = parsedResult.parsed.hostname.toLowerCase();
  const hostInfo = classifyHost(host);
  result.external = true;
  result.host = hostInfo.host;
  result.hostIsIp = hostInfo.isIp;
  result.hostIsPrivate = hostInfo.isPrivate;
  result.hostPrivateReason = hostInfo.reason;
  if (type !== 'image') return result;
  if (hostInfo.isPrivate) {
    result.blocked = true;
    result.risk = 'blocked-private-host';
    result.findingCode = 'MDCAGE_PRIVATE_IMAGE_HOST';
    result.reason = hostInfo.reason;
    return result;
  }
  if (!policy.allowExternalImages) {
    result.blocked = true;
    result.risk = 'blocked-external-image';
    result.findingCode = 'MDCAGE_EXTERNAL_IMAGE';
    result.reason = 'external-image-disabled';
    return result;
  }
  if (policy.allowedImageHosts.length > 0 && !hostMatchesAllowlist(hostInfo.host, policy.allowedImageHosts)) {
    result.blocked = true;
    result.risk = 'blocked-host';
    result.findingCode = 'MDCAGE_IMAGE_HOST_NOT_ALLOWED';
    result.reason = 'host-not-allowed';
  }
  return result;
}
