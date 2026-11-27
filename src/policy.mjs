import { DEFAULT_MARKDOWN_POLICY, MARKDOWN_POLICY_KEYS, MARKDOWN_POLICY_PRESETS } from './constants.mjs';
import { mdcageInvalidOptions } from './errors.mjs';
import { isAsciiAlphanumeric } from './text-utils.mjs';

const OPTION_KEY_SET = new Set(MARKDOWN_POLICY_KEYS);
const BOOLEAN_OPTIONS = new Set([
  'allowHtml',
  'allowExternalImages',
  'stripHtmlComments',
  'stripUnusedReferenceDefinitions'
]);
const ARRAY_OPTIONS = new Set(['allowedImageHosts', 'allowedSchemes']);

function minimumForIntegerOption(key) {
  if (key === 'maxBytes' || key === 'maxOutputBytes' || key === 'maxLines' || key === 'maxLinks' ||
      key === 'maxReferenceDefs' || key === 'maxNestingDepth' || key === 'maxFindings') return 1;
  return 0;
}

function validateSchemeName(value) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 32) return false;
  const first = value.charCodeAt(0);
  if (!((first >= 0x61 && first <= 0x7a) || (first >= 0x41 && first <= 0x5a))) return false;
  for (let index = 1; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (!isAsciiAlphanumeric(code) && code !== 0x2b && code !== 0x2d && code !== 0x2e) return false;
  }
  return true;
}

function validateHostPattern(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 253) return false;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x20 || code === 0x2f || code === 0x5c || code === 0x3a || code === 0x40 || code === 0x23 || code === 0x3f) return false;
  }
  return true;
}

function normalizeStringArray(value, key, validator) {
  if (!Array.isArray(value)) mdcageInvalidOptions(key + ' must be an array of strings', key);
  if (value.length > 256) mdcageInvalidOptions(key + ' must not contain more than 256 entries', key);
  const output = [];
  const seen = new Set();
  for (const item of value) {
    if (!validator(item)) mdcageInvalidOptions(key + ' contains an invalid entry', key);
    const normalized = item.toLowerCase();
    if (!seen.has(normalized)) {
      seen.add(normalized);
      output.push(normalized);
    }
  }
  return Object.freeze(output);
}

function baseForOptions(input) {
  if (typeof input === 'string') {
    const preset = MARKDOWN_POLICY_PRESETS[input];
    if (!preset) mdcageInvalidOptions('unknown markdown policy preset', 'preset');
    return preset;
  }
  if (input && typeof input === 'object' && typeof input.preset === 'string') {
    const preset = MARKDOWN_POLICY_PRESETS[input.preset];
    if (!preset) mdcageInvalidOptions('unknown markdown policy preset', 'preset');
    return preset;
  }
  return DEFAULT_MARKDOWN_POLICY;
}

export function normalizeMarkdownPolicyOptions(input) {
  if (input === undefined || input === null) input = {};
  if (typeof input === 'string') input = { preset: input };
  if (typeof input !== 'object' || Array.isArray(input)) {
    mdcageInvalidOptions('options must be a plain object or a preset name');
  }
  const base = baseForOptions(input);
  const output = { ...base };
  for (const key of Object.keys(input)) {
    if (!OPTION_KEY_SET.has(key)) mdcageInvalidOptions('unknown mdcage option', key);
    if (input[key] !== undefined) output[key] = input[key];
  }
  if (typeof output.preset !== 'string') mdcageInvalidOptions('preset must be a string', 'preset');
  if (output.preset !== 'custom' && !MARKDOWN_POLICY_PRESETS[output.preset]) {
    mdcageInvalidOptions('unknown markdown policy preset', 'preset');
  }
  for (const key of MARKDOWN_POLICY_KEYS) {
    if (key === 'preset') continue;
    const value = output[key];
    if (BOOLEAN_OPTIONS.has(key)) {
      if (typeof value !== 'boolean') mdcageInvalidOptions(key + ' must be a boolean', key);
      continue;
    }
    if (ARRAY_OPTIONS.has(key)) continue;
    const minimum = minimumForIntegerOption(key);
    if (!Number.isSafeInteger(value) || value < minimum || value > 4294967295) {
      mdcageInvalidOptions(key + ' must be a safe integer within the supported range', key);
    }
  }
  output.allowedImageHosts = normalizeStringArray(output.allowedImageHosts, 'allowedImageHosts', validateHostPattern);
  output.allowedSchemes = normalizeStringArray(output.allowedSchemes, 'allowedSchemes', validateSchemeName);
  return output;
}

export function mergeMarkdownPolicyOptions(base, overrides) {
  if (overrides === undefined || overrides === null) return normalizeMarkdownPolicyOptions(base);
  if (typeof overrides === 'string') return normalizeMarkdownPolicyOptions(overrides);
  if (typeof overrides !== 'object' || Array.isArray(overrides)) {
    mdcageInvalidOptions('options must be a plain object or a preset name');
  }
  return normalizeMarkdownPolicyOptions({ ...normalizeMarkdownPolicyOptions(base), ...overrides });
}

export function createMarkdownPolicy(options) {
  const normalized = normalizeMarkdownPolicyOptions(options);
  return Object.freeze({ ...normalized });
}
