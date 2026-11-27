import { MDCAGE_VERSION, MDCAGE_ERROR_CODES, MDCAGE_FINDING_CODES, CODE, SEVERITY, MARKDOWN_POLICY_PRESETS } from './constants.mjs';
import { MdCageError } from './errors.mjs';
import { createMarkdownPolicy } from './policy.mjs';
import { sanitizeMarkdown, auditMarkdown, extractLinks, isSafeMarkdown, validateMarkdown, assertSafeMarkdown } from './api.mjs';

export {
  MDCAGE_VERSION,
  MDCAGE_ERROR_CODES,
  MDCAGE_FINDING_CODES,
  CODE,
  SEVERITY,
  MARKDOWN_POLICY_PRESETS,
  MdCageError,
  createMarkdownPolicy,
  sanitizeMarkdown,
  auditMarkdown,
  extractLinks,
  isSafeMarkdown,
  validateMarkdown,
  assertSafeMarkdown
};

const mdcage = Object.freeze({
  MDCAGE_VERSION,
  MDCAGE_ERROR_CODES,
  MDCAGE_FINDING_CODES,
  CODE,
  SEVERITY,
  MARKDOWN_POLICY_PRESETS,
  MdCageError,
  createMarkdownPolicy,
  sanitizeMarkdown,
  auditMarkdown,
  extractLinks,
  isSafeMarkdown,
  validateMarkdown,
  assertSafeMarkdown
});

export default mdcage;
