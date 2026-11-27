import { analyzeMarkdown } from './analyzer.mjs';
import { MdCageError } from './errors.mjs';
import { normalizeMarkdownPolicyOptions } from './policy.mjs';

function freezeArrayOfObjects(items) {
  for (const item of items) Object.freeze(item);
  return Object.freeze(items.slice());
}

function freezeStats(stats) {
  return Object.freeze({ ...stats });
}

function evaluateMarkdown(input, options) {
  const policy = normalizeMarkdownPolicyOptions(options);
  return analyzeMarkdown(input, policy);
}

function freezeSanitizeResult(result) {
  return Object.freeze({
    markdown: result.markdown,
    changed: result.changed,
    findings: freezeArrayOfObjects(result.findings),
    links: freezeArrayOfObjects(result.links),
    stats: freezeStats(result.stats)
  });
}

function freezeAuditReport(result) {
  return Object.freeze({
    safe: result.findings.length === 0,
    findings: freezeArrayOfObjects(result.findings),
    links: freezeArrayOfObjects(result.links),
    stats: freezeStats(result.stats)
  });
}

export function sanitizeMarkdown(input, options) {
  return freezeSanitizeResult(evaluateMarkdown(input, options));
}

export function auditMarkdown(input, options) {
  return freezeAuditReport(evaluateMarkdown(input, options));
}

export function extractLinks(input, options) {
  const result = evaluateMarkdown(input, options);
  return freezeArrayOfObjects(result.links);
}

export function isSafeMarkdown(input, options) {
  return auditMarkdown(input, options).safe;
}

export function validateMarkdown(input, options) {
  return isSafeMarkdown(input, options);
}

export function assertSafeMarkdown(input, options) {
  const report = auditMarkdown(input, options);
  if (report.safe) return report;
  const first = report.findings[0];
  const details = {};
  for (const key of Object.keys(first)) {
    if (key !== 'code' && key !== 'message' && key !== 'severity') details[key] = first[key];
  }
  const error = new MdCageError(first.code, first.message, details);
  error.findings = report.findings;
  error.stats = report.stats;
  throw error;
}
