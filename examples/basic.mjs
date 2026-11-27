import { auditMarkdown, sanitizeMarkdown } from '../src/index.mjs';

const input = [
  '# Example',
  '',
  '[safe](https://example.com)',
  '[bad](javascript:alert(1))',
  '<script>alert(1)</script>'
].join('\n');

const report = auditMarkdown(input);
console.log('safe:', report.safe);
console.log('findings:', report.findings.map((finding) => finding.code));

const result = sanitizeMarkdown(input);
console.log(result.markdown);
