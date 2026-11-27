# mdcage

Zero-dependency Markdown security sanitizer, auditor, link extractor, and invisible prompt-injection defense library for Node.js.

mdcage is designed for applications that accept Markdown from untrusted users, browser-rendered documentation systems, and AI-agent pipelines that pass Markdown or repository text into a model. It uses a bounded state-machine scanner rather than a regex parser stack.

## Security properties

- Blocks `javascript:`, `vbscript:`, `data:`, `file:`, `blob:`, and every other scheme outside the configured allowlist.
- Decodes HTML entities, backslash escapes, percent encoding, whitespace padding, and control obfuscation before scheme inspection.
- Parses inline links, images, angle-bracket destinations, reference links, collapsed references, shortcut references, and autolinks.
- Preserves valid fenced code blocks and inline code spans while treating unclosed or parser-differential fences as unsafe.
- Removes raw HTML tags, markup declarations, processing instructions, and HTML comments outside code by default.
- Blocks external Markdown images by default in the strict and agent presets.
- Always blocks literal loopback, private, link-local, metadata, multicast, reserved, and transition-mechanism IP image targets, including IPv4-mapped, IPv4-compatible, IPv4-translated, NAT64, 6to4, and Teredo IPv6 forms.
- Removes Unicode Tags characters, Unicode format controls, zero-width characters, bidi overrides and isolates, mid-document byte order marks, selected C0 and C1 controls, and unpaired UTF-16 surrogates.
- Removes reference-comment tricks such as `[//]: # (hidden instruction)` and strips unused reference definitions that are invisible in rendered Markdown.
- Enforces input, output, line, link, reference-definition, nesting, and findings bounds. Suppressed findings are signaled by an `MDCAGE_MAX_FINDINGS` sentinel.
- Sanitization is idempotent: sanitizing the result again returns the same Markdown. If overlap removal would require a second mutation pass, mdcage fails closed to an empty document and reports `MDCAGE_UNSTABLE_TRANSFORMATION`.
- No runtime or development npm dependencies.

## Install

```sh
npm install mdcage
```

## Quick start

```js
import { sanitizeMarkdown, auditMarkdown } from 'mdcage';

const result = sanitizeMarkdown(userMarkdown, { preset: 'agent' });
if (!result.changed) {
  render(result.markdown);
} else {
  console.log(result.findings);
  render(result.markdown);
}

const report = auditMarkdown(userMarkdown, { preset: 'agent' });
if (!report.safe) {
  console.warn(report.findings[0]);
}
```

CommonJS is supported:

```js
const { sanitizeMarkdown } = require('mdcage');
```

## API

### sanitizeMarkdown(input, options)

Returns a frozen object:

```js
{
  markdown: string,
  changed: boolean,
  findings: MarkdownFinding[],
  links: MarkdownLink[],
  stats: MarkdownStats
}
```

`markdown` is safe to pass to a Markdown renderer that does not itself execute raw HTML. mdcage does not render Markdown and does not claim to sanitize a renderer's nonstandard extensions.

### auditMarkdown(input, options)

Returns a frozen object:

```js
{
  safe: boolean,
  findings: MarkdownFinding[],
  links: MarkdownLink[],
  stats: MarkdownStats
}
```

`safe` is true only when no findings were produced.

### extractLinks(input, options)

Returns a frozen array of link and image records. Each record includes the link type, visible text, destination, scheme, host, external flag, private-host flag, reference and autolink markers, risk classification, action, position, line, and column.

### isSafeMarkdown(input, options)

Boolean convenience wrapper around `auditMarkdown`.

### createMarkdownPolicy(options)

Returns a deeply frozen policy object. A policy can be reused across calls:

```js
const policy = createMarkdownPolicy({
  preset: 'agent',
  allowedImageHosts: ['cdn.example.com']
});

const clean = sanitizeMarkdown(input, policy);
```

## Options and presets

Default policy values:

```js
{
  allowHtml: false,
  allowExternalImages: false,
  allowedImageHosts: [],
  allowedSchemes: ['https', 'http', 'mailto'],
  stripHtmlComments: true,
  stripUnusedReferenceDefinitions: true,
  maxBytes: 1048576,
  maxOutputBytes: 1048576,
  maxLines: 20000,
  maxLinks: 5000,
  maxReferenceDefs: 1000,
  maxNestingDepth: 32,
  maxFindings: 1024
}
```

Presets:

- `strict`: the default rendering-security posture with external images disabled.
- `agent`: narrower agent-pipeline posture. It allows only `https:` and `mailto:` links and uses tighter resource bounds.
- `docs`: documentation-oriented posture. External images are allowed, but private and metadata IP targets remain blocked. Use `allowedImageHosts` for a tighter deployment.

`allowedImageHosts` entries are exact lowercase hostnames. A leading `*.` or `.` also matches subdomains, for example `*.example.com`.

## CLI

```sh
mdcage audit README.md
mdcage audit README.md --json --preset agent
mdcage sanitize input.md --out clean.md
cat input.md | mdcage sanitize - > clean.md
mdcage extract-links README.md --json
```

Exit codes:

- `0`: input is safe after inspection or sanitization produced no findings.
- `1`: one or more security findings were produced.
- `2`: usage, input, UTF-8, or runtime error.

The CLI reads UTF-8 files or standard input. Standard input is retained only up to the configured input byte cap plus a small UTF-8 boundary allowance. It does not execute Markdown and never follows URLs.

## Scope and non-goals

mdcage is a security pre-processor for Markdown source. It is not a complete CommonMark renderer, HTML sanitizer, DNS resolver, or semantic natural-language prompt-injection classifier. It does not fetch remote images, execute JavaScript, or resolve hostnames. DNS-rebinding protection requires network-layer controls in addition to literal IP filtering.

Raw HTML is unsafe in a general Markdown renderer. Keep `allowHtml` false for untrusted input. When `allowHtml` is true, mdcage still removes active or navigation-capable tags, event-handler attributes, and dangerous URL attributes, but this mode should only be used with a separate HTML sanitizer.

## Performance

The scanner is a bounded state machine. It does not use user-controlled regular expressions or recursive descent over nested inline constructs. Backtick runs, brackets, HTML angle brackets, fences, references, and link destinations are indexed or scanned with linear cursor movement and a global scan budget. Tests include adversarial 100k-character inputs.

## License

MIT
