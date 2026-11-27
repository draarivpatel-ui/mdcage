# Contributing

## Development requirements

- Node.js 18 or newer
- no npm dependencies
- `npm test` must pass
- `node scripts/build-cjs.mjs --check` must pass
- `npm pack --dry-run` must not include tests or scratch files

## Security invariant

Every scanner path must remain linear in input size. Do not introduce recursive parsing, unbounded backtracking, or regular expressions with nested quantifiers. Any new Markdown construct must preserve sanitizer idempotence.

## Tests

Add adversarial and benign tests for every behavior change. Tests should cover both ESM and CommonJS exports when public API behavior changes. CLI changes need exit-code coverage.

## Style

Use ASCII punctuation in prose and code comments. Keep dependencies empty. Use explicit state machines and bounded loops rather than parser-heavy cleverness.
