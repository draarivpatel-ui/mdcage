import { extractLinks } from '../src/index.mjs';

const markdown = [
  '[site](https://example.com)',
  '![remote](https://images.example.net/a.png)',
  '[docs][ref]',
  '',
  '[ref]: ../docs/index.md'
].join('\n');

for (const link of extractLinks(markdown, { preset: 'docs' })) {
  console.log(link.type, link.scheme || 'relative', link.destination, link.risk);
}
