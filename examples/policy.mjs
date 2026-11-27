import { createMarkdownPolicy, sanitizeMarkdown } from '../src/index.mjs';

const policy = createMarkdownPolicy({
  preset: 'docs',
  allowedImageHosts: ['cdn.example.com']
});

const result = sanitizeMarkdown('![logo](https://cdn.example.com/logo.png)', policy);
console.log(result.markdown);
console.log('changed:', result.changed);
