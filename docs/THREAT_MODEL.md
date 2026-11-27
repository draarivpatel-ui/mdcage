# Threat model

mdcage assumes the attacker controls Markdown input but does not control the host application configuration. The input may be rendered as HTML, stored and shown to another user, or concatenated into an AI-agent prompt.

## In scope

- stored or reflected cross-site scripting through Markdown links and raw HTML
- scheme obfuscation with entities, escapes, whitespace, percent encoding, and mixed case
- tracking pixels and server-side request forgery through Markdown image URLs
- hidden instructions in comments, invisible Unicode, reference definitions, and parser differentials
- resource amplification through large inputs, many links, deep nesting, or report generation
- sanitizer non-idempotence that makes a second pass reinterpret the output

## Out of scope

- semantic detection of every natural-language prompt injection
- DNS resolution and DNS rebinding
- complete CommonMark rendering compatibility
- sanitizing output of a renderer that executes plugins or raw HTML after mdcage
- browser DOM sanitization after rendering

## Fail-closed behavior

When output would exceed `maxOutputBytes`, mdcage returns an empty document rather than a truncated fragment that a later pass could reinterpret. If a transformed document is not stable under a verification pass, mdcage also returns an empty document and reports `MDCAGE_UNSTABLE_TRANSFORMATION`. Inputs over `maxBytes` or `maxLines` are truncated before parsing, and every truncation is reported. When the findings cap is reached, the final report slot is an `MDCAGE_MAX_FINDINGS` sentinel.
