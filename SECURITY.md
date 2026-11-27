# Security policy

## Supported versions

Security fixes are applied to the latest published minor version.

| Version | Supported |
| --- | --- |
| 1.x | yes |

## Reporting a vulnerability

Do not open a public issue for a vulnerability report. Use GitHub private vulnerability reporting for the repository when available. If private reporting is unavailable, open a minimal public issue asking for a private contact path and do not include a proof of concept.

Include:

- affected version and Node.js version
- input shape and relevant policy options
- expected and actual output
- whether the issue bypasses scheme filtering, HTML removal, image SSRF controls, hidden-text removal, resource bounds, or idempotence

## Threat model boundary

mdcage sanitizes Markdown source before rendering or model ingestion. It does not control what a nonstandard Markdown renderer does with raw HTML, custom directives, plugins, or automatic bare-link detection. Applications should configure renderers conservatively and test the combined pipeline.

DNS names can resolve to private addresses even when no literal private IP appears in Markdown. Network egress controls are still required for server-side image fetching or crawler pipelines.
