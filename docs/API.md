# API reference

The TypeScript declarations in `types/index.d.ts` are the canonical type reference.

## Returned findings

A finding has this shape:

```js
{
  code: 'MDCAGE_DANGEROUS_LINK_SCHEME',
  severity: 'critical',
  message: 'link uses a URL scheme that is not allowed',
  position: 0,
  line: 1,
  column: 1
}
```

Additional fields may be present, such as `scheme`, `host`, `limit`, `actual`, `depth`, or `codePoint`.

## Link records

`extractLinks` and the `links` arrays returned by other APIs classify each link as one of:

- `safe`
- `blocked-scheme`
- `blocked-external-image`
- `blocked-private-host`
- `blocked-host`
- `blocked-resource-limit`
- `invalid-url`

`action` is `neutralized` when sanitization removes the Markdown link or image construct.

## Errors

Non-string input and invalid options throw `MdCageError`. Security findings in string input are reported rather than thrown.

## Stability and report caps

`MDCAGE_UNSTABLE_TRANSFORMATION` means overlap removal would have required another mutation pass. Sanitized output is empty in that case. `MDCAGE_MAX_FINDINGS` is reserved as the final finding when additional findings were suppressed.
