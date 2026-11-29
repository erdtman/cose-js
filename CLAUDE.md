# CLAUDE.md

## Project overview

cose-js is a JavaScript implementation of CBOR Object Signing and Encryption (COSE), [RFC 9052](https://datatracker.ietf.org/doc/html/rfc9052).

## Setup

The test suite depends on a git submodule at `test/Examples` (from https://github.com/cose-wg/Examples). You must initialize it before running tests:

```sh
git submodule update --init
```

## Common commands

- **Test:** `npm test`
- **Coverage:** `npm run coverage`

Both run on Node's built-in `node:test` runner. The only dev dependency is
`jwk-to-pem`, which `test/rsa-pkcs-examples.js` uses.

## Code style

- [semistandard](https://github.com/standard/semistandard) style — standard with
  semicolons — followed by hand; the linter itself is no longer a dependency.
  Two-space indent, single quotes, semicolons, a space before function
  parentheses.
- Use `async/await` over raw promises.
