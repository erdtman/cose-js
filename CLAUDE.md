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

## Releasing

Published from CI by `.github/workflows/publish.yml` using npm trusted
publishing (OIDC); there is no `NPM_TOKEN`. Publishing a GitHub release
triggers it. The workflow refuses a tag that disagrees with `package.json`,
runs the tests, and *stages* the publish rather than making it public. A
maintainer then approves the staged version on npmjs.com (account settings ->
Staged Packages) or with `npm stage approve <stage-id>`, which needs
interactive 2FA and deliberately cannot be done with the OIDC token. The stage
id is printed in the workflow log.

Note that `npm stage` needs npm 11.15.0+, so a machine on npm 10.x can only
approve through the website.

## Code style

- [semistandard](https://github.com/standard/semistandard) style — standard with
  semicolons — followed by hand; the linter itself is no longer a dependency.
  Two-space indent, single quotes, semicolons, a space before function
  parentheses.
- Use `async/await` over raw promises.
