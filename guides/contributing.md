---
title: Building, testing and internals
---

# Building, testing and internals

## Scripts

```sh
npm run build                    # compile TypeScript to dist/
npm run typecheck                # strict typecheck of src/
npm run test:types               # declaration and consumer API type tests
npm run test:unit                # unit tests (no PKCS #11 provider required)
npm test                         # build + type tests + full SoftHSM2 test suite
npm run test:mirrored            # full suite under NODE_CTYPES_NO_EXTERNAL_BUFFERS=1 (Electron / mirror mode)
npm run test:integration         # SoftHSM2 token & process integration tests
npm run test:integration:mirrored # integration tests under mirror mode
npm run test:provider            # run suite against an external PKCS11_MODULE provider
npm run docs                     # generate TypeDoc HTML documentation in docs/
npm run docs:serve               # generate docs and serve locally
npm pack --dry-run               # inspect npm package contents
```

The default test suites run against isolated temporary SoftHSM2 stores (bundled for Windows x64 and macOS ARM64; uses system SoftHSM2 on Linux) — never touching hardware tokens.

## Electron and mirrored buffers

In Electron's V8 memory cage (`EXTERNAL_BUFFERS === false`), `node-ctypes` synchronizes native memory through mirrored buffers. Run `npm run test:mirrored` to verify the full suite (all unit, SoftHSM2 token and process tests) with `NODE_CTYPES_NO_EXTERNAL_BUFFERS=1`.

## Internal architecture

Detailed lifecycle diagrams, ABI discovery rules and error invariants (in Italian) are documented in [FLOWS.md](../FLOWS.md).

## CI and documentation

- The [CI workflow](../.github/workflows/ci.yml) runs build, type checks, unit tests and SoftHSM2 integration suites across platforms.
- The [Docs workflow](../.github/workflows/docs.yml) builds the TypeDoc site (`npm run docs`) and deploys it to GitHub Pages on release tags (`v*`) or manual dispatch.
