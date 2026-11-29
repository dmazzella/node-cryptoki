---
title: Examples
---

# Examples

Runnable TypeScript examples built on `@node-ctypes/cryptoki`. Build the package first (`npm run build`), then execute with Node.js 24+:

| Example                    | Requirements             | What it demonstrates                                                                                                                       |
| -------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| [bit4xpki.ts](bit4xpki.ts) | Windows + `BIT4XPKI_PIN` | Full end-to-end hardware smart card walkthrough (slot/token info, login, persistent objects, RSA key pair generation, signing and cleanup) |

> **Warning:** `bit4xpki.ts` creates and destroys persistent objects and an RSA key pair on the token — run it **only** against an authorized test card. Interrupted cleanup can leave objects behind.

For complete API walkthroughs, see [Guides](../guides/README.md).
