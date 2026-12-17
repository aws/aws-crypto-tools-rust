# Vendored Mermaid

The dashboard generator inlines this file into the generated HTML so the page renders
diagrams offline. Do not edit `mermaid.min.js` by hand.

| Field | Value |
|---|---|
| Package | mermaid |
| Version | 12.3.0 |
| Source URL | https://registry.npmjs.org/mermaid/-/mermaid-12.3.0.tgz (official npm release tarball) |
| Tarball sha256 | `be0684e8d20bfc874df12c0f04927a5c482f57f2200eec54cca52a4583fd4040` |
| npm `dist.integrity` | `sha512-4113TdXeLAsMruJ79OpFL5O8+LTFXhQqZ260rF3tgUmiNAtRm4Uume04I+65PRN6yZ69J4f8rVYWW8zRk65UYw==` |
| File taken | `package/dist/mermaid.min.js` (IIFE build, defines the global `mermaid`) |
| File sha256 | `336df803d87a38b70a01e736e666c8f7601d2ce42f5e47c8fafe5d721074b9a3` |
| File size | 5537838 bytes |
| Licence | MIT (`package/LICENSE`, copied here as `LICENSE`, Copyright (c) 2014 - 2022 Knut Sveidqvist) |
| Date fetched | 2026-11-24 |

## Refresh procedure

1. Pick the new version `X.Y.Z` and read its tarball URL and `dist.integrity` from
   `https://registry.npmjs.org/mermaid/X.Y.Z`.
2. Download the tarball to a temporary directory (not into the repo):
   `curl -fsSL -o /tmp/mermaid.tgz https://registry.npmjs.org/mermaid/-/mermaid-X.Y.Z.tgz`.
3. Check it before extracting: compare `shasum -a 256 /tmp/mermaid.tgz` with a checksum you
   recorded from a trusted fetch, and check that
   `openssl dgst -sha512 -binary /tmp/mermaid.tgz | base64` equals the `sha512-` part of
   `dist.integrity`. Stop if either differs.
4. Extract `package/dist/mermaid.min.js` and `package/LICENSE` and copy them here.
5. Confirm the file is an IIFE that defines a global `mermaid`, contains no dynamic `import(`
   and no `</script`.
6. Update every row of the table above, regenerate the dashboard, open it in a browser and
   check that the diagrams render.
