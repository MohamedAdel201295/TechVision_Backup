# tvcrypto — TechVision native crypto core

Plain N-API addon (C++ + OpenSSL EVP, **no npm dependencies**).
It holds the sensitive crypto that used to live in readable JS:

| moved here | was in |
|---|---|
| scrypt key derivation (N=32768 new / 16384 legacy) | `vault.js` `deriveKey`, `tvb.js` `deriveTvbKey` |
| AES-256-GCM vault envelope `iv \|\| ct \|\| tag` | `vault.js` `encryptWithKey` / `decryptWithKey` |
| AES-256-GCM one-shot + streaming cipher/decipher | `tvb.js` per-entry encrypt/decrypt |
| HMAC-SHA256 `.tvb` index auth + index encryption | `tvb.js` `indexTag`, `encryptIndexBlob`, `decryptIndexBlob` |

The domain labels (`tvb-index-auth-v3`, `tvb-index-auth-v2`,
`tvb-index-enc-v3`) and the check plaintext live inside the C++;
`vault.js` / `tvb.js` are thin callers now. There is deliberately
**no JS fallback**: if the addon cannot load, vault/tvb throw
("reinstall the app") instead of doing crypto in readable JS.

Still in JS on purpose (not sensitive): `crypto.randomBytes`
(salt/IV generation), `crypto.createHash('sha256')` (content
integrity), `crypto.timingSafeEqual` (tag comparison).

## Byte-identity

All outputs are byte-identical to the old Node-crypto code for the
same key/IV/plaintext (same OpenSSL EVP underneath), so existing
vaults and `.tvb` files (v3, v2, N=16384) keep working. Proven by:

- `node test-native-vectors.js` — 11 checks vs Node crypto
  (scrypt both Ns, AES-GCM one-shot ×200, HMAC ×100, vault
  envelope interop, index tag/blob interop, streaming cipher/
  decipher incl. 1-byte chunks and empty input).
- `node src/test/test-native-integration.js` (from the repo root) —
  16 checks: vault setup/unlock/change-password/legacy-N
  migration, old↔new writer/reader cross-compat, legacy
  fixtures, fail-closed without the addon.
- The existing `.tvb` harness (`test-tvb.js`, 41 checks) passes
  unchanged against the native-backed `tvb.js`.

## Build

```sh
npm run rebuild:native   # electron-rebuild vs installed Electron
```

`scripts/rebuild-native.js` reads the Electron version from
`node_modules/electron` and rebuilds this addon for it. It also
runs as `postinstall` (fresh clones Just Work) and as the first
half of `prebuild`. The `.node` is N-API, so one build loads in
plain Node and in Electron; shipping still rebuilds per Electron
version (32.3.3 on the Linux rig, 45.5.0 per `package.json`).

Linux links the system OpenSSL explicitly (`-lcrypto` in
`binding.gyp`): the `.node`'s `DT_NEEDED libcrypto.so.3` is
searched before the host's global scope, so EVP calls bind to
system OpenSSL 3.0 even when the host (Electron/BoringSSL)
exports its own `EVP_*` symbols.

Windows links a STATIC libcrypto instead: `electron.lib`
exports NO OpenSSL symbols (GitHub Actions run #41: LNK2001
for all 15 EVP/HMAC/RAND symbols), so `binding.gyp` links
`<(openssl_root)/lib/libcrypto.lib`, where `openssl_root` is
the `TV_OPENSSL_ROOT` env var — a directory containing
`lib/libcrypto.lib` and `include/openssl/evp.h` (the headers
are installed by the CI "Install OpenSSL headers" step).
Static means no OpenSSL DLL is shipped; the crypto code lives
inside the `.node`. If `TV_OPENSSL_ROOT` is unset on Windows
the build fails with a clear error naming the variable.
Verify on the Windows runner: build, then run the vector test
under `ELECTRON_RUN_AS_NODE=1 electron test-native-vectors.js`.

**Pure-C++ fallback:** a pure-C++ (no OpenSSL) version of the
addon was built in Dec 2026 and abandoned — it is ~20–25x
slower on encrypted backups (160 MB in ~41–49 s vs ~2 s with
OpenSSL) — and exists ONLY in staging
`~/workspace/.tvwork-planb-v2/`; it was never pushed to the
repo. Do NOT fall back to JS scrypt.

## Shipping

- `scripts/prepare-protected-build.js` FAILS the build if
  `build/Release/tvcrypto.node` is missing, and ships ONLY the
  `.node` — `binding.cc`, `binding.gyp`, tests and compiler
  intermediates are pruned from `build-protected/`.
- `package.json` `build.asarUnpack: ["**/*.node"]` — a `.node`
  cannot load from inside an asar; Electron redirects the
  require to `app.asar.unpacked` automatically.
- `vault.js` / `tvb.js` are STILL bytenode-compiled (thin
  loaders, but the `.node` path and call sites stay out of
  readable JS).
- Add to `.gitignore`: `src/native/tvcrypto/build/` (and
  `build-protected/` if not already there). Never commit the
  built `.node`: CI rebuilds it on the Windows runner.

## Security rules for `binding.cc`

- Never log anything. No secrets, plaintext or keys in any output.
- Key material copied into native structs is `OPENSSL_cleanse`d
  on free; temp password copies are cleansed after `scrypt`.
- Auth failures throw with code `TVB_AUTH_FAILED`, same message
  as a wrong password — the two are indistinguishable by design.
