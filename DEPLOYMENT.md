# VaultGuard — Vercel Deployment

## Architecture (static-only, zero-knowledge)

```
Browser (trusted)
  ├── React UI                — renders vault
  ├── hash-wasm (Argon2id)    — 64 MiB, t=3, p=1, 16B salt → 32B key  (WebAssembly)
  ├── WebCrypto AES-256-GCM   — 12B random nonce, 128-bit tag, per-save unique IV
  ├── IndexedDB `vaultguard`  — EncryptedVault {version, kdf{saltB64,m,t,p}, vault{ivB64,ctB64}, createdAt, updatedAt}
  ├── Auto-lock / Manual lock — clears decrypted vault + masterPassword from React state + clipboard
  ├── CSPRNG generator        — crypto.getRandomValues only
  └── TOTP (RFC6238)          — HMAC-SHA1 locally, secret stays encrypted

Vercel (untrusted static host)
  └── serves dist/index.html + dist/assets/* only — never sees master password, derived key, or plaintext vault
```

**NO** `fetch` / `XMLHttpRequest` / `WebSocket` / `sendBeacon` / analytics / telemetry in `src/*`.
`grep -r fetch src` → 0. `grep -r "XMLHttpRequest|WebSocket|sendBeacon" src` → 0.

## Required Vercel Settings

| Setting | Value |
|---------|-------|
| Framework Preset | `Vite` |
| Build Command | `npm run build` (`tsc -b && vite build`) |
| Output Directory | `dist` |
| Install Command | `npm install` |
| Node Version | `20.x` or `22.x` (auto) |
| Environment Variables | **None required** — no `VITE_*` secrets. Do not add master password, API keys, or encryption keys. |

`vercel.json` already configures this plus SPA rewrite (`/(.*) → /index.html`).

## Deploy

```bash
# 1. From repo root:
npm audit      # 0 vulnerabilities
npm test       # 16/16
npm run build  # dist/ with strict CSP meta

# 2. Vercel Dashboard:
# Import Git repo → Framework: Vite → Build command: npm run build → Output: dist → Deploy

# Or CLI:
npm i -g vercel
vercel --prod
```

Vercel auto-provisions HTTPS (HSTS header in `vercel.json` enforces it). No HTTP-only mode needed.

## Why No Master Password on Vercel

- `src/crypto/kdf.ts` → `deriveKeyArgon2id` runs in browser WASM, salt is `crypto.getRandomValues(16)`.
- `src/crypto/aes.ts` → `aesGcmEncrypt/Decrypt` via `crypto.subtle` (non-extractable `CryptoKey`).
- `src/vault/vaultCrypto.ts` → `JSON.stringify(VaultData)` is encrypted *before* `saveEncryptedVault`.
- `src/storage/idb.ts` → persists only `EncryptedVault` (ciphertext). `toStore` explicitly copies `{kdf.saltB64, vault.ivB64, vault.ctB64}` — no plaintext fields.
- `src/App.tsx` → `masterPassword` is React state `useState('')`, cleared on `handleLock` (`setMasterPassword('')`, `setData(null)`), on auto-lock (5 min default, `vg_autolock`), and on refresh the app reads only `loadEncryptedVault()` (ciphertext).
- No `fetch` transmits `masterPassword`, `kdf`, `ctB64`, or decrypted `entries`. `src/security/logger.ts` redacts `password, masterPassword, totpSecret, Notes, ctB64, ivB64, saltB64, key`.

**Data that *is* stored locally:**
- `IndexedDB vaultguard/meta/vault` → `{version:1, kdf:{saltB64,m,t,p}, vault:{ivB64,ctB64}, createdAt, updatedAt}` (ciphertext + non-secret KDF params)
- `localStorage vg_autolock` / `vg_clipclear` → numbers (non-secret timeouts)
- Nothing in `localStorage`/`sessionStorage`/`URL`/`history` contains passwords/secrets.

## Security Headers (production)

`vercel.json` sets for `/(.*)`:

```
Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
```

- `wasm-unsafe-eval` (not `unsafe-eval`) is required because `hash-wasm` always calls `WebAssembly.compile(base64Wasm)` — no precompiled Worker alternative exists; verified in `node_modules/hash-wasm/dist/*.js` (`WebAssembly.compile(e)`). `unsafe-eval` is **absent**.
- `style-src 'unsafe-inline'` is for Vite-bundled CSS (no inline scripts).
- `frame-ancestors 'none'` is **header-only** (ineffective in `<meta>`, per spec) — `index.html` meta omits it.
- Dev header adds `'unsafe-inline'` + `ws: wss:` for HMR only; preview/prod strip it.

## Verification (after deploy)

1. Open DevTools → Network: filter `fetch/XHR/WS` — 0 vault requests; only `index.html`, `assets/*.js`, `assets/*.css`, `favicon.svg`.
2. Application → IndexedDB `vaultguard`: inspect `meta/vault` → only `ctB64/ivB64/saltB64` (base64), no plaintext.
3. Application → Local Storage / Session Storage → only `vg_autolock`/`vg_clipclear`; no `password`.
4. Console: search `password|master|key` — only `[VaultGuard] vault created/unlocked/locked` (redacted).
5. Create → Lock → Unlock → Wrong password must show “Wrong master password or corrupted vault” → Correct must unlock with 2 entries intact.
6. Export encrypted → JSON contains only `kdf` + `vault`; plaintext export is behind explicit `confirm()` warning.
7. Check Response Headers: `Content-Security-Policy` contains `wasm-unsafe-eval` without `unsafe-eval`; `X-Frame-Options: DENY`.

## Limitations (honest)

- Browser-based: malware/keylogger/devtools with memory access can read unlocked plaintext; auto-lock (5 min) + manual lock minimize window but JS cannot guarantee secure memory wipe (`wipeBytes` is best-effort).
- Single-device: `IndexedDB` can be cleared by “Clear site data”; keep encrypted exports offline.
- `wasm-unsafe-eval` is required for Argon2id WASM — narrowest possible; `unsafe-eval` would be broader and is not used.
- No recovery if master password lost (intentional zero-knowledge).
