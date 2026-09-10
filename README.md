# VaultGuard — Zero-Knowledge, Local-First Password Manager

**Live:** https://vaultguard-sandy.vercel.app · **Stack:** Vite + React 18 + TypeScript (strict) · **Vercel:** static hosting only (no backend)

## What it uses

* **Argon2id** via `hash-wasm` (64 MiB, t=3, p=1, 16B CSPRNG salt → 32B key) — WASM via `WebAssembly.compile` (requires `wasm-unsafe-eval`, **not** `unsafe-eval`)
* **AES-256-GCM** via Web Crypto (12B random nonce per save, 128-bit tag, non-extractable `CryptoKey`)
* **IndexedDB** (`idb`) → `EncryptedVault {kdf:{saltB64,m,t,p}, vault:{ivB64,ctB64}}` — ciphertext only
* **CSPRNG** `crypto.getRandomValues` (password generator, salts, nonces) — no `Math.random` for secrets
* **TOTP** RFC6238 locally (HMAC-SHA1), secrets stay encrypted
* **Auto-lock** (5 min), manual 🔒 Lock, clipboard auto-clear, `localStorage` only for `vg_autolock`/`vg_clipclear`

## How secure

* **Zero-knowledge:** `masterPassword → Argon2id → AES-GCM → ciphertext` all in browser. `grep -R fetch src` = 0, no XHR/WS/sendBeacon/analytics. Vercel serves `dist/` only — never sees password/key/plaintext. `src/security/logger.ts` redacts secrets.
* **CSP strict prod:** `script-src 'self' 'wasm-unsafe-eval'` (narrow WASM), `style-src 'self' 'unsafe-inline'`, `frame-ancestors 'none'` header-only + `X-Frame-Options: DENY`, `HSTS`, `nosniff`. Dev adds `'unsafe-inline' ws:` for HMR only.
* **Local-first, origin-scoped:** vault on `localhost` ≠ `vercel.app` (IndexedDB origin isolation) — transfer via **Export encrypted vault** → Import (validated shape, malformed rejects, corrupted `ctB64` fails auth).
* **Client hardening:** React escapes (no `dangerouslySetInnerHTML`), `safeUrl` allowlists `http(s)`, masked passwords, wrong password/corrupted ciphertext → `Wrong master password or corrupted vault`, unique salt/nonce per operation (tested).
* **Limit honest:** malware/keylogger/devtools can read *unlocked* plaintext — JS `wipeBytes` best-effort; no recovery if master lost (intentional); single-device unless you export.

## Run

```bash
npm install
npm run dev      # http://localhost:5173
npm test         # 21 tests (crypto + persistence lock→refresh)
npm run build    # dist/
```

See `SECURITY.md` (threat model, key lifecycle), `DEPLOYMENT.md` (Vercel: `npm run build` → `dist`), `vercel.json` (headers + SPA rewrite). `npm audit 0`.
