# SECURITY.md — VaultGuard Threat Model

## 1. Assets
- Master password (never stored)
- Derived 256-bit key (in memory only while unlocked, non-extractable CryptoKey)
- Vault entries: passwords, TOTP seeds, notes, usernames, URLs, tags
- Encrypted vault blob + KDF salt (at rest in IndexedDB)
- Clipboard contents (transient)

## 2. Trust boundaries
- **Trusted**: user's OS + browser + VaultGuard code running in that browser.
- **Untrusted**: any server/CDN (there is none by default), IndexedDB at rest (stolen DB attacks), clipboard, shoulder surfers, extensions with DOM access.
- **Zero-knowledge**: server/database, if ever added, must never receive plaintext, master password, or keys. Only `EncryptedVault` blobs cross a network.

## 3. Attacker model
| Attacker | Capability | Mitigation |
|---|---|---|
| Offline DB thief | Copies IndexedDB / encrypted export | Argon2id (64 MiB) + AES-GCM; brute force is expensive. Use strong master password (≥12 chars, ideally passphrase). |
| Network eavesdropper | Sniffs traffic | No vault traffic by default; if deployed, use HTTPS + HSTS; ciphertext only. |
| XSS attacker | Injects script via vault field | React auto-escapes, no `dangerouslySetInnerHTML`, URL allowlist, strict CSP (`script-src 'self'`), `stripHtml`. |
| Malicious extension / compromised renderer | Reads DOM/memory while unlocked | Minimized plaintext lifetime, auto-lock, lock clears state, masked passwords by default. **Cannot fully mitigate** — endpoint compromise wins. |
| Clipboard snooper | Reads OS clipboard | Auto-clear after configurable interval (default 15s). |
| Shoulder surfer | Sees screen | Passwords masked by default, deliberate reveal, TOTP codes not auto-shown. |

## 4. Attack surface
- Vault create / unlock / lock / change-password
- Entry CRUD + search
- Password generator
- TOTP generation
- Clipboard copy
- Import/export (encrypted + plaintext-with-warning)
- IndexedDB persistence

Out of scope (local-first v1): sync, sharing, autofill, browser extension bridge, biometrics.

## 5. Security assumptions
- `crypto.getRandomValues` and `crypto.subtle` are sound.
- `hash-wasm` Argon2id implementation is correct (pinned via lockfile, audited via `npm audit`).
- Browser enforces CSP and SubtleCrypto; OS protects memory from other users.
- User chooses a strong master password and locks when away.

## 6. Cryptographic design
- **KDF**: Argon2id, `m=65536 KiB`, `t=3`, `p=1`, 16-byte salt (CSPRNG), 32-byte output. Salt stored as `kdf.saltB64` (non-secret). Never SHA-256/MD5. No hardcoded keys.
- **Encryption**: AES-256-GCM, 12-byte nonce (CSPRNG, unique per operation), 128-bit tag. Encrypts `JSON.stringify(VaultData)` as a single bundle `{ivB64, ctB64}`. Decryption verifies tag; corruption/mismatch throws.
- **Key handling**: Raw key → `crypto.subtle.importKey('raw', ..., 'AES-GCM', false, [encrypt, decrypt])` as non-extractable. Wiped where possible (`wipeBytes`).
- **Password generator**: `crypto.getRandomValues` with rejection sampling; ambiguous exclusion optional; entropy estimate shown.

## 7. Key lifecycle
1. Generate salt (16B CSPRNG) on create / change-password.
2. Derive 32B key via Argon2id.
3. Import as CryptoKey (non-extractable).
4. Encrypt/decrypt vault.
5. On lock: drop `VaultData` + `masterPassword` from React state; overwrite clipboard; CryptoKey becomes unreachable (GC). No persistent key.

## 8. Recovery limitations
- No recovery, no escrow, no hint, no email reset — **intentional** for zero-knowledge.
- Encrypted export can be re-imported if you have the master password.
- Plaintext export is off by default and requires explicit warning acceptance.

## 9. Secure defaults & headers
- CSP: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `HSTS` (when on HTTPS).
- No logs of secrets — `src/security/logger.ts` redacts sensitive keys.

## 10. Known limitations (honest)
- **Endpoint compromise**: malware/keylogger/devtools can read unlocked plaintext, keystrokes, and memory. Use OS hardening, full-disk encryption, and short auto-lock.
- **No memory hard wiping**: JS cannot guarantee secure wipe; `wipeBytes` is best-effort.
- **No breach detection**: HaveIBeenPwned check not included in v1.
- **Single-device**: no sync; IndexedDB can be cleared by browser storage eviction — keep encrypted backups.
- **Side channels**: timing/size of encrypted blob leaks entry count size roughly.

## 11. Manual review checklist (perform before release)
- [ ] No plaintext secrets in localStorage / sessionStorage / URLs / logs / IndexedDB
- [ ] No `Math.random` in crypto/generator
- [ ] Nonce never reused
- [ ] KDF is Argon2id, not SHA-256/MD5
- [ ] CSP restrictive and functional
- [ ] No `dangerouslySetInnerHTML` with vault data
- [ ] Clipboard auto-clear works
- [ ] Encrypted export validates shape before import
- [ ] `npm audit` clean or triaged
