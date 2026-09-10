/**
 * Argon2id key derivation — zero-knowledge, local only.
 * Uses hash-wasm (WASM Argon2id). No SHA-256/MD5 shortcuts.
 */
import { argon2id as argon2idWasm } from 'hash-wasm'
import { bytesToBase64, base64ToBytes } from './random'

export type KdfParams = {
  // Store these alongside the vault — they are NOT secrets
  saltB64: string
  // Argon2id params — memory in KiB, iterations (time cost), parallelism
  m: number  // memory KiB
  t: number  // iterations
  p: number  // parallelism
}

export const DEFAULT_KDF_PARAMS = {
  m: 65536, // 64 MiB
  t: 3,
  p: 1,
} as const

/**
 * Derive a 32-byte key from master password using Argon2id via hash-wasm.
 * Returns raw bytes (32).
 */
export async function deriveKeyArgon2id(
  password: string,
  salt: Uint8Array,
  params: { m: number; t: number; p: number } = DEFAULT_KDF_PARAMS
): Promise<Uint8Array> {
  // hash-wasm expects string password/salt — we use binary via base64 trick
  // But hash-wasm handles UTF-8 strings directly; we pass password as-is and salt as base64-decoded binary via string conversion
  // Actually hash-wasm's salt param is string — it UTF-8 encodes it. For binary salt, we pass raw bytes as string via latin1.
  const saltStr = String.fromCharCode(...salt)
  const hex = await argon2idWasm({
    password,
    salt: saltStr,
    parallelism: params.p,
    iterations: params.t,
    memorySize: params.m,
    hashLength: 32,
    outputType: 'hex',
  }) as string
  // hex -> bytes
  const out = new Uint8Array(32)
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i*2, i*2+2), 16)
  return out
}

/**
 * Helper: generate a cryptographically random 16-byte salt.
 */
export function generateSalt(): Uint8Array {
  const b = new Uint8Array(16)
  crypto.getRandomValues(b)
  return b
}

export function kdfParamsFromSalt(salt: Uint8Array, params = DEFAULT_KDF_PARAMS): KdfParams {
  return { saltB64: bytesToBase64(salt), m: params.m, t: params.t, p: params.p }
}

export async function deriveKeyFromParams(password: string, kdf: KdfParams): Promise<Uint8Array> {
  return deriveKeyArgon2id(password, base64ToBytes(kdf.saltB64), { m: kdf.m, t: kdf.t, p: kdf.p })
}

/**
 * Import raw 32-byte key as CryptoKey for AES-GCM
 */
export async function importAesKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw as BufferSource, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
}

/**
 * Securely wipe a Uint8Array where possible (best-effort — JS cannot guarantee).
 */
export function wipeBytes(buf: Uint8Array | null | undefined) {
  if (!buf) return
  try { crypto.getRandomValues(buf) } catch {}
  buf.fill(0)
}
