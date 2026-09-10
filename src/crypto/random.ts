/**
 * Cryptographically secure random utilities.
 * NEVER use Math.random() for secrets.
 */
export function secureRandomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length)
  crypto.getRandomValues(buf)
  return buf
}

export function secureRandomInt(maxExclusive: number): number {
  if (maxExclusive <= 0 || maxExclusive > 0xffffffff) throw new Error('invalid maxExclusive')
  // Rejection sampling to avoid modulo bias
  const range = 0xffffffff
  const limit = Math.floor(range / maxExclusive) * maxExclusive
  const buf = new Uint32Array(1)
  let r: number
  do {
    crypto.getRandomValues(buf)
    r = buf[0]
  } while (r >= limit)
  return r % maxExclusive
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin)
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes).map(b => b.toString(16).padStart(2,'0')).join('')
}

export function utf8ToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

export function bytesToUtf8(b: Uint8Array): string {
  return new TextDecoder().decode(b)
}
