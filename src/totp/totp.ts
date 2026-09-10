/**
 * TOTP generation (RFC 6238 / RFC 4226) — local only, after vault unlock.
 * Uses WebCrypto HMAC-SHA1. TOTP secrets are decrypted only in memory.
 */

function base32Decode(s: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const cleaned = s.replace(/\s|=/g,'').toUpperCase()
  let bits = 0, value = 0
  const out: number[] = []
  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch)
    if (idx === -1) throw new Error('Invalid base32 character')
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return new Uint8Array(out)
}

async function hmacSha1(key: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey('raw', key as BufferSource, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign'])
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, msg as BufferSource)
  return new Uint8Array(sig)
}

export async function generateTOTP(secretBase32: string, opts?: { period?: number; digits?: number; timeMs?: number }): Promise<string> {
  const period = opts?.period ?? 30
  const digits = opts?.digits ?? 6
  const timeMs = opts?.timeMs ?? Date.now()
  const counter = Math.floor(timeMs / 1000 / period)
  const msg = new Uint8Array(8)
  // 64-bit big-endian
  let c = counter
  for (let i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 0x100) }
  const key = base32Decode(secretBase32)
  const hmac = await hmacSha1(key, msg)
  const offset = hmac[hmac.length - 1] & 0x0f
  const binary = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset+1] & 0xff) << 16) | ((hmac[offset+2] & 0xff) << 8) | (hmac[offset+3] & 0xff)
  const otp = binary % (10 ** digits)
  return String(otp).padStart(digits, '0')
}

export function getTOTPTiming(period = 30, timeMs = Date.now()) {
  const elapsed = Math.floor(timeMs / 1000) % period
  return { remaining: period - elapsed, elapsed, period }
}

export function isValidBase32Secret(s: string): boolean {
  try { base32Decode(s); return s.replace(/\s|=/g,'').length >= 8 } catch { return false }
}
