/**
 * AES-256-GCM authenticated encryption.
 * - Unique 12-byte nonce per operation (never reuse with same key)
 * - 128-bit tag (built into WebCrypto)
 * - No custom crypto.
 */
import { bytesToBase64, base64ToBytes } from './random'

export type CiphertextBundle = {
  ivB64: string  // 12 bytes base64
  ctB64: string  // ciphertext+tag base64
}

export async function aesGcmEncrypt(plainBytes: Uint8Array, key: CryptoKey): Promise<CiphertextBundle> {
  const iv = new Uint8Array(12)
  crypto.getRandomValues(iv)
  const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource, tagLength: 128 } as AesGcmParams, key, plainBytes as BufferSource)
  return { ivB64: bytesToBase64(iv), ctB64: bytesToBase64(new Uint8Array(ctBuf)) }
}

export async function aesGcmDecrypt(bundle: CiphertextBundle, key: CryptoKey): Promise<Uint8Array> {
  const iv = base64ToBytes(bundle.ivB64)
  const ct = base64ToBytes(bundle.ctB64)
  if (iv.length !== 12) throw new Error('invalid iv length')
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv as BufferSource, tagLength: 128 } as AesGcmParams, key, ct as BufferSource)
  return new Uint8Array(plainBuf)
}

export async function aesGcmEncryptString(plaintext: string, key: CryptoKey): Promise<CiphertextBundle> {
  return aesGcmEncrypt(new TextEncoder().encode(plaintext), key)
}

export async function aesGcmDecryptToString(bundle: CiphertextBundle, key: CryptoKey): Promise<string> {
  const b = await aesGcmDecrypt(bundle, key)
  return new TextDecoder().decode(b)
}
