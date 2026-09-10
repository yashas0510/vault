/**
 * Vault domain model — all sensitive fields are encrypted at rest.
 * Plaintext only lives in memory while vault is unlocked.
 */

export type VaultEntry = {
  id: string
  title: string       // e.g. "GitHub"
  username: string
  password: string
  url: string
  notes: string
  tags: string[]      // folder/tag names
  totpSecret?: string // base32 secret, optional
  createdAt: string   // ISO
  updatedAt: string   // ISO
  // optional favicon derived from url — not sensitive
}

export type VaultData = {
  version: 1
  entries: VaultEntry[]
}

export type EncryptedVault = {
  version: 1
  kdf: import('../crypto/kdf').KdfParams
  // AES-GCM bundle for the JSON.stringify(VaultData)
  vault: import('../crypto/aes').CiphertextBundle
  // Non-secret metadata
  createdAt: string
  updatedAt: string
}

export function newEmptyVaultData(): VaultData {
  return { version: 1, entries: [] }
}

export function validateEntry(e: Partial<VaultEntry>): string | null {
  if (!e.title || !e.title.trim()) return 'Title is required'
  if (e.title && e.title.length > 200) return 'Title too long'
  if (e.username && e.username.length > 200) return 'Username too long'
  if (e.password && e.password.length > 1024) return 'Password too long'
  if (e.url && e.url.length > 2048) return 'URL too long'
  if (e.url && e.url.trim()) {
    try {
      const u = new URL(e.url)
      if (!['http:', 'https:'].includes(u.protocol)) return 'URL must be http(s)'
    } catch { return 'Invalid URL' }
  }
  if (e.notes && e.notes.length > 5000) return 'Notes too long'
  if (e.tags && e.tags.length > 20) return 'Too many tags'
  if (e.tags && e.tags.some(t=> t.length > 40)) return 'Tag too long'
  if (e.totpSecret && e.totpSecret.length > 256) return 'TOTP secret too long'
  if (e.totpSecret && e.totpSecret.trim()) {
    const cleaned = e.totpSecret.replace(/\s/g,'').toUpperCase()
    if (!/^[A-Z2-7]+=*$/.test(cleaned)) return 'TOTP secret must be base32'
  }
  return null
}
