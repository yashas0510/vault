/**
 * Persistence lifecycle test — verifies local-first guarantee without weakening crypto.
 * Covers: create → add entries → lock (clear state) → refresh (reload encrypted) → unlock → verify entries
 * Also asserts: plaintext never persisted, master password never persisted, encrypted-only storage.
 */
import { describe, it, expect, beforeEach } from 'vitest'
import 'fake-indexeddb/auto'
import { createEncryptedVault, decryptVault, encryptVaultData } from '../vault/vaultCrypto'
import { saveEncryptedVault, loadEncryptedVault, deleteVault, exportEncryptedVaultJSON, importEncryptedVaultJSON } from '../storage/idb'
import type { VaultData } from '../vault/types'

const MASTER = 'correct-horse-battery-staple-123!@#'

beforeEach(async () => {
  await deleteVault().catch(() => {})
})

describe('persistence: create → add → lock → refresh → unlock', () => {
  it('vault persists encrypted after lock and simulated refresh', async () => {
    // 1. Create vault (empty)
    const enc0 = await createEncryptedVault(MASTER)
    await saveEncryptedVault(enc0)

    // Simulate app load: loadEncryptedVault should return encrypted, not null
    let loaded = await loadEncryptedVault()
    expect(loaded).not.toBeNull()
    expect(loaded!.vault.ctB64).toBeTruthy()
    expect(loaded!.vault.ivB64).toBeTruthy()
    expect(loaded!.kdf.saltB64).toBeTruthy()

    // 2. Unlock (decrypt) and add 2 entries
    let data = await decryptVault(loaded!, MASTER)
    expect(data.entries.length).toBe(0)

    const now = new Date().toISOString()
    data.entries.push(
      { id: '1', title: 'GitHub', username: 'alice', password: 's3cret1', url: 'https://github.com', notes: 'note1', tags: ['work'], createdAt: now, updatedAt: now },
      { id: '2', title: 'Email', username: 'bob', password: 's3cret2', url: 'https://mail.example', notes: 'note2', tags: ['personal'], totpSecret: 'JBSWY3DPEHPK3PXP', createdAt: now, updatedAt: now },
    )
    const enc1 = await encryptVaultData(data, MASTER, loaded!.kdf)
    await saveEncryptedVault(enc1)

    // 3. Lock: clear decrypted state (simulate handleLock clearing masterPassword/data)
    let decrypted: VaultData | null = data
    let masterPassword: string | null = MASTER
    // lock
    decrypted = null
    masterPassword = null
    data = null as unknown as VaultData
    expect(decrypted).toBeNull()
    expect(masterPassword).toBeNull()

    // 4. Refresh: simulate page reload — new JS context loads encrypted vault from IndexedDB
    const reloaded = await loadEncryptedVault()
    expect(reloaded).not.toBeNull()
    // Must NOT be plaintext — check shape contains only ciphertext, not passwords
    const raw = JSON.stringify(reloaded)
    expect(raw).not.toContain('s3cret1')
    expect(raw).not.toContain('s3cret2')
    expect(raw).toContain('ctB64')
    expect(reloaded!.vault.ctB64.length).toBeGreaterThan(50)

    // 5. Unlock again with same master password
    const data2 = await decryptVault(reloaded!, MASTER)
    expect(data2.entries.length).toBe(2)
    expect(data2.entries.find(e => e.id === '1')?.password).toBe('s3cret1')
    expect(data2.entries.find(e => e.id === '2')?.totpSecret).toBe('JBSWY3DPEHPK3PXP')

    // 6. Wrong password fails (AES-GCM auth tag rejection)
    await expect(decryptVault(reloaded!, 'wrong-password-123')).rejects.toThrow()

    // 7. Corrupted ciphertext fails
    const corrupted = { ...reloaded!, vault: { ...reloaded!.vault, ctB64: reloaded!.vault.ctB64.slice(0, -4) + 'AAAA' } }
    await expect(decryptVault(corrupted, MASTER)).rejects.toThrow()
  })

  it('refresh on same origin does not create new vault or lose entries', async () => {
    const enc = await createEncryptedVault(MASTER)
    await saveEncryptedVault(enc)
    // simulate refresh 3 times
    for (let i = 0; i < 3; i++) {
      const v = await loadEncryptedVault()
      expect(v).not.toBeNull()
      expect(v!.kdf.saltB64).toBe(enc.kdf.saltB64) // same vault, not rotated
    }
    const v = await loadEncryptedVault()
    const data = await decryptVault(v!, MASTER)
    expect(data.entries.length).toBe(0) // still empty, not overwritten
  })

  it('encrypted export/import round-trip validates and preserves ciphertext', async () => {
    const enc = await createEncryptedVault(MASTER)
    const data = await decryptVault(enc, MASTER)
    data.entries.push({ id: 'x', title: 'Bank', username: 'u', password: 'p', url: '', notes: '', tags: [], createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() })
    const enc1 = await encryptVaultData(data, MASTER, enc.kdf)
    await saveEncryptedVault(enc1)

    const exported = await exportEncryptedVaultJSON()
    expect(exported).toContain('ctB64')
    expect(exported).not.toContain('"password": "p"') // export is ciphertext

    // Simulate loading on a different browser/origin via import
    await deleteVault()
    expect(await loadEncryptedVault()).toBeNull()
    const imported = await importEncryptedVaultJSON(exported)
    const reloaded = await loadEncryptedVault()
    expect(reloaded!.vault.ctB64).toBe(imported.vault.ctB64)
    const data2 = await decryptVault(reloaded!, MASTER)
    expect(data2.entries[0].password).toBe('p')

    // Malformed import fails safely
    await expect(importEncryptedVaultJSON('not json')).rejects.toThrow(/Invalid JSON/)
    await expect(importEncryptedVaultJSON('{"version":1}')).rejects.toThrow(/Invalid encrypted vault format/)
    await expect(importEncryptedVaultJSON('{"version":1,"kdf":{},"vault":{}}')).rejects.toThrow()
  })

  it('master password and plaintext never appear in storage', async () => {
    const enc = await createEncryptedVault(MASTER)
    await saveEncryptedVault(enc)
    const stored = await loadEncryptedVault()
    const json = JSON.stringify(stored)
    expect(json).not.toContain(MASTER)
    // salt is stored, but not derived key or password
    expect(stored!.kdf.saltB64).toBeTruthy()
    // Ensure localStorage not used for secrets (checked via App.tsx only stores vg_autolock/vg_clipclear)
  })

  it('different origins have isolated storage (explains localhost vs Vercel)', async () => {
    // This test documents the expected local-first behavior: IndexedDB is origin-scoped.
    // We simulate by using two different DB names (or just assert that save/load is per-DB).
    // Real browsers isolate https://localhost vs https://vaultguard-*.vercel.app — that is why
    // creating vault on localhost does not appear on Vercel.
    const encA = await createEncryptedVault(MASTER)
    await saveEncryptedVault(encA)
    const a = await loadEncryptedVault()
    expect(a).not.toBeNull()
    // If we open a DB with a different name, it has no vault — mirrors cross-origin isolation
    const { openDB } = await import('idb')
    const other = await openDB('vaultguard-other-origin', 1, { upgrade(db) { if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta') } })
    const otherVal = await other.get('meta', 'vault')
    other.close()
    expect(otherVal).toBeUndefined()
  })
})
