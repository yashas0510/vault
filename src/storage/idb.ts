/**
 * Local-first persistence — IndexedDB via 'idb'.
 * Only encrypted vault blobs are persisted. Never plaintext.
 */
import { openDB, type DBSchema } from 'idb'
import type { EncryptedVault } from '../vault/types'

interface VaultDB extends DBSchema {
  meta: { key: string; value: EncryptedVault }
  blobs: { key: string; value: EncryptedVault }
}

const DB_NAME = 'vaultguard'
const DB_VERSION = 1
const STORE = 'meta'
const KEY = 'vault'

function getDB() {
  return openDB<VaultDB>(DB_NAME, DB_VERSION, {
    upgrade(db) {
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE)
    }
  })
}

export async function saveEncryptedVault(v: EncryptedVault): Promise<void> {
  const db = await getDB()
  // Clone to avoid accidental mutation; never store extra fields
  const toStore: EncryptedVault = {
    version: 1,
    kdf: { saltB64: v.kdf.saltB64, m: v.kdf.m, t: v.kdf.t, p: v.kdf.p },
    vault: { ivB64: v.vault.ivB64, ctB64: v.vault.ctB64 },
    createdAt: v.createdAt,
    updatedAt: new Date().toISOString(),
  }
  await db.put(STORE, toStore, KEY)
}

export async function loadEncryptedVault(): Promise<EncryptedVault | null> {
  const db = await getDB()
  const v = await db.get(STORE, KEY)
  return v ?? null
}

export async function deleteVault(): Promise<void> {
  const db = await getDB()
  await db.delete(STORE, KEY)
}

export async function vaultExists(): Promise<boolean> {
  return (await loadEncryptedVault()) !== null
}

/** Export encrypted vault as JSON string for backup */
export async function exportEncryptedVaultJSON(): Promise<string> {
  const v = await loadEncryptedVault()
  if (!v) throw new Error('No vault to export')
  return JSON.stringify(v, null, 2)
}

/** Import encrypted vault JSON (validates shape) */
export async function importEncryptedVaultJSON(json: string): Promise<EncryptedVault> {
  let parsed: unknown
  try { parsed = JSON.parse(json) } catch { throw new Error('Invalid JSON') }
  const v = parsed as EncryptedVault
  if (!v || v.version !== 1 || !v.kdf?.saltB64 || !v.vault?.ivB64 || !v.vault?.ctB64) throw new Error('Invalid encrypted vault format')
  // Persist
  await saveEncryptedVault(v)
  return v
}
