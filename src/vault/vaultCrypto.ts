/**
 * Vault encryption layer — separates key derivation, encryption, and storage.
 */
import type { VaultData, EncryptedVault } from './types'
import type { KdfParams } from '../crypto/kdf'
import { deriveKeyFromParams, importAesKey, kdfParamsFromSalt, generateSalt } from '../crypto/kdf'
import { aesGcmDecryptToString, aesGcmEncryptString } from '../crypto/aes'
import { bytesToUtf8, utf8ToBytes } from '../crypto/random'

export async function createEncryptedVault(password: string, existingData?: VaultData): Promise<EncryptedVault> {
  if (!password || password.length < 8) throw new Error('Master password must be at least 8 characters')
  const salt = generateSalt()
  const kdf = kdfParamsFromSalt(salt)
  const raw = await deriveKeyFromParams(password, kdf)
  const key = await importAesKey(raw)
  const data: VaultData = existingData ?? { version: 1, entries: [] }
  const json = JSON.stringify(data)
  const bundle = await aesGcmEncryptString(json, key)
  const now = new Date().toISOString()
  return { version: 1, kdf, vault: bundle, createdAt: now, updatedAt: now }
}

export async function encryptVaultData(data: VaultData, password: string, kdf: KdfParams): Promise<EncryptedVault> {
  const raw = await deriveKeyFromParams(password, kdf)
  const key = await importAesKey(raw)
  const bundle = await aesGcmEncryptString(JSON.stringify(data), key)
  return { version: 1, kdf, vault: bundle, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }
}

export async function decryptVault(encrypted: EncryptedVault, password: string): Promise<VaultData> {
  const raw = await deriveKeyFromParams(password, encrypted.kdf)
  const key = await importAesKey(raw)
  const json = await aesGcmDecryptToString(encrypted.vault, key)
  const parsed = JSON.parse(json) as VaultData
  if (parsed.version !== 1 || !Array.isArray(parsed.entries)) throw new Error('Invalid vault format')
  return parsed
}

/** Re-encrypt with new password + new salt (change master password) */
export async function reencryptVault(encrypted: EncryptedVault, oldPassword: string, newPassword: string): Promise<EncryptedVault> {
  const data = await decryptVault(encrypted, oldPassword)
  const newSalt = generateSalt()
  const newKdf = kdfParamsFromSalt(newSalt)
  return encryptVaultData(data, newPassword, newKdf)
}
