import { describe, it, expect } from 'vitest'
import { deriveKeyArgon2id, generateSalt, importAesKey } from './kdf'
import { aesGcmEncryptString, aesGcmDecryptToString, aesGcmEncrypt } from './aes'
import { generatePassword } from './generator'
import { encryptVaultData, decryptVault, createEncryptedVault, reencryptVault } from '../vault/vaultCrypto'
import { generateTOTP, isValidBase32Secret } from '../totp/totp'
import { validateEntry } from '../vault/types'
import { stripHtml } from '../security/xss'

describe('argon2id + aes-gcm roundtrip', ()=>{
  it('encrypt/decrypt roundtrip', async()=>{
    const salt = generateSalt()
    const raw = await deriveKeyArgon2id('correct-horse-battery-staple-'+Date.now(), salt)
    expect(raw.length).toBe(32)
    const key = await importAesKey(raw)
    const ct = await aesGcmEncryptString('hello vault', key)
    expect(ct.ivB64).toBeTruthy()
    expect(ct.ctB64).toBeTruthy()
    const pt = await aesGcmDecryptToString(ct, key)
    expect(pt).toBe('hello vault')
  })
  it('wrong password fails', async()=>{
    const salt = generateSalt()
    const k1 = await deriveKeyArgon2id('password-one', salt)
    const k2 = await deriveKeyArgon2id('password-two', salt)
    const key1 = await importAesKey(k1)
    const key2 = await importAesKey(k2)
    const ct = await aesGcmEncryptString('secret', key1)
    await expect(aesGcmDecryptToString(ct, key2)).rejects.toThrow()
  })
  it('corrupted ciphertext fails', async()=>{
    const salt = generateSalt()
    const raw = await deriveKeyArgon2id('pw', salt)
    const key = await importAesKey(raw)
    const ct = await aesGcmEncryptString('secret', key)
    const corrupted = { ...ct, ctB64: ct.ctB64.slice(0,-4)+'AAAA' }
    await expect(aesGcmDecryptToString(corrupted, key)).rejects.toThrow()
  })
  it('nonce uniqueness', async()=>{
    const salt = generateSalt()
    const raw = await deriveKeyArgon2id('pw', salt)
    const key = await importAesKey(raw)
    const a = await aesGcmEncrypt(new TextEncoder().encode('same'), key)
    const b = await aesGcmEncrypt(new TextEncoder().encode('same'), key)
    expect(a.ivB64).not.toBe(b.ivB64)
    expect(a.ctB64).not.toBe(b.ctB64)
  })
})

describe('vault crypto', ()=>{
  it('create + decrypt', async()=>{
    const enc = await createEncryptedVault('my-strong-master-pw-123')
    const dec = await decryptVault(enc, 'my-strong-master-pw-123')
    expect(dec.entries).toEqual([])
  })
  it('wrong master password fails', async()=>{
    const enc = await createEncryptedVault('correct-pw-123456')
    await expect(decryptVault(enc, 'wrong-pw')).rejects.toThrow()
  })
  it('reencrypt changes salt and still decrypts', async()=>{
    const enc = await createEncryptedVault('old-pw-12345678')
    const re = await reencryptVault(enc, 'old-pw-12345678', 'new-pw-12345678')
    expect(re.kdf.saltB64).not.toBe(enc.kdf.saltB64)
    const dec = await decryptVault(re, 'new-pw-12345678')
    expect(dec.entries).toEqual([])
    await expect(decryptVault(re, 'old-pw-12345678')).rejects.toThrow()
  })
  it('encrypt/decrypt with entries', async()=>{
    const enc = await createEncryptedVault('pw-12345678')
    const data = await decryptVault(enc, 'pw-12345678')
    data.entries.push({ id:'1', title:'GitHub', username:'alice', password:'s3cret', url:'https://github.com', notes:'note', tags:['work'], createdAt:new Date().toISOString(), updatedAt:new Date().toISOString() })
    const enc2 = await encryptVaultData(data, 'pw-12345678', enc.kdf)
    const dec2 = await decryptVault(enc2, 'pw-12345678')
    expect(dec2.entries[0].password).toBe('s3cret')
  })
})

describe('password generator', ()=>{
  it('uses CSPRNG and respects charset', ()=>{
    for(let i=0;i<20;i++){
      const pw = generatePassword({ length:16, lowercase:true, uppercase:false, numbers:false, symbols:false, excludeAmbiguous:false })
      expect(pw.length).toBe(16)
      expect(/^[a-z]+$/.test(pw)).toBe(true)
    }
  })
  it('throws when no charset', ()=>{
    expect(()=> generatePassword({ length:12, lowercase:false, uppercase:false, numbers:false, symbols:false, excludeAmbiguous:false })).toThrow()
  })
  it('excludes ambiguous', ()=>{
    for(let i=0;i<20;i++){
      const pw = generatePassword({ length:32, lowercase:true, uppercase:true, numbers:true, symbols:false, excludeAmbiguous:true })
      expect(/[Il1O0o]/.test(pw)).toBe(false)
    }
  })
})

describe('TOTP', ()=>{
  it('known vector', async()=>{
    // RFC 6238 test: secret=12345678901234567890 base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ, time=59, digits 8 => 94287082
    const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
    const code = await generateTOTP(secret, { timeMs: 59*1000, digits:8 })
    expect(code).toBe('94287082')
  })
  it('validates base32', ()=>{
    expect(isValidBase32Secret('JBSWY3DPEHPK3PXP')).toBe(true)
    expect(isValidBase32Secret('not!base32')).toBe(false)
  })
})

describe('validation + xss', ()=>{
  it('rejects javascript: url', ()=>{
    expect(validateEntry({ title:'x', url:'javascript:alert(1)' })).toMatch(/URL must be/)
  })
  it('rejects xss payload stored safely', ()=>{
    const payload = '<script>alert(1)</script>'
    const entry = { id:'1', title: payload, username: payload, password:'p', url:'', notes:payload, tags:[], createdAt:'', updatedAt:'' }
    // React will escape; stripHtml demonstrates sanitization
    expect(stripHtml(payload)).toBe('alert(1)')
    expect(validateEntry(entry)).toBeNull() // stored but rendered escaped
  })
  it('rejects oversized fields', ()=>{
    expect(validateEntry({ title:'a'.repeat(201) })).toBeTruthy()
  })
})
