import { useEffect, useMemo, useState, useCallback } from 'react'
import type { EncryptedVault, VaultData, VaultEntry } from './vault/types'
import { validateEntry } from './vault/types'
import { createEncryptedVault, decryptVault, encryptVaultData, reencryptVault } from './vault/vaultCrypto'
import { loadEncryptedVault, saveEncryptedVault, deleteVault, exportEncryptedVaultJSON, importEncryptedVaultJSON } from './storage/idb'
import { generatePassword, DEFAULT_GENERATOR_OPTIONS, estimateEntropy } from './crypto/generator'
import type { GeneratorOptions } from './crypto/generator'
import { copyWithAutoClear } from './clipboard/clipboard'
import { generateTOTP, getTOTPTiming, isValidBase32Secret } from './totp/totp'
import { safeUrl } from './security/xss'
import { logger } from './security/logger'

type View = 'unlock' | 'create' | 'vault'

function uid(){ return Math.random().toString(36).slice(2,10)+Date.now().toString(36) }

export default function App(){
  const [view, setView] = useState<View>('unlock')
  const [encrypted, setEncrypted] = useState<EncryptedVault|null>(null)
  const [data, setData] = useState<VaultData|null>(null)
  const [masterPassword, setMasterPassword] = useState<string>('')
  const [unlockError, setUnlockError] = useState<string>('')
  const [kdfBusy, setKdfBusy] = useState(false)
  const [search, setSearch] = useState('')
  const [selectedTag, setSelectedTag] = useState<string>('')
  const [showEntryId, setShowEntryId] = useState<string|null>(null)
  const [revealPwId, setRevealPwId] = useState<string|null>(null)
  const [autoLockMins, setAutoLockMins] = useState<number>(() => Number(localStorage.getItem('vg_autolock')||'5'))
  const [clipClearSec, setClipClearSec] = useState<number>(() => Number(localStorage.getItem('vg_clipclear')||'15'))
  const [editing, setEditing] = useState<VaultEntry|null>(null)
  const [showGen, setShowGen] = useState(false)
  const [genOpts, setGenOpts] = useState<GeneratorOptions>(DEFAULT_GENERATOR_OPTIONS)
  const [genValue, setGenValue] = useState(()=> generatePassword(DEFAULT_GENERATOR_OPTIONS))
  const [totpCodes, setTotpCodes] = useState<Record<string,string>>({})
  const [importText, setImportText] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)

  // Load vault existence
  useEffect(()=>{
    loadEncryptedVault().then(v=>{
      if(v){ setEncrypted(v); setView('unlock') } else { setView('create') }
    })
  },[])

  // Persist settings
  useEffect(()=> localStorage.setItem('vg_autolock', String(autoLockMins)),[autoLockMins])
  useEffect(()=> localStorage.setItem('vg_clipclear', String(clipClearSec)),[clipClearSec])

  // Auto-lock
  useEffect(()=>{
    if(!data) return
    if(autoLockMins<=0) return
    let timer: number
    const reset = ()=>{
      window.clearTimeout(timer)
      timer = window.setTimeout(()=> handleLock(), autoLockMins*60*1000)
    }
    const events: (keyof WindowEventMap)[] = ['mousemove','keydown','click','touchstart']
    events.forEach(e=> window.addEventListener(e, reset))
    reset()
    return ()=> { window.clearTimeout(timer); events.forEach(e=> window.removeEventListener(e, reset)) }
  },[data, autoLockMins])

  // TOTP ticker
  useEffect(()=>{
    if(!data) return
    let id: number
    const tick = async()=>{
      const next: Record<string,string> = {}
      for(const e of data.entries){
        if(e.totpSecret) {
          try{ next[e.id]= await generateTOTP(e.totpSecret) }catch{}
        }
      }
      setTotpCodes(next)
    }
    tick()
    id = window.setInterval(tick, 1000)
    return ()=> clearInterval(id)
  },[data])

  const filtered = useMemo(()=>{
    if(!data) return []
    let list = data.entries
    if(selectedTag) list = list.filter(e=> e.tags.includes(selectedTag))
    if(search.trim()){
      const q = search.toLowerCase()
      list = list.filter(e=> [e.title,e.username,e.url,e.notes,e.tags.join(' ')].join(' ').toLowerCase().includes(q))
    }
    return [...list].sort((a,b)=> b.updatedAt.localeCompare(a.updatedAt))
  },[data, search, selectedTag])

  const allTags = useMemo(()=>{
    const s=new Set<string>()
    data?.entries.forEach(e=> e.tags.forEach(t=> s.add(t)))
    return [...s].sort()
  },[data])

  const persist = useCallback(async (nextData: VaultData, pwd: string)=>{
    if(!encrypted) throw new Error('No encrypted vault')
    const nextEnc = await encryptVaultData(nextData, pwd, encrypted.kdf)
    await saveEncryptedVault(nextEnc)
    setEncrypted(nextEnc)
    setData(nextData)
  },[encrypted])

  const handleCreate = async(e: React.FormEvent)=>{
    e.preventDefault()
    const form = e.target as HTMLFormElement
    const fd = new FormData(form)
    const pw = String(fd.get('pw')||'')
    const pw2 = String(fd.get('pw2')||'')
    if(pw.length<12){ setUnlockError('Master password should be at least 12 characters for a password manager'); return }
    if(pw!==pw2){ setUnlockError('Passwords do not match'); return }
    setKdfBusy(true); setUnlockError('')
    try{
      const enc = await createEncryptedVault(pw)
      await saveEncryptedVault(enc)
      const dec = await decryptVault(enc, pw)
      setEncrypted(enc); setData(dec); setMasterPassword(pw); setView('vault')
      logger.info('vault created')
    }catch(err:unknown){
      const m = err instanceof Error? err.message : String(err)
      setUnlockError(m)
    }finally{ setKdfBusy(false) }
  }

  const handleUnlock = async(e: React.FormEvent)=>{
    e.preventDefault()
    if(!encrypted) return
    const pw = masterPassword
    if(!pw){ setUnlockError('Enter master password'); return }
    setKdfBusy(true); setUnlockError('')
    try{
      const dec = await decryptVault(encrypted, pw)
      setData(dec); setView('vault')
      logger.info('vault unlocked')
    }catch{
      setUnlockError('Wrong master password or corrupted vault')
    }finally{ setKdfBusy(false) }
  }

  const handleLock = useCallback(()=>{
    setData(null); setMasterPassword(''); setRevealPwId(null); setShowEntryId(null); setEditing(null); setView('unlock')
    // Best-effort clipboard clearing: cannot read clipboard without permission, but clear if we can
    try{ navigator.clipboard.writeText('').catch(()=>{}) }catch{}
    logger.info('vault locked')
  },[])

  const handleAddOrUpdate = async (entry: VaultEntry)=>{
    if(!data || !masterPassword) return
    const err = validateEntry(entry)
    if(err){ alert(err); return }
    const now = new Date().toISOString()
    let next: VaultData
    if(data.entries.some(x=> x.id===entry.id)){
      next = { ...data, entries: data.entries.map(x=> x.id===entry.id? {...entry, updatedAt: now}: x) }
    } else {
      next = { ...data, entries: [{...entry, createdAt: now, updatedAt: now}, ...data.entries] }
    }
    await persist(next, masterPassword)
    setEditing(null)
  }

  const handleDeleteEntry = async(id:string)=>{
    if(!data || !masterPassword) return
    if(!confirm('Delete this entry permanently?')) return
    const next: VaultData = { ...data, entries: data.entries.filter(e=> e.id!==id) }
    await persist(next, masterPassword)
  }

  const handleChangeMasterPw = async()=>{
    const cur = prompt('Current master password:')
    if(!cur) return
    const next = prompt('New master password (min 12 chars):')
    if(!next || next.length<12){ alert('New password too short'); return }
    const again = prompt('Confirm new master password:')
    if(next!==again){ alert('Mismatch'); return }
    if(!encrypted) return
    setKdfBusy(true)
    try{
      const re = await reencryptVault(encrypted, cur, next)
      await saveEncryptedVault(re)
      setEncrypted(re); setMasterPassword(next)
      alert('Master password changed. You will need the new password to unlock.')
      logger.info('master password changed')
    }catch{ alert('Failed — wrong current password or corrupted vault') }
    finally{ setKdfBusy(false) }
  }

  const handleExportEncrypted = async()=>{
    try{
      const j = await exportEncryptedVaultJSON()
      const blob = new Blob([j],{type:'application/json'})
      const url = URL.createObjectURL(blob)
      const a=document.createElement('a'); a.href=url; a.download='vaultguard-encrypted-'+new Date().toISOString().slice(0,10)+'.json'; a.click(); URL.revokeObjectURL(url)
    }catch(e:unknown){ alert((e as Error).message) }
  }

  const handleImportEncrypted = async()=>{
    if(!importText.trim()){ alert('Paste encrypted vault JSON first'); return }
    if(!confirm('Importing will OVERWRITE your current vault. Continue?')) return
    try{
      const v = await importEncryptedVaultJSON(importText)
      setEncrypted(v); setData(null); setView('unlock'); setImportText(''); alert('Encrypted vault imported — unlock with its master password.')
    }catch(e:unknown){ alert((e as Error).message) }
  }

  const handlePlaintextExport = ()=>{
    if(!data) return
    if(!confirm('SECURITY WARNING: Plaintext export contains all passwords in clear text. The file will be stored unencrypted on your disk. Continue? Only do this if you understand the risk and will delete the file after use.')) return
    const j = JSON.stringify(data, null, 2)
    const blob = new Blob([j],{type:'application/json'})
    const url = URL.createObjectURL(blob)
    const a=document.createElement('a'); a.href=url; a.download='vaultguard-plaintext-'+new Date().toISOString().slice(0,10)+'.json'; a.click(); URL.revokeObjectURL(url)
    logger.warn('plaintext export performed — user warned')
  }

  const handleDeleteVault = async()=>{
    if(!confirmDelete){ setConfirmDelete(true); setTimeout(()=> setConfirmDelete(false), 3000); return }
    await deleteVault()
    setEncrypted(null); setData(null); setView('create')
  }

  const doCopy = (label:string, value:string)=>{
    if(!value) return
    copyWithAutoClear(value, clipClearSec*1000, ()=> logger.info('clipboard cleared', {label}))
    // transient UI handled by button state in child
  }

  // ---- Render ----
  return (<div style={{minHeight:'100vh'}}>
    <header className="header">
      <div style={{maxWidth:1100, margin:'0 auto', padding:'14px 16px', display:'flex', alignItems:'center', justifyContent:'space-between', gap:12}}>
        <div style={{display:'flex', alignItems:'center', gap:12}}>
          <div style={{width:36,height:36,borderRadius:10,background:'linear-gradient(135deg,#f2792f,#f5b921)',display:'grid',placeItems:'center',fontWeight:800,color:'#141414'}}>VG</div>
          <div>
            <div style={{fontWeight:800, letterSpacing:.3}}>VaultGuard</div>
            <div className="small">Zero-knowledge · Local-first · Argon2id + AES-GCM</div>
          </div>
        </div>
        <div style={{display:'flex', gap:8, alignItems:'center'}}>
          {data && <span className="pill">Unlocked · {data.entries.length} entries</span>}
          {data && <button className="btn" onClick={handleLock} aria-label="Lock vault">🔒 Lock</button>}
          {!data && encrypted && <span className="badge">Vault on this device</span>}
        </div>
      </div>
    </header>

    <main style={{maxWidth:1100, margin:'0 auto', padding:'20px 16px'}}>
      {view==='create' && (
        <div className="grid" style={{maxWidth:560, margin:'40px auto'}}>
          <FuturisticKeyboard />
          <div className="card">
            <h2 style={{margin:'0 0 6px'}}>Create your vault</h2>
            <p className="small">Your master password is <b>never stored</b> and never sent anywhere. If you forget it, the vault cannot be recovered — by design.</p>
            <form onSubmit={handleCreate} className="grid" style={{marginTop:14}}>
              <label>Master password (≥12 chars recommended)
                <input name="pw" type="password" required minLength={12} autoComplete="new-password" placeholder="Choose a strong master password" />
              </label>
              <label>Confirm master password
                <input name="pw2" type="password" required minLength={12} autoComplete="new-password" placeholder="Confirm" />
              </label>
              <div className="small" style={{background:'rgba(245,158,11,.12)',border:'1px solid rgba(245,158,11,.3)',padding:'8px 10px',borderRadius:10}}>
                Choose a memorable but strong passphrase. We use <b>Argon2id (64 MiB, t=3)</b> + <b>AES-256-GCM</b>. The vault is encrypted before storage.
              </div>
              {unlockError && <div style={{color:'var(--danger)', fontWeight:600}}>{unlockError}</div>}
              <button className="btn btn-primary" disabled={kdfBusy} type="submit">{kdfBusy? 'Deriving key…' : 'Create & Unlock'}</button>
            </form>
          </div>
          <div className="small" style={{background:'rgba(245,185,33,.08)',border:'1px solid rgba(245,185,33,.25)',padding:'8px 10px',borderRadius:10}}>
            <b>Local-first:</b> Vault is stored encrypted in this browser on <span className="mono">{typeof location!=='undefined'?location.host:'this origin'}</span> only. It does not sync between localhost and vercel.app. Use <b>Export encrypted vault</b> → Import on the other device to transfer.
          </div>
          <ImportCard importText={importText} setImportText={setImportText} onImport={handleImportEncrypted} />
        </div>
      )}

      {view==='unlock' && encrypted && (
        <div className="grid" style={{maxWidth:560, margin:'40px auto'}}>
          <FuturisticKeyboard />
          <div className="card">
            <h2 style={{margin:'0 0 6px'}}>Unlock vault</h2>
            <p className="small">Decryption happens locally. Your master password never leaves this device.</p>
            <form onSubmit={handleUnlock} className="grid" style={{marginTop:14}}>
              <label>Master password
                <input type="password" value={masterPassword} onChange={e=> setMasterPassword(e.target.value)} placeholder="Enter master password" autoComplete="current-password" />
              </label>
              {unlockError && <div style={{color:'var(--danger)', fontWeight:600}}>{unlockError}</div>}
              <button className="btn btn-primary" disabled={kdfBusy} type="submit">{kdfBusy? 'Decrypting…' : 'Unlock'}</button>
              <div className="divider" />
              <div className="small">Forgot password? There is no recovery — zero-knowledge means no one can decrypt without it.</div>
            </form>
          </div>
          <div className="small" style={{background:'rgba(245,185,33,.08)',border:'1px solid rgba(245,185,33,.25)',padding:'8px 10px',borderRadius:10}}>
            <b>Local-first:</b> Encrypted vault lives on <span className="mono">{typeof location!=='undefined'?location.host:'this origin'}</span> only. Refresh keeps it on this origin; localhost ↔ vercel.app are isolated. Use Export/Import to move it.
          </div>
          <ImportCard importText={importText} setImportText={setImportText} onImport={handleImportEncrypted} />
          <div className="card">
            <div style={{fontWeight:700}}>Danger zone</div>
            <p className="small">Delete the encrypted vault from this device (does not delete backups).</p>
            <button className="btn btn-danger" onClick={handleDeleteVault}>{confirmDelete? 'Click again to confirm delete' : 'Delete vault from this device'}</button>
          </div>
        </div>
      )}

      {view==='vault' && data && (
        <div className="grid">
          <div className="grid grid-2">
            <div className="card grid">
              <div style={{display:'flex', justifyContent:'space-between', alignItems:'center'}}>
                <h3 style={{margin:0}}>Entries</h3>
                <button className="btn btn-primary" onClick={()=> setEditing({ id: uid(), title:'', username:'', password:'', url:'', notes:'', tags:[], createdAt:new Date().toISOString(), updatedAt:new Date().toISOString() })}>+ New entry</button>
              </div>
              <div style={{display:'flex', gap:8}}>
                <input placeholder="Search title, user, URL, notes, tags…" value={search} onChange={e=> setSearch(e.target.value)} />
                <select value={selectedTag} onChange={e=> setSelectedTag(e.target.value)} style={{maxWidth:180}}>
                  <option value="">All tags</option>
                  {allTags.map(t=> <option key={t} value={t}>{t}</option>)}
                </select>
              </div>
              <div className="grid">
                {filtered.length===0 && <div className="small" style={{padding:20,textAlign:'center',border:'1px dashed var(--border)',borderRadius:10}}>No entries yet. Create your first login above — it will be encrypted with AES-GCM before saving.</div>}
                {filtered.map(e=> (
                  <div key={e.id} className="card" style={{padding:12, background:'var(--panel-2)'}}>
                    <div style={{display:'flex', justifyContent:'space-between', gap:10}}>
                      <div style={{minWidth:0}}>
                        <div style={{fontWeight:700, whiteSpace:'nowrap', overflow:'hidden', textOverflow:'ellipsis'}}>{e.title || '(Untitled)'}</div>
                        <div className="small" style={{whiteSpace:'nowrap', overflow:'hidden', textOverflow:'ellipsis'}}>{e.username} {e.username && e.url? '·' : ''} {safeUrl(e.url) ? <a href={safeUrl(e.url)!} target="_blank" rel="noreferrer noopener" onClick={ev=> ev.stopPropagation()}>{e.url}</a> : <span>{e.url}</span>}</div>
                        {e.tags.length>0 && <div style={{display:'flex', gap:6, flexWrap:'wrap', marginTop:6}}>{e.tags.map(t=> <span className="badge" key={t}>{t}</span>)}</div>}
                      </div>
                      <div style={{display:'flex', flexDirection:'column', gap:6}}>
                        <button className="btn" onClick={()=> setShowEntryId(showEntryId===e.id? null: e.id)}>{showEntryId===e.id? 'Hide' : 'Details'}</button>
                      </div>
                    </div>
                    {showEntryId===e.id && (
                      <div className="grid" style={{marginTop:10, borderTop:'1px solid var(--border)', paddingTop:10}}>
                        <FieldRow label="Username" value={e.username} onCopy={()=> doCopy('username', e.username)} />
                        <FieldRow label="Password" value={revealPwId===e.id? e.password : '••••••••••••'} masked={revealPwId!==e.id} onToggle={()=> setRevealPwId(revealPwId===e.id? null: e.id)} onCopy={()=> doCopy('password', e.password)} canReveal />
                        <FieldRow label="URL" value={e.url} href={safeUrl(e.url)} onCopy={()=> doCopy('url', e.url)} />
                        {e.notes && <div><div className="small" style={{marginBottom:4}}>Notes</div><div style={{whiteSpace:'pre-wrap', background:'var(--panel)', border:'1px solid var(--border)', padding:'8px 10px', borderRadius:8}}>{e.notes}</div></div>}
                        {e.totpSecret && <TOTPRow id={e.id} secret={e.totpSecret} code={totpCodes[e.id]} onCopy={()=> totpCodes[e.id] && doCopy('totp', totpCodes[e.id])} />}
                        <div style={{display:'flex', gap:8, flexWrap:'wrap'}}>
                          <button className="btn" onClick={()=> setEditing(e)}>Edit</button>
                          <button className="btn btn-danger" onClick={()=> handleDeleteEntry(e.id)}>Delete</button>
                        </div>
                        <div className="small">Updated {new Date(e.updatedAt).toLocaleString()} · Created {new Date(e.createdAt).toLocaleString()}</div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="grid" style={{alignContent:'start'}}>
              <div className="card">
                <h3 style={{margin:'0 0 8px'}}>Password generator</h3>
                <p className="small">CSPRNG only — uses <span className="mono">crypto.getRandomValues</span>, never Math.random().</p>
                <div className="grid" style={{marginTop:8}}>
                  <div style={{display:'flex', gap:8}}>
                    <input className="mono" value={genValue} readOnly />
                    <button className="btn" onClick={()=> doCopy('generated', genValue)}>Copy</button>
                    <button className="btn btn-primary" onClick={()=> setGenValue(generatePassword(genOpts))}>Generate</button>
                  </div>
                  <div className="small">Entropy ~{Math.round(estimateEntropy(genOpts))} bits</div>
                  <div className="grid grid-2" style={{gap:10}}>
                    <label>Length: {genOpts.length} <input type="range" min={8} max={64} value={genOpts.length} onChange={e=> { const l=Number(e.target.value); setGenOpts({...genOpts,length:l}); setGenValue(generatePassword({...genOpts,length:l})) }} /></label>
                    <label style={{display:'flex', gap:8, alignItems:'center'}}><input type="checkbox" checked={genOpts.uppercase} onChange={e=> { const o={...genOpts,uppercase:e.target.checked}; setGenOpts(o); setGenValue(generatePassword(o)) }} /> Uppercase</label>
                    <label style={{display:'flex', gap:8, alignItems:'center'}}><input type="checkbox" checked={genOpts.lowercase} onChange={e=> { const o={...genOpts,lowercase:e.target.checked}; setGenOpts(o); setGenValue(generatePassword(o)) }} /> Lowercase</label>
                    <label style={{display:'flex', gap:8, alignItems:'center'}}><input type="checkbox" checked={genOpts.numbers} onChange={e=> { const o={...genOpts,numbers:e.target.checked}; setGenOpts(o); setGenValue(generatePassword(o)) }} /> Numbers</label>
                    <label style={{display:'flex', gap:8, alignItems:'center'}}><input type="checkbox" checked={genOpts.symbols} onChange={e=> { const o={...genOpts,symbols:e.target.checked}; setGenOpts(o); setGenValue(generatePassword(o)) }} /> Symbols</label>
                    <label style={{display:'flex', gap:8, alignItems:'center'}}><input type="checkbox" checked={genOpts.excludeAmbiguous} onChange={e=> { const o={...genOpts,excludeAmbiguous:e.target.checked}; setGenOpts(o); setGenValue(generatePassword(o)) }} /> Exclude ambiguous (Il1O0o)</label>
                  </div>
                  {editing && <button className="btn" onClick={()=> setEditing({...editing, password: genValue})}>Use for editing entry</button>}
                </div>
              </div>

              <div className="card grid">
                <h3 style={{margin:0}}>Security settings</h3>
                <label>Auto-lock after (minutes, 0 = never)
                  <input type="number" min={0} max={60} value={autoLockMins} onChange={e=> setAutoLockMins(Number(e.target.value))} />
                </label>
                <label>Clipboard auto-clear (seconds)
                  <input type="number" min={5} max={120} value={clipClearSec} onChange={e=> setClipClearSec(Number(e.target.value))} />
                </label>
                <button className="btn" onClick={handleChangeMasterPw} disabled={kdfBusy}>Change master password</button>
                <div className="divider" />
                <div style={{fontWeight:700}}>Backup</div>
                <button className="btn" onClick={handleExportEncrypted}>Export encrypted vault (.json)</button>
                <button className="btn btn-danger" onClick={handlePlaintextExport}>Export plaintext (warning)</button>
                <div className="small">Encrypted export is safe to store in cloud. Plaintext export is unencrypted — delete after use, never upload.</div>
              </div>

              <div className="card small">
                <div style={{fontWeight:700, color:'var(--text)'}}>Zero-knowledge guarantees</div>
                <ul style={{margin:'8px 0 0 18px', lineHeight:1.6}}>
                  <li>Master password never stored, never sent.</li>
                  <li>Vault encrypted with Argon2id (64 MiB, t=3, p=1) → AES-256-GCM with 12-byte random nonce per save.</li>
                  <li>Only ciphertext + salt live in IndexedDB.</li>
                  <li>Stealing the DB reveals nothing without the master password.</li>
                  <li>Clipboard auto-clears after {clipClearSec}s.</li>
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}

      {editing && (
        <EntryModal
          entry={editing}
          genValue={genValue}
          onGenerate={()=> setGenValue(generatePassword(genOpts))}
          onClose={()=> setEditing(null)}
          onSave={handleAddOrUpdate}
        />
      )}
    </main>

    <footer style={{maxWidth:1100, margin:'0 auto', padding:'0 16px 30px', color:'var(--muted)', fontSize:'.8rem', textAlign:'center'}}>
      VaultGuard · Local-first · No backend · <a href="#" onClick={e=>{e.preventDefault(); alert('Threat model in SECURITY.md')}}>Threat model</a> · CSP enforced · No analytics
    </footer>
  </div>)
}

/* Futuristic keyboard hero — ui.debbie "Futuristic Portfolio" reel inspired.
   Decorative only: the wide key just focuses the master-password field.
   All crypto/unlock logic lives in the form below and is untouched. */
const VG_PHRASES = ['vaultguard — zero knowledge', 'argon2id + aes-256-gcm', 'your password never leaves this device', 'type master password below']
const VG_KEY_ROWS: { letter: string; bg: string; fg: string }[][] = [
  [
    { letter: 'V', bg: '#f2792f', fg: '#141414' },
    { letter: 'A', bg: '#f5b921', fg: '#141414' },
    { letter: 'U', bg: '#efe6d2', fg: '#141414' },
    { letter: 'L', bg: '#7ac74f', fg: '#141414' },
    { letter: 'T', bg: '#b8e356', fg: '#141414' },
  ],
  [
    { letter: 'G', bg: '#e79bc0', fg: '#141414' },
    { letter: 'U', bg: '#a5522d', fg: '#ffffff' },
    { letter: 'A', bg: '#f2792f', fg: '#141414' },
    { letter: 'R', bg: '#f5b921', fg: '#141414' },
  ],
]

function FuturisticKeyboard(){
  const [text, setText] = useState('')
  const [active, setActive] = useState(0)

  useEffect(()=>{
    let phrase = 0, char = 0, deleting = false
    let timer: number
    const tick = ()=>{
      const current = VG_PHRASES[phrase]
      if(!deleting){
        char++
        setText(current.slice(0, char))
        if(char === current.length){ deleting = true; timer = window.setTimeout(tick, 1600); return }
        timer = window.setTimeout(tick, 85)
      } else {
        char--
        setText(current.slice(0, char))
        if(char === 0){ deleting = false; phrase = (phrase + 1) % VG_PHRASES.length }
        timer = window.setTimeout(tick, char === 0 ? 350 : 40)
      }
    }
    tick()
    return ()=> window.clearTimeout(timer)
  },[])

  useEffect(()=>{
    const id = window.setInterval(()=> setActive(a=> (a + 1) % 9), 650)
    return ()=> window.clearInterval(id)
  },[])

  const focusPassword = ()=>{
    const el = document.querySelector('input[type="password"]') as HTMLElement | null
    el?.focus()
  }

  let keyIndex = 0
  return (<div>
    <p style={{textAlign:'center', margin:'0 0 12px'}}><span className="pill">● Zero-knowledge · Local-first · No backend</span></p>
    <div className="vg-device">
      <div className="vg-screen"><span>~/ {text}<span className="vg-cursor">▌</span></span></div>
      <div className="vg-keys">
        {VG_KEY_ROWS.map((row, r)=> (
          <div key={r} className="vg-row">
            {row.map(key=> {
              const idx = keyIndex++
              return <span key={key.letter + idx} className={`vg-key${active === idx ? ' active' : ''}`} style={{background: key.bg, color: key.fg}}>{key.letter}</span>
            })}
            {r === 1 && <button type="button" className="vg-wide" onClick={focusPassword} aria-label="Focus master password field">ENTER · UNLOCK</button>}
          </div>
        ))}
      </div>
    </div>
  </div>)
}

function FieldRow({label, value, onCopy, href, masked, canReveal, onToggle}:{label:string; value:string; onCopy:()=>void; href?:string|null; masked?:boolean; canReveal?:boolean; onToggle?:()=>void}){
  const [copied,setCopied]=useState(false)
  return (<div style={{display:'flex', alignItems:'center', gap:8, justifyContent:'space-between', background:'var(--panel)', border:'1px solid var(--border)', padding:'8px 10px', borderRadius:10}}>
    <div style={{minWidth:0}}>
      <div className="small">{label}</div>
      <div className="mono" style={{overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap', maxWidth: '34ch'}}>{href? <a href={href} target="_blank" rel="noreferrer noopener">{value}</a> : value}</div>
    </div>
    <div style={{display:'flex', gap:6}}>
      {canReveal && <button className="btn" onClick={onToggle}>{masked? 'Show':'Hide'}</button>}
      <button className="btn" onClick={()=>{ onCopy(); setCopied(true); setTimeout(()=> setCopied(false),1200) }}>{copied? 'Copied ✓' : 'Copy'}</button>
    </div>
  </div>)
}

function TOTPRow({code, onCopy}:{id:string; secret:string; code?:string; onCopy:()=>void}){
  const t = getTOTPTiming()
  return (<div style={{display:'flex', alignItems:'center', gap:8, justifyContent:'space-between', background:'rgba(245,185,33,.08)', border:'1px solid rgba(245,185,33,.3)', padding:'8px 10px', borderRadius:10}}>
    <div>
      <div className="small">TOTP code (30s)</div>
      <div className="mono" style={{fontSize:'1.2rem', letterSpacing:2}}>{code ?? '······'} <span className="small">({t.remaining}s)</span></div>
      <div style={{height:4, background:'var(--border)', borderRadius:4, marginTop:4}}><div style={{height:4, width: `${(t.remaining/30)*100}%`, background:'var(--accent)', borderRadius:4, transition:'width 1s linear'}} /></div>
    </div>
    <button className="btn" onClick={onCopy} disabled={!code}>Copy code</button>
  </div>)
}

function EntryModal({entry, onClose, onSave, genValue, onGenerate}:{entry: VaultEntry; onClose:()=>void; onSave:(e:VaultEntry)=>void; genValue:string; onGenerate:()=>void}){
  const [form,setForm]=useState<VaultEntry>(entry)
  const [err,setErr]=useState<string>('')
  const set = (k: keyof VaultEntry, v:string| string[])=> setForm(s=> ({...s, [k]: v as never}))
  return (<div style={{position:'fixed', inset:0, background:'rgba(0,0,0,.6)', display:'grid', placeItems:'center', zIndex:50, padding:16}} onClick={onClose}>
    <div className="card" style={{maxWidth:620, width:'100%', maxHeight:'90vh', overflow:'auto'}} onClick={e=> e.stopPropagation()}>
      <div style={{display:'flex', justifyContent:'space-between', alignItems:'center'}}>
        <h3 style={{margin:0}}>{entry.title? 'Edit entry':'New entry'}</h3>
        <button className="btn" onClick={onClose}>✕</button>
      </div>
      <div className="grid" style={{marginTop:12}}>
        <label>Title *<input value={form.title} onChange={e=> set('title', e.target.value)} placeholder="e.g. GitHub" /></label>
        <label>Username / Email<input value={form.username} onChange={e=> set('username', e.target.value)} placeholder="you@example.com" /></label>
        <label>Password
          <div style={{display:'flex', gap:8}}>
            <input value={form.password} onChange={e=> set('password', e.target.value)} placeholder="Password" />
            <button className="btn" type="button" onClick={()=> set('password', genValue)}>Use generated</button>
            <button className="btn" type="button" onClick={onGenerate}>↻ Gen</button>
          </div>
        </label>
        <label>URL<input value={form.url} onChange={e=> set('url', e.target.value)} placeholder="https://example.com" /></label>
        <label>Tags (comma-separated)<input value={form.tags.join(', ')} onChange={e=> set('tags', e.target.value.split(',').map(s=> s.trim()).filter(Boolean))} placeholder="work, personal" /></label>
        <label>TOTP secret (base32, optional)<input value={form.totpSecret||''} onChange={e=> set('totpSecret', e.target.value)} placeholder="JBSWY3DPEHPK3PXP" />
          {form.totpSecret && !isValidBase32Secret(form.totpSecret) && <span style={{color:'var(--danger)', fontSize:'.8rem'}}>Invalid base32 — must be A-Z, 2-7</span>}
        </label>
        <label>Notes<textarea value={form.notes} onChange={e=> set('notes', e.target.value)} rows={3} placeholder="Recovery codes, notes (encrypted)" /></label>
        {err && <div style={{color:'var(--danger)', fontWeight:600}}>{err}</div>}
        <div style={{display:'flex', gap:8, justifyContent:'flex-end'}}>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" onClick={()=> {
            const e = validateEntry(form); if(e){ setErr(e); return }
            onSave({...form, title: form.title.trim()})
          }}>Save (encrypted)</button>
        </div>
        <div className="small">All fields are encrypted with AES-GCM before storage. Plaintext never touches disk.</div>
      </div>
    </div>
  </div>)
}

function ImportCard({importText, setImportText, onImport}:{importText:string; setImportText:(s:string)=>void; onImport:()=>void}){
  return (<div className="card grid">
    <div style={{fontWeight:700}}>Import encrypted vault</div>
    <p className="small">Paste a previously exported <b>encrypted</b> vault JSON. It will overwrite the local vault.</p>
    <textarea value={importText} onChange={e=> setImportText(e.target.value)} rows={4} placeholder='{"version":1,"kdf":{...},"vault":{...}}' className="mono" style={{fontSize:'.8rem'}} />
    <button className="btn" onClick={onImport}>Import encrypted vault</button>
  </div>)
}
