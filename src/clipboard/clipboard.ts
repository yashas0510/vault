/**
 * Clipboard with auto-clear.
 */
export async function copyToClipboard(text: string): Promise<void> {
  if (!text) return
  await navigator.clipboard.writeText(text)
}

export function copyWithAutoClear(text: string, clearAfterMs = 15000, onCleared?: () => void): { cancel: () => void } {
  let cancelled = false
  let timer: number | undefined
  copyToClipboard(text).then(() => {
    if (cancelled) return
    timer = window.setTimeout(async () => {
      try {
        // Only clear if clipboard still contains our value (best-effort)
        const current = await navigator.clipboard.readText().catch(()=> '')
        if (current === text) await navigator.clipboard.writeText('')
      } catch {}
      onCleared?.()
    }, clearAfterMs)
  }).catch(()=>{})
  return { cancel: () => { cancelled = true; if (timer) clearTimeout(timer) } }
}
