/**
 * XSS helpers — treat every vault field as untrusted.
 * React already escapes text nodes; these helpers cover edge cases.
 */

// React does escaping by default — never use dangerouslySetInnerHTML with vault data.
// This sanitizer strips tags if you ever need to render notes as text.
export function stripHtml(s: string): string {
  return s.replace(/<[^>]*>/g, '')
}

export function escapeHtml(s: string): string {
  return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;')
}

// Validate URL protocol to prevent javascript: payloads
export function safeUrl(url: string): string | null {
  if (!url) return null
  try {
    const u = new URL(url)
    if (!['http:','https:'].includes(u.protocol)) return null
    return u.toString()
  } catch { return null }
}
