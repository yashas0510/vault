/**
 * Centralized logging policy — NEVER log secrets.
 * This module is the ONLY place that should call console.* for app logs.
 * It redacts known sensitive keys.
 */
const SENSITIVE_KEYS = new Set(['password','masterPassword','secret','totpSecret','notes','ctB64','ivB64','saltB64','key','token','session'])

function redact(value: unknown): unknown {
  if (value == null) return value
  if (typeof value === 'string') return value.length > 32 ? '[REDACTED]' : value
  if (Array.isArray(value)) return value.map(redact)
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k,v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEYS.has(k)) out[k] = '[REDACTED]'
      else out[k] = redact(v)
    }
    return out
  }
  return value
}

export const logger = {
  info: (msg: string, data?: unknown) => console.info(`[VaultGuard] ${msg}`, data ? redact(data) : ''),
  warn: (msg: string, data?: unknown) => console.warn(`[VaultGuard] ${msg}`, data ? redact(data) : ''),
  error: (msg: string, data?: unknown) => console.error(`[VaultGuard] ${msg}`, data ? redact(data) : ''),
}
