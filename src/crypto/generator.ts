/**
 * CSPRNG password generator — uses crypto.getRandomValues only.
 * No Math.random().
 */
import { secureRandomInt } from './random'

const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
const NUMS = '0123456789'
const SYMS = '!@#$%^&*()_+-=[]{}|;:,.<>?/~`'
const AMBIGUOUS = 'Il1O0o'

export type GeneratorOptions = {
  length: number
  lowercase: boolean
  uppercase: boolean
  numbers: boolean
  symbols: boolean
  excludeAmbiguous: boolean
}

export const DEFAULT_GENERATOR_OPTIONS: GeneratorOptions = {
  length: 20,
  lowercase: true,
  uppercase: true,
  numbers: true,
  symbols: true,
  excludeAmbiguous: false,
}

function buildCharset(opts: GeneratorOptions): string {
  let s = ''
  if (opts.lowercase) s += LOWER
  if (opts.uppercase) s += UPPER
  if (opts.numbers) s += NUMS
  if (opts.symbols) s += SYMS
  if (opts.excludeAmbiguous) {
    for (const ch of AMBIGUOUS) s = s.split(ch).join('')
  }
  return s
}

export function generatePassword(opts: GeneratorOptions = DEFAULT_GENERATOR_OPTIONS): string {
  let charset = buildCharset(opts)
  if (!charset) throw new Error('At least one character set must be enabled')
  const len = Math.max(4, Math.min(128, Math.floor(opts.length)))
  let out = ''
  for (let i = 0; i < len; i++) out += charset[secureRandomInt(charset.length)]
  // Ensure at least one char from each enabled set (shuffle via CSPRNG if needed)
  // Simple enforce: if missing, replace random positions
  const sets: string[] = []
  if (opts.lowercase) sets.push(opts.excludeAmbiguous ? LOWER.split('').filter(c=>!AMBIGUOUS.includes(c)).join('') : LOWER)
  if (opts.uppercase) sets.push(opts.excludeAmbiguous ? UPPER.split('').filter(c=>!AMBIGUOUS.includes(c)).join('') : UPPER)
  if (opts.numbers) sets.push(opts.excludeAmbiguous ? NUMS.split('').filter(c=>!AMBIGUOUS.includes(c)).join('') : NUMS)
  if (opts.symbols) sets.push(SYMS)
  let chars = out.split('')
  for (const set of sets) {
    if (!chars.some(c => set.includes(c))) {
      const pos = secureRandomInt(chars.length)
      chars[pos] = set[secureRandomInt(set.length)]
    }
  }
  // Fisher-Yates shuffle with CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1)
    ;[chars[i], chars[j]] = [chars[j], chars[i]]
  }
  return chars.join('')
}

export function estimateEntropy(opts: GeneratorOptions): number {
  const charset = buildCharset(opts)
  if (!charset.length) return 0
  return Math.log2(charset.length) * opts.length
}
