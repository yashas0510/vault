import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Production CSP: strict, no unsafe-inline in script-src, no unsafe-eval, no frame-ancestors in meta (header-only)
// script-src includes 'wasm-unsafe-eval' — narrow permission for Argon2id WebAssembly.compile (hash-wasm).
// Checked: hash-wasm bundles WASM as base64 and always calls WebAssembly.compile → no precompiled/worker alternative;
// wasm-unsafe-eval is required, unsafe-eval is NOT required and must NOT be added.
const PROD_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"

// Development CSP: allows Vite React Fast Refresh preamble (inline script) + HMR websocket + WASM.
// Development-only reason: @vitejs/plugin-react 6.1.1 injects an inline preamble which violates strict script-src 'self';
// we add 'unsafe-inline' ONLY for dev server and allow ws:/wss: for HMR. WASM permission also needed for Argon2id.
const DEV_CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'"

// frame-ancestors is deliberately NOT in <meta> CSP (ineffective there). It is set via HTTP header.
// We also set X-Frame-Options: DENY for defense-in-depth.
const SECURITY_HEADERS_BASE = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
}

export default defineConfig(({ command }) => {
  const isDev = command === 'serve'

  return {
    plugins: [
      react(),
      // Transform <meta http-equiv="Content-Security-Policy"> per environment.
      // Development gets DEV_CSP (unsafe-inline + ws + wasm-unsafe-eval), production keeps PROD_CSP (wasm-unsafe-eval only).
      // This is explicitly development-only for unsafe-inline; wasm-unsafe-eval is needed in both but intentionally narrow (not unsafe-eval).
      {
        name: 'vaultguard-csp',
        transformIndexHtml(html) {
          const targetCSP = isDev ? DEV_CSP : PROD_CSP
          return html.replace(
            /<meta http-equiv="Content-Security-Policy"[^>]*>/,
            `<meta http-equiv="Content-Security-Policy" content="${targetCSP}">`,
          )
        },
      },
    ],
    server: {
      port: 5173,
      host: true,
      headers: {
        ...SECURITY_HEADERS_BASE,
        // Dev header includes frame-ancestors (effective) and dev-permissive CSP
        'Content-Security-Policy': `${DEV_CSP}; frame-ancestors 'none'`,
      },
    },
    preview: {
      headers: {
        ...SECURITY_HEADERS_BASE,
        // Preview / production header is strict + frame-ancestors via header
        'Content-Security-Policy': `${PROD_CSP}; frame-ancestors 'none'`,
      },
    },
    build: {
      sourcemap: false,
    },
  }
})
