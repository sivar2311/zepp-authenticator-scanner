// Verschlüsselte Übergabe gescannter QR-Codes: Scanner-Webseite → Briefkasten (ntfy.sh) → Side Service.
// Nur Standardbausteine: HMAC-SHA256 als Schlüsselableitung, als Schlüsselstrom (Zähler-Modus)
// und als Prüfsumme (erst verschlüsseln, dann signieren). Läuft ohne Typed Arrays.
//
// Format (base64url): 0x01 | nonce (16) | Geheimtext | Prüfsumme (32)
import { hmac, utf8Encode, utf8Decode } from './otp.js'

const VERSION = 1
const NONCE = 16
const TAG = 32

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

export function b64urlEncode(bytes) {
  let out = ''
  let bits = 0
  let value = 0
  for (let i = 0; i < bytes.length; i++) {
    value = ((value << 8) | bytes[i]) & 0xffffff
    bits += 8
    while (bits >= 6) {
      out += B64URL[(value >>> (bits - 6)) & 63]
      bits -= 6
    }
  }
  if (bits > 0) out += B64URL[(value << (6 - bits)) & 63]
  return out
}

export function b64urlDecode(str) {
  const out = []
  let bits = 0
  let value = 0
  for (let i = 0; i < str.length; i++) {
    const idx = B64URL.indexOf(str[i])
    if (idx < 0) throw new Error('Ungültige Zeichen in den verschlüsselten Daten')
    value = ((value << 6) | idx) & 0xffffff
    bits += 6
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
  }
  return out
}

function label(key, name) {
  return hmac('SHA256', key, utf8Encode('zauth-scan-v1 ' + name))
}

function keystream(encKey, nonce, length) {
  const out = []
  for (let block = 0; out.length < length; block++) {
    const input = nonce.concat([(block >>> 24) & 255, (block >>> 16) & 255, (block >>> 8) & 255, block & 255])
    const chunk = hmac('SHA256', encKey, input)
    for (let i = 0; i < chunk.length && out.length < length; i++) out.push(chunk[i])
  }
  return out
}

function equal(a, b) {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

// key: 32 Byte (Array), text: String, nonce: 16 Zufallsbytes
export function seal(key, text, nonce) {
  if (key.length !== 32 || nonce.length !== NONCE) throw new Error('Schlüssel oder Nonce hat die falsche Länge')
  const plain = utf8Encode(text)
  const ks = keystream(label(key, 'enc'), nonce, plain.length)
  const cipher = plain.map((b, i) => b ^ ks[i])
  const body = [VERSION].concat(nonce, cipher)
  const tag = hmac('SHA256', label(key, 'mac'), body)
  return b64urlEncode(body.concat(tag))
}

export function open(key, sealed) {
  const data = b64urlDecode(String(sealed).trim())
  if (data.length < 1 + NONCE + TAG || data[0] !== VERSION) throw new Error('Unbekanntes Format')
  const body = data.slice(0, data.length - TAG)
  const tag = data.slice(data.length - TAG)
  if (!equal(tag, hmac('SHA256', label(key, 'mac'), body))) throw new Error('Prüfsumme falsch')
  const nonce = body.slice(1, 1 + NONCE)
  const cipher = body.slice(1 + NONCE)
  const ks = keystream(label(key, 'enc'), nonce, cipher.length)
  return utf8Decode(cipher.map((b, i) => b ^ ks[i]))
}

// Zufallsbytes: crypto.getRandomValues, wenn vorhanden (Browser, Node). Sonst – wie in der
// Settings App ohne Typed Arrays – mehrere Quellen gemischt und mit HMAC-SHA256 gestreckt.
let counter = 0
export function randomBytes(n) {
  const g = typeof globalThis !== 'undefined' ? globalThis : {}
  if (g.crypto && g.crypto.getRandomValues && typeof Uint8Array !== 'undefined') {
    return Array.prototype.slice.call(g.crypto.getRandomValues(new Uint8Array(n)))
  }
  let seed = String(Date.now()) + ':' + counter++
  for (let i = 0; i < 64; i++) seed += ':' + Math.random()
  const key = hmac('SHA256', utf8Encode('zauth-random'), utf8Encode(seed))
  const out = []
  for (let block = 0; out.length < n; block++) {
    const chunk = hmac('SHA256', key, utf8Encode(String(block) + ':' + Math.random()))
    for (let i = 0; i < chunk.length && out.length < n; i++) out.push(chunk[i])
  }
  return out
}

// Neue Scan-Sitzung: Schlüssel und Briefkasten-Name (ntfy-Topic, 128 Bit Zufall)
export function newSession() {
  return {
    key: b64urlEncode(randomBytes(32)),
    topic: 'zauth_' + b64urlEncode(randomBytes(16)),
    created: Date.now(),
    since: 'all'
  }
}
