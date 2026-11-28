// TOTP-Kern ohne Abhängigkeiten: SHA-1, SHA-256, HMAC, Base32, Base64,
// otpauth:// und otpauth-migration:// (Google-Authenticator-Export).
// Läuft auf der Uhr, in der Settings App (Zepp App) und in Node (Tests).

export const ALGORITHMS = ['SHA1', 'SHA256']

// ---------- Bytes ----------
// Bytes sind normale Arrays mit Werten 0..255: Die Settings App in der Zepp App
// kennt kein Uint8Array. Alle Schreibzugriffe maskieren deshalb mit & 255.

function zeros(n) {
  const a = new Array(n)
  for (let i = 0; i < n; i++) a[i] = 0
  return a
}

export function utf8Encode(str) {
  const out = []
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i)
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < str.length) {
      c = 0x10000 + ((c - 0xd800) << 10) + (str.charCodeAt(++i) - 0xdc00)
    }
    if (c < 0x80) out.push(c)
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63))
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63))
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63))
  }
  return out
}

export function utf8Decode(bytes) {
  let s = ''
  for (let i = 0; i < bytes.length; ) {
    const b = bytes[i++]
    let c
    if (b < 0x80) c = b
    else if (b < 0xe0) c = ((b & 31) << 6) | (bytes[i++] & 63)
    else if (b < 0xf0) c = ((b & 15) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63)
    else c = ((b & 7) << 18) | ((bytes[i++] & 63) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63)
    if (c >= 0x10000) {
      c -= 0x10000
      s += String.fromCharCode(0xd800 + (c >> 10), 0xdc00 + (c & 1023))
    } else s += String.fromCharCode(c)
  }
  return s
}

function toHex(bytes) {
  let s = ''
  for (let i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16)
  return s
}

// Nachricht auf 64-Byte-Blöcke auffüllen (gemeinsam für SHA-1 und SHA-256)
function padMessage(bytes) {
  const len = bytes.length
  const total = ((len + 9 + 63) >> 6) << 6
  const m = zeros(total)
  for (let i = 0; i < len; i++) m[i] = bytes[i] & 255
  m[len] = 0x80
  const hi = Math.floor(len / 0x20000000)
  const lo = (len * 8) >>> 0
  m[total - 8] = (hi >>> 24) & 255
  m[total - 7] = (hi >>> 16) & 255
  m[total - 6] = (hi >>> 8) & 255
  m[total - 5] = hi & 255
  m[total - 4] = (lo >>> 24) & 255
  m[total - 3] = (lo >>> 16) & 255
  m[total - 2] = (lo >>> 8) & 255
  m[total - 1] = lo & 255
  return m
}

function wordsToBytes(words) {
  const out = zeros(words.length * 4)
  for (let i = 0; i < words.length; i++) {
    out[i * 4] = (words[i] >>> 24) & 255
    out[i * 4 + 1] = (words[i] >>> 16) & 255
    out[i * 4 + 2] = (words[i] >>> 8) & 255
    out[i * 4 + 3] = words[i] & 255
  }
  return out
}

// ---------- SHA-1 ----------

export function sha1(bytes) {
  const m = padMessage(bytes)
  const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
  const w = new Array(80)
  for (let off = 0; off < m.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4
      w[i] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3]
    }
    for (let i = 16; i < 80; i++) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]
      w[i] = (x << 1) | (x >>> 31)
    }
    let [a, b, c, d, e] = h
    for (let i = 0; i < 80; i++) {
      let f, k
      if (i < 20) (f = (b & c) | (~b & d)), (k = 0x5a827999)
      else if (i < 40) (f = b ^ c ^ d), (k = 0x6ed9eba1)
      else if (i < 60) (f = (b & c) | (b & d) | (c & d)), (k = 0x8f1bbcdc)
      else (f = b ^ c ^ d), (k = 0xca62c1d6)
      const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0
      e = d
      d = c
      c = (b << 30) | (b >>> 2)
      b = a
      a = t
    }
    h[0] = (h[0] + a) | 0
    h[1] = (h[1] + b) | 0
    h[2] = (h[2] + c) | 0
    h[3] = (h[3] + d) | 0
    h[4] = (h[4] + e) | 0
  }
  return wordsToBytes(h)
}

// ---------- SHA-256 ----------

const K256 = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

export function sha256(bytes) {
  const m = padMessage(bytes)
  const h = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]
  const w = new Array(64)
  const ror = (x, n) => (x >>> n) | (x << (32 - n))
  for (let off = 0; off < m.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4
      w[i] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3]
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >>> 3)
      const s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >>> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0
    }
    let [a, b, c, d, e, f, g, hh] = h
    for (let i = 0; i < 64; i++) {
      const S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
      const ch = (e & f) ^ (~e & g)
      const t1 = (hh + S1 + ch + K256[i] + w[i]) | 0
      const S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const t2 = (S0 + maj) | 0
      hh = g
      g = f
      f = e
      e = (d + t1) | 0
      d = c
      c = b
      b = a
      a = (t1 + t2) | 0
    }
    h[0] = (h[0] + a) | 0
    h[1] = (h[1] + b) | 0
    h[2] = (h[2] + c) | 0
    h[3] = (h[3] + d) | 0
    h[4] = (h[4] + e) | 0
    h[5] = (h[5] + f) | 0
    h[6] = (h[6] + g) | 0
    h[7] = (h[7] + hh) | 0
  }
  return wordsToBytes(h)
}

export function sha256Hex(str) {
  return toHex(sha256(utf8Encode(str)))
}

// ---------- HMAC ----------

export function hmac(algorithm, key, msg) {
  const hash = algorithm === 'SHA256' ? sha256 : sha1
  if (key.length > 64) key = hash(key)
  const ipad = zeros(64 + msg.length)
  const opad = zeros(64)
  for (let i = 0; i < 64; i++) {
    const k = i < key.length ? key[i] & 255 : 0
    ipad[i] = k ^ 0x36
    opad[i] = k ^ 0x5c
  }
  for (let i = 0; i < msg.length; i++) ipad[64 + i] = msg[i] & 255
  return hash(opad.concat(hash(ipad)))
}

// ---------- Base32 / Base64 ----------

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

export function base32Decode(input) {
  const clean = String(input).toUpperCase().replace(/[\s=-]/g, '')
  if (!clean) throw new Error('Geheimschlüssel ist leer')
  const out = []
  let bits = 0
  let value = 0
  for (let i = 0; i < clean.length; i++) {
    const idx = B32.indexOf(clean[i])
    if (idx < 0) throw new Error('Ungültiges Zeichen im Geheimschlüssel: ' + clean[i])
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
  }
  return out
}

export function base32Encode(bytes) {
  let out = ''
  let bits = 0
  let value = 0
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i]
    bits += 8
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31]
  return out
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

function base64Decode(input) {
  const clean = String(input).replace(/-/g, '+').replace(/_/g, '/').replace(/[^A-Za-z0-9+/]/g, '')
  const out = []
  let bits = 0
  let value = 0
  for (let i = 0; i < clean.length; i++) {
    value = (value << 6) | B64.indexOf(clean[i])
    bits += 6
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
  }
  return out
}

// ---------- TOTP ----------

export function totp(account, timeMs) {
  const period = account.period || 30
  const digits = account.digits || 6
  const counter = Math.floor(timeMs / 1000 / period)
  const msg = zeros(8)
  let hi = Math.floor(counter / 0x100000000)
  let lo = counter >>> 0
  for (let i = 3; i >= 0; i--) {
    msg[i] = hi & 255
    msg[i + 4] = lo & 255
    hi >>>= 8
    lo >>>= 8
  }
  const key = account._key || base32Decode(account.secret)
  const mac = hmac(account.algorithm || 'SHA1', key, msg)
  const o = mac[mac.length - 1] & 15
  const bin =
    ((mac[o] & 0x7f) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3]
  let code = String(bin % Math.pow(10, digits))
  while (code.length < digits) code = '0' + code
  return code
}

// "123456" -> "123 456", "12345678" -> "1234 5678"
export function formatCode(code) {
  const half = Math.ceil(code.length / 2)
  return code.slice(0, half) + ' ' + code.slice(half)
}

// Verbleibende Sekunden im aktuellen Zeitfenster (0 < r <= period)
export function remaining(account, timeMs) {
  const period = (account.period || 30) * 1000
  return (period - (timeMs % period)) / 1000
}

// ---------- Konten anlegen und prüfen ----------

export function makeId() {
  return Date.now().toString(36) + Math.floor(Math.random() * 1e9).toString(36)
}

export function normalizeAccount(input) {
  const issuer = String(input.issuer || '').trim()
  const label = String(input.label || '').trim()
  if (!issuer && !label) throw new Error('Name des Dienstes fehlt')
  const secret = String(input.secret || '').toUpperCase().replace(/[\s=-]/g, '')
  const key = base32Decode(secret)
  if (key.length < 5) throw new Error('Geheimschlüssel ist zu kurz')
  const algorithm = String(input.algorithm || 'SHA1').toUpperCase().replace('-', '')
  if (ALGORITHMS.indexOf(algorithm) < 0) throw new Error('Algorithmus ' + algorithm + ' wird nicht unterstützt')
  const digits = Number(input.digits || 6)
  if (digits < 6 || digits > 8) throw new Error('Nur 6 bis 8 Stellen werden unterstützt')
  const period = Number(input.period || 30)
  if (!(period >= 10 && period <= 300)) throw new Error('Ungültiges Zeitintervall: ' + input.period)
  return { id: input.id || makeId(), issuer, label, secret, algorithm, digits, period }
}

function parseQuery(query) {
  const params = {}
  query.split('&').forEach((pair) => {
    if (!pair) return
    const i = pair.indexOf('=')
    const k = decodeURIComponent((i < 0 ? pair : pair.slice(0, i)).replace(/\+/g, ' ')).toLowerCase()
    params[k] = i < 0 ? '' : decodeURIComponent(pair.slice(i + 1).replace(/\+/g, ' '))
  })
  return params
}

// otpauth://totp/Issuer:konto?secret=...&issuer=...&algorithm=...&digits=...&period=...
export function parseOtpauth(uri) {
  const m = /^otpauth:\/\/([^/]+)\/([^?]*)\??(.*)$/i.exec(uri.trim())
  if (!m) throw new Error('Kein gültiger otpauth://-Link')
  if (m[1].toLowerCase() !== 'totp') throw new Error('Nur TOTP wird unterstützt (kein ' + m[1].toUpperCase() + ')')
  const params = parseQuery(m[3])
  let label = decodeURIComponent(m[2])
  let issuer = params.issuer || ''
  const colon = label.indexOf(':')
  if (colon >= 0) {
    if (!issuer) issuer = label.slice(0, colon)
    label = label.slice(colon + 1)
  }
  return normalizeAccount({
    issuer: issuer.trim(),
    label: label.trim(),
    secret: params.secret,
    algorithm: params.algorithm,
    digits: params.digits,
    period: params.period
  })
}

// Minimaler Protobuf-Leser für den Google-Authenticator-Export
function readProto(bytes) {
  const fields = []
  let i = 0
  const varint = () => {
    let result = 0
    let mul = 1
    for (;;) {
      const b = bytes[i++]
      if (b === undefined) throw new Error('Export-Daten sind beschädigt')
      result += (b & 127) * mul
      if (b < 128) return result
      mul *= 128
    }
  }
  while (i < bytes.length) {
    const tag = varint()
    const field = Math.floor(tag / 8)
    const type = tag & 7
    if (type === 0) fields.push({ field, value: varint() })
    else if (type === 2) {
      const len = varint()
      fields.push({ field, bytes: bytes.slice(i, i + len) })
      i += len
    } else if (type === 1) i += 8
    else if (type === 5) i += 4
    else throw new Error('Export-Daten sind beschädigt')
  }
  return fields
}

// otpauth-migration://offline?data=...
export function parseMigration(uri) {
  const q = uri.indexOf('?')
  const params = parseQuery(q < 0 ? '' : uri.slice(q + 1))
  if (!params.data) throw new Error('Export-Link enthält keine Daten')
  const accounts = []
  const skipped = []
  readProto(base64Decode(params.data))
    .filter((f) => f.field === 1 && f.bytes)
    .forEach((entry) => {
      const p = { algorithm: 1, digits: 1, type: 2 }
      readProto(entry.bytes).forEach((f) => {
        if (f.field === 1) p.secret = base32Encode(f.bytes)
        else if (f.field === 2) p.name = utf8Decode(f.bytes)
        else if (f.field === 3) p.issuer = utf8Decode(f.bytes)
        else if (f.field === 4) p.algorithm = f.value
        else if (f.field === 5) p.digits = f.value
        else if (f.field === 6) p.type = f.value
      })
      let label = p.name || ''
      let issuer = p.issuer || ''
      const colon = label.indexOf(':')
      if (colon >= 0) {
        if (!issuer) issuer = label.slice(0, colon)
        label = label.slice(colon + 1)
      }
      try {
        if (p.type === 1) throw new Error('HOTP')
        accounts.push(
          normalizeAccount({
            issuer: issuer.trim(),
            label: label.trim(),
            secret: p.secret,
            algorithm: { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512', 4: 'MD5' }[p.algorithm],
            digits: p.digits === 2 ? 8 : 6
          })
        )
      } catch (e) {
        skipped.push(issuer || label || '?')
      }
    })
  return { accounts, skipped }
}

function linkName(link) {
  const m = /^otpauth:\/\/[^/]+\/([^?]*)/i.exec(link)
  try {
    return (m && decodeURIComponent(m[1])) || '?'
  } catch (e) {
    return '?'
  }
}

// Beliebigen eingefügten Text auswerten: ein oder mehrere Links.
// Nicht unterstützte Links werden übersprungen; scheitert alles, kommt der erste Fehler.
export function parseInput(text) {
  const accounts = []
  const skipped = []
  let firstError = null
  const links = String(text).match(/otpauth(-migration)?:\/\/\S+/gi)
  if (!links) throw new Error('Kein otpauth://-Link gefunden')
  links.forEach((link) => {
    try {
      if (/^otpauth-migration:/i.test(link)) {
        const r = parseMigration(link)
        r.accounts.forEach((a) => accounts.push(a))
        r.skipped.forEach((s) => skipped.push(s))
      } else {
        accounts.push(parseOtpauth(link))
      }
    } catch (e) {
      if (!firstError) firstError = e
      skipped.push(linkName(link))
    }
  })
  if (!accounts.length && firstError) throw firstError
  return { accounts, skipped }
}
