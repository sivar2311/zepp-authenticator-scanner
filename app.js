// Scanner-Webseite: QR-Code lesen, prüfen, verschlüsseln und in den Briefkasten (ntfy.sh) legen.
// Schlüssel und Briefkasten-Name kommen aus dem Teil der Adresse hinter '#', der nie an einen Server geht.
import { parseInput } from './otp.js'
import { seal, b64urlDecode, randomBytes } from './seal.js'

const NTFY = 'https://ntfy.sh'
const $ = (id) => document.getElementById(id)

function readSession() {
  const params = new URLSearchParams(location.hash.slice(1))
  const k = params.get('k')
  const t = params.get('t')
  // Schlüssel sofort aus Adresszeile und Verlauf entfernen
  history.replaceState(null, '', location.pathname)
  if (!k || !t || !/^zauth_[A-Za-z0-9_-]{22}$/.test(t)) return null
  try {
    const key = b64urlDecode(k)
    return key.length === 32 ? { key, topic: t } : null
  } catch (e) {
    return null
  }
}

const session = readSession()
const sent = new Set()

function status(kind, text) {
  const el = $('status')
  el.className = 'status ' + kind
  el.textContent = text
}

function accountName(a) {
  return a.issuer && a.label ? a.issuer + ' (' + a.label + ')' : a.issuer || a.label
}

async function handle(text) {
  if (sent.has(text)) return
  let parsed
  try {
    parsed = parseInput(text)
  } catch (e) {
    status('err', 'Kein Authenticator-QR-Code: ' + e.message)
    return
  }
  sent.add(text)
  status('busy', 'Wird übertragen …')
  try {
    const res = await fetch(NTFY + '/' + session.topic, {
      method: 'POST',
      body: seal(session.key, text, randomBytes(16)),
      referrerPolicy: 'no-referrer'
    })
    if (!res.ok) throw new Error('HTTP ' + res.status)
  } catch (e) {
    sent.delete(text)
    status('err', 'Übertragung fehlgeschlagen (' + e.message + '). Bitte erneut versuchen.')
    return
  }
  const names = parsed.accounts.map(accountName)
  names.forEach((n) => {
    const li = document.createElement('li')
    li.textContent = n
    $('list').appendChild(li)
  })
  $('done').classList.remove('hidden')
  let msg = names.length === 1 ? names[0] + ' übertragen' : names.length + ' Konten übertragen'
  if (parsed.skipped.length) msg += ' – nicht unterstützt: ' + parsed.skipped.join(', ')
  status('ok', msg + '. Zurück zur Zepp App wechseln.')
}

// QR-Code in einem Ausschnitt (sx, sy, sw, sh) suchen; auf höchstens max Pixel rechnen
function decode(source, sx, sy, sw, sh, max) {
  const canvas = $('canvas')
  const scale = Math.min(1, max / Math.max(sw, sh))
  canvas.width = Math.round(sw * scale)
  canvas.height = Math.round(sh * scale)
  const g = canvas.getContext('2d', { willReadFrequently: true })
  g.drawImage(source, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height)
  const img = g.getImageData(0, 0, canvas.width, canvas.height)
  const code = window.jsQR(img.data, img.width, img.height, { inversionAttempts: 'attemptBoth' })
  return code ? code.data : null
}

// Fotos: ganzes Bild, dann vergrößerte Ausschnitte aus der Mitte (QR-Code ist im Foto oft klein)
function decodeImage(img) {
  const w = img.naturalWidth
  const h = img.naturalHeight
  for (const part of [1, 0.6, 0.4]) {
    const sw = w * part
    const sh = h * part
    const text = decode(img, (w - sw) / 2, (h - sh) / 2, sw, sh, 1600)
    if (text) return text
  }
  return null
}

// Live-Kamera nur als Zusatz: In der Zepp App ist sie gesperrt, in Safari geht sie
let stream = null
async function startCamera() {
  if (stream) return stopCamera()
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false })
  } catch (e) {
    $('live').classList.add('hidden')
    status('err', 'Live-Kamera ist hier nicht erlaubt. Nutze „Foto vom QR-Code aufnehmen“.')
    return
  }
  const video = $('video')
  video.srcObject = stream
  video.classList.remove('hidden')
  await video.play()
  $('camera').textContent = 'Live-Kamera stoppen'
  $('camera-hint').textContent = 'QR-Code in den Rahmen halten'
  const tick = () => {
    if (!stream) return
    if (video.readyState >= 2) {
      const text = decode(video, 0, 0, video.videoWidth, video.videoHeight, 1200)
      if (text) handle(text)
    }
    setTimeout(tick, 250)
  }
  tick()
}

function stopCamera() {
  if (stream) stream.getTracks().forEach((t) => t.stop())
  stream = null
  $('video').srcObject = null
  $('video').classList.add('hidden')
  $('camera').textContent = 'Live-Kamera starten'
  $('camera-hint').textContent = 'Live-Kamera ist aus'
}

async function fromFile(input) {
  const file = input.files[0]
  if (!file) return
  status('busy', 'Bild wird gelesen …')
  const url = URL.createObjectURL(file)
  try {
    // onload statt img.decode(): decode() kommt in manchen eingebetteten Browsern nie zurück
    const img = await new Promise((resolve, reject) => {
      const i = new Image()
      i.onload = () => resolve(i)
      i.onerror = reject
      i.src = url
    })
    const text = decodeImage(img)
    if (text) await handle(text)
    else status('err', 'Kein QR-Code erkannt. Fotografiere ihn näher und gerade von vorn, oder schneide den Screenshot zu.')
  } catch (e) {
    status('err', 'Bild konnte nicht gelesen werden.')
  } finally {
    URL.revokeObjectURL(url)
    input.value = ''
  }
}

if (!session) {
  $('missing').classList.remove('hidden')
} else {
  $('scanner').classList.remove('hidden')
  $('photo').addEventListener('change', (e) => fromFile(e.target))
  $('file').addEventListener('change', (e) => fromFile(e.target))
  if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
    $('live').classList.remove('hidden')
    $('camera').addEventListener('click', startCamera)
  }
  document.addEventListener('visibilitychange', () => document.hidden && stopCamera())
}
