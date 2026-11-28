// Scanner-Webseite: QR-Code aus einem Foto lesen, prüfen, verschlüsseln und in den Briefkasten (ntfy.sh) legen.
// Schlüssel und Briefkasten-Name kommen aus dem Teil der Adresse hinter '#', der nie an einen Server geht.
import { parseInput } from './otp.js'
import { seal, b64urlDecode, randomBytes } from './seal.js'
import { decodeImage, preload } from './decode.js'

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

// Zurück zur Einstellungsseite der Zepp App, aus der diese Seite geöffnet wurde
function goBack() {
  if (history.length > 1) history.back()
  else window.close()
  // Bleibt die Seite stehen (eingebetteter Browser ohne Verlauf), Hinweis zeigen
  setTimeout(() => $('back-hint').classList.remove('hidden'), 1500)
}

async function handle(text) {
  if (sent.has(text)) {
    status('err', 'Dieser QR-Code wurde bereits übertragen.')
    return
  }
  let parsed
  try {
    parsed = parseInput(text)
  } catch (e) {
    status('err', 'Kein Authenticator-QR-Code: ' + e.message)
    return
  }
  status('busy', 'Wird übertragen …')
  try {
    const res = await fetch(NTFY + '/' + session.topic, {
      method: 'POST',
      body: seal(session.key, text, randomBytes(16)),
      referrerPolicy: 'no-referrer'
    })
    if (!res.ok) throw new Error(res.status === 429 ? 'zu viele Anfragen, bitte kurz warten' : 'HTTP ' + res.status)
  } catch (e) {
    status('err', 'Übertragung fehlgeschlagen (' + e.message + '). Bitte erneut versuchen.')
    return
  }
  sent.add(text)
  const names = parsed.accounts.map(accountName)
  let msg = names.length === 1 ? '✓ ' + names[0] + ' übertragen' : '✓ ' + names.length + ' Konten übertragen'
  if (parsed.skipped.length) msg += ' – nicht unterstützt: ' + parsed.skipped.join(', ')
  status('ok', msg + '. Zurück zur Übersicht …')
  setTimeout(goBack, 1200)
}

async function fromFile(input) {
  const file = input.files[0]
  if (!file) return
  status('busy', 'Foto wird gelesen …')
  const url = URL.createObjectURL(file)
  try {
    // onload statt img.decode(): decode() kommt in manchen eingebetteten Browsern nie zurück
    const img = await new Promise((resolve, reject) => {
      const i = new Image()
      i.onload = () => resolve(i)
      i.onerror = reject
      i.src = url
    })
    const found = await decodeImage(img)
    if (found) {
      console.log('QR-Code erkannt mit ' + found.via)
      await handle(found.text)
    } else {
      status('err', 'Kein QR-Code erkannt. Fotografiere ihn näher und möglichst ohne Spiegelungen.')
    }
  } catch (e) {
    status('err', 'Foto konnte nicht gelesen werden.')
  } finally {
    URL.revokeObjectURL(url)
    input.value = ''
  }
}

if (!session) {
  $('missing').classList.remove('hidden')
} else {
  $('scanner').classList.remove('hidden')
  preload()
  $('file').addEventListener('change', (e) => fromFile(e.target))
}
