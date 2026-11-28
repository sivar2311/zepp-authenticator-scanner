// QR-Code in einem Bild finden. Reihenfolge nach Treffsicherheit bei Kamerafotos:
// 1. BarcodeDetector des Browsers (Chrome/Android, gleiche Technik wie Google Lens), wenn vorhanden
// 2. ZXing-C++ als WebAssembly (entzerrt schräge, gedrehte und unscharfe Codes), lokal aus vendor/
// 3. jsQR als Rückfall
// Jede Stufe probiert mehrere Bildgrößen: Verkleinern hilft gegen Moiré bei abfotografierten Bildschirmen.

const SIZES = [1600, 1000, 640]

// WASM von dieser Seite laden (nicht vom CDN, das die Bibliothek sonst nimmt)
let zxingReady = null
function zxing() {
  if (!zxingReady) {
    const Z = window.ZXingWASM
    if (!Z) return Promise.resolve(null)
    zxingReady = Z.prepareZXingModule({
      overrides: {
        locateFile: (path, prefix) => (path.endsWith('.wasm') ? new URL('vendor/' + path, location.href).href : prefix + path)
      },
      fireImmediately: true
    }).then(
      () => Z,
      () => null
    )
  }
  return zxingReady
}

// Bild (Ausschnitt) auf eine Größe skalieren und als ImageData liefern
function pixels(source, sw, sh, max, sx = 0, sy = 0) {
  const scale = Math.min(1, max / Math.max(sw, sh))
  const canvas = document.createElement('canvas')
  canvas.width = Math.max(1, Math.round(sw * scale))
  canvas.height = Math.max(1, Math.round(sh * scale))
  const g = canvas.getContext('2d', { willReadFrequently: true })
  g.imageSmoothingQuality = 'high'
  g.drawImage(source, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height)
  return { canvas, data: g.getImageData(0, 0, canvas.width, canvas.height) }
}

async function withBarcodeDetector(source) {
  if (!('BarcodeDetector' in window)) return null
  try {
    const formats = await window.BarcodeDetector.getSupportedFormats()
    if (!formats.includes('qr_code')) return null
    const found = await new window.BarcodeDetector({ formats: ['qr_code'] }).detect(source)
    return found.length ? found[0].rawValue : null
  } catch (e) {
    return null
  }
}

async function withZxing(imageData) {
  const Z = await zxing()
  if (!Z) return null
  try {
    const results = await Z.readBarcodes(imageData, {
      formats: ['QRCode'],
      tryHarder: true,
      tryRotate: true,
      tryInvert: true,
      tryDownscale: true,
      maxNumberOfSymbols: 1
    })
    const ok = results.find((r) => r.isValid && r.text)
    return ok ? ok.text : null
  } catch (e) {
    return null
  }
}

function withJsqr(imageData) {
  if (!window.jsQR) return null
  const code = window.jsQR(imageData.data, imageData.width, imageData.height, { inversionAttempts: 'attemptBoth' })
  return code ? code.data : null
}

// Für Fotos und Screenshots: gründlich, darf etwas dauern. Liefert { text, via } oder null.
export async function decodeImage(img) {
  const w = img.naturalWidth || img.width
  const h = img.naturalHeight || img.height

  const native = await withBarcodeDetector(img)
  if (native) return { text: native, via: 'BarcodeDetector' }

  for (const size of SIZES) {
    const { data } = pixels(img, w, h, size)
    const text = await withZxing(data)
    if (text) return { text, via: 'ZXing ' + data.width + 'px' }
  }
  // Ausschnitte aus der Mitte, falls der Code im Foto klein ist
  for (const part of [0.6, 0.4]) {
    const sw = w * part
    const sh = h * part
    const { data } = pixels(img, sw, sh, 1600, (w - sw) / 2, (h - sh) / 2)
    const text = (await withZxing(data)) || withJsqr(data)
    if (text) return { text, via: 'Ausschnitt ' + part }
  }
  for (const size of SIZES) {
    const text = withJsqr(pixels(img, w, h, size).data)
    if (text) return { text, via: 'jsQR ' + size + 'px' }
  }
  return null
}

// Für die Live-Kamera: schnell, ein Versuch pro Bild
export function decodeFrame(video) {
  return withJsqr(pixels(video, video.videoWidth, video.videoHeight, 800).data)
}

// ZXing schon im Hintergrund laden, damit das erste Foto nicht warten muss
export function preload() {
  zxing()
}
