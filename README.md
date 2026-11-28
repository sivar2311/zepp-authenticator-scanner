# Authenticator – QR-Code-Scanner

Scanner-Webseite für den TOTP-Authenticator auf Amazfit-Uhren (Zepp OS).
Sie wird aus den Einstellungen der App in der Zepp App geöffnet, liest den QR-Code eines
Dienstes aus einem Foto oder Screenshot und überträgt das Konto verschlüsselt an die Zepp App.
Danach kehrt sie automatisch zur Einstellungsseite zurück. (Eine Live-Kamera gibt es nicht:
Der eingebettete Browser der Zepp App gibt die Kamera nicht frei.)

**Diese Seite wird automatisch aus dem Ordner `scanner/` des App-Projekts erzeugt
(`node tools/build-scanner.mjs`). Änderungen bitte dort machen.**

## Ablauf

1. Die Einstellungen erzeugen pro Besuch einen Zufallsschlüssel (256 Bit) und einen zufälligen
   Briefkasten-Namen (128 Bit) und öffnen diese Seite mit beidem im Teil hinter `#`.
   Dieser Teil wird nie an einen Server gesendet; die Seite entfernt ihn sofort aus der Adresszeile.
2. Die Seite liest den QR-Code lokal (jsQR), verschlüsselt den Inhalt und legt ihn in den
   Briefkasten auf [ntfy.sh](https://ntfy.sh). ntfy.sh sieht nur Geheimtext und löscht ihn nach 12 Stunden.
3. Der Side Service der App holt den Briefkasten ab, entschlüsselt und legt die Konten an.

## Verschlüsselung

HMAC-SHA256 als Schlüsselableitung, als Schlüsselstrom im Zähler-Modus und als Prüfsumme
(erst verschlüsseln, dann signieren). Format: `0x01 | Nonce (16) | Geheimtext | Prüfsumme (32)`, base64url.

## Sicherheit

- Keine Bibliotheken von fremden Servern; alles liegt im Repository unter `vendor/`:
  - [zxing-wasm](https://github.com/Sec-ant/zxing-wasm) 3.1.8 (MIT) mit ZXing-C++ (Apache-2.0) – erkennt auch
    schräg fotografierte, gedrehte und unscharfe QR-Codes; die WASM-Datei wird von dieser Seite geladen, nicht vom CDN
  - [jsQR](https://github.com/cozmo/jsQR) 1.4.0 (Apache-2.0) als Rückfall
  - Zuerst wird der eingebaute `BarcodeDetector` des Browsers versucht, falls vorhanden.
- Content-Security-Policy: Skripte und WASM nur von dieser Seite, Verbindungen nur zu dieser Seite und `https://ntfy.sh`,
  kein Kamerazugriff.
- QR-Inhalte werden nur als Text angezeigt, nie als HTML.
