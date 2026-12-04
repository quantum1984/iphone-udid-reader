import html
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import uuid
from urllib.parse import urlencode, urlparse

import qrcode
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from qrcode.image.svg import SvgPathImage

app = FastAPI(title="iPhone UDID Reader")


def get_base_url(request: Request) -> str:
    """Ermittelt die öffentliche HTTPS-URL hinter dem Google Cloud Run Proxy."""
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host", request.headers.get("host", request.url.netloc))
    if not host.startswith("localhost") and not host.startswith("127.0.0.1"):
        proto = "https"
    return f"{proto}://{host}"


def generate_qr_svg(url: str) -> str:
    """Erzeugt einen kompakten SVG-QR-Code ohne zusätzliche Bild-Bibliotheken."""
    img = qrcode.make(url, image_factory=SvgPathImage)
    return img.to_string(encoding="unicode")


def extract_plist_from_pkcs7(data: bytes) -> dict:
    """Extrahiert die eingebettete XML-Plist aus der signierten iOS-POST-Antwort."""
    start = data.find(b"<?xml")
    if start == -1:
        start = data.find(b"<plist")
    end = data.find(b"</plist>")
    if start == -1 or end == -1:
        raise ValueError("Keine gültige Plist im iOS-Callback gefunden.")
    plist_bytes = data[start : end + len(b"</plist>")]
    return plistlib.loads(plist_bytes)


def _load_pem_material(env_pem: str, env_path: str) -> str | None:
    """Lädt PEM-Daten entweder aus einem Dateipfad oder direkt aus einer Env-Variable."""
    path_value = os.environ.get(env_path, "").strip()
    if path_value:
        return Path(path_value).read_text(encoding="utf-8")

    pem_value = os.environ.get(env_pem, "").strip()
    if pem_value:
        return pem_value.replace("\\n", "\n").strip() + "\n"

    return None


def sign_mobileconfig_if_configured(mobileconfig_bytes: bytes) -> bytes:
    """Signiert das .mobileconfig per OpenSSL CMS/PKCS#7, falls Zertifikat & Key konfiguriert sind."""
    cert_pem = _load_pem_material("SIGNING_CERT_PEM", "SIGNING_CERT_PATH")
    key_pem = _load_pem_material("SIGNING_KEY_PEM", "SIGNING_KEY_PATH")

    if not cert_pem and not key_pem:
        return mobileconfig_bytes
    if not cert_pem or not key_pem:
        raise RuntimeError("Unvollständige Signier-Konfiguration: Zertifikat und Private Key werden beide benötigt.")

    chain_pem = _load_pem_material("SIGNING_CHAIN_PEM", "SIGNING_CHAIN_PATH")
    key_pass = os.environ.get("SIGNING_KEY_PASS", "")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        cert_file = tmp / "signer.pem"
        key_file = tmp / "key.pem"
        cert_file.write_text(cert_pem, encoding="utf-8")
        key_file.write_text(key_pem, encoding="utf-8")

        cmd = [
            "openssl",
            "smime",
            "-sign",
            "-signer",
            str(cert_file),
            "-inkey",
            str(key_file),
            "-nodetach",
            "-outform",
            "der",
        ]

        if chain_pem:
            chain_file = tmp / "chain.pem"
            chain_file.write_text(chain_pem, encoding="utf-8")
            cmd.extend(["-certfile", str(chain_file)])

        env = os.environ.copy()
        if key_pass:
            env["OPENSSL_KEY_PASS"] = key_pass
            cmd.extend(["-passin", "env:OPENSSL_KEY_PASS"])

        result = subprocess.run(
            cmd,
            input=mobileconfig_bytes,
            capture_output=True,
            check=True,
            env=env,
        )
        return result.stdout


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
async def index(
    request: Request,
    udid: str | None = None,
    product: str | None = None,
    version: str | None = None,
    serial: str | None = None,
):
    base_url = get_base_url(request)
    qr_svg = generate_qr_svg(base_url)

    result_block = ""
    if udid:
        safe_udid = html.escape(udid)
        safe_product = html.escape(product or "Unbekannt")
        safe_version = html.escape(version or "Unbekannt")
        safe_serial = html.escape(serial or "–")
        result_block = f"""
        <div class="card result">
            <h2>✅ Gerät erfolgreich ausgelesen</h2>
            <p class="label">UDID</p>
            <div class="udid-box" id="udidText">{safe_udid}</div>
            <button class="btn copy-btn" onclick="copyUdid()">UDID kopieren</button>
            <p id="copyMsg" class="copy-msg"></p>
            <div class="meta">
                <div><strong>Modell-ID:</strong> {safe_product}</div>
                <div><strong>iOS-Version:</strong> {safe_version}</div>
                <div><strong>Seriennummer:</strong> {safe_serial}</div>
            </div>
            <a class="reset-link" href="/">Neue Abfrage starten</a>
        </div>
        """

    page = f"""<!DOCTYPE html>
<html lang="de">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>iPhone UDID auslesen</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: #f3f5f9;
            color: #111827;
            margin: 0;
            padding: 24px 16px;
        }}
        .container {{
            max-width: 520px;
            margin: 0 auto;
        }}
        .card {{
            background: #ffffff;
            border-radius: 16px;
            padding: 24px;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.06);
            margin-bottom: 18px;
        }}
        .result {{
            border: 2px solid #10b981;
        }}
        h1 {{ font-size: 1.45rem; margin-top: 0; }}
        h2 {{ font-size: 1.2rem; margin-top: 0; color: #065f46; }}
        .label {{ font-weight: 600; margin-bottom: 6px; }}
        .btn {{
            display: block;
            width: 100%;
            box-sizing: border-box;
            text-align: center;
            background: #007aff;
            color: #ffffff;
            font-weight: 600;
            font-size: 1rem;
            padding: 14px 18px;
            border-radius: 12px;
            text-decoration: none;
            border: none;
            cursor: pointer;
        }}
        .copy-btn {{ background: #10b981; margin-top: 12px; }}
        .udid-box {{
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 0.95rem;
            background: #f3f4f6;
            padding: 12px;
            border-radius: 10px;
            word-break: break-all;
            border: 1px solid #e5e7eb;
        }}
        .copy-msg {{
            font-size: 0.88rem;
            color: #065f46;
            min-height: 1.2em;
            margin: 8px 0 0;
        }}
        .meta {{
            margin-top: 14px;
            font-size: 0.92rem;
            line-height: 1.65;
            background: #f9fafb;
            padding: 12px;
            border-radius: 10px;
        }}
        .reset-link {{
            display: inline-block;
            margin-top: 14px;
            font-size: 0.9rem;
            color: #2563eb;
            text-decoration: none;
        }}
        .hint {{ font-size: 0.85rem; color: #6b7280; margin-top: 12px; }}
        ol {{ padding-left: 20px; line-height: 1.6; margin-bottom: 0; }}
        .qr-box {{
            text-align: center;
            margin-top: 12px;
        }}
        .qr-box svg {{
            width: 170px;
            height: 170px;
        }}
    </style>
</head>
<body>
    <div class="container">
        {result_block}
        <div class="card">
            <h1>📱 iPhone UDID auslesen</h1>
            <p>Öffne diese Seite auf dem iPhone direkt in <strong>Safari</strong> (nicht in WhatsApp/Instagram/Chrome).</p>
            <a class="btn" href="/enroll.mobileconfig">Profil laden &amp; UDID auslesen</a>
            <p class="hint">
                Das temporäre Konfigurationsprofil dient nur dem Auslesen und bleibt danach <strong>nicht</strong> auf dem iPhone installiert.
            </p>
            <ol>
                <li>Auf den blauen Button tippen und Download <strong>Zulassen</strong>.</li>
                <li>Am iPhone <strong>Einstellungen → Profil geladen → Installieren</strong> wählen.</li>
                <li>Nach dem automatischen Rücksprung erscheint die UDID hier oben.</li>
            </ol>
        </div>

        <div class="card qr-box">
            <strong>Du bist gerade am PC/Mac?</strong>
            <p class="hint">Scanne diesen Code mit der iPhone-Kamera, um die Seite direkt in Safari zu öffnen:</p>
            {qr_svg}
        </div>
    </div>
    <script>
        function copyUdid() {{
            const text = document.getElementById("udidText").innerText;
            navigator.clipboard.writeText(text).then(() => {{
                document.getElementById("copyMsg").innerText = "✓ UDID in die Zwischenablage kopiert!";
            }});
        }}
    </script>
</body>
</html>"""
    return HTMLResponse(content=page)


@app.get("/enroll.mobileconfig")
async def download_mobileconfig(request: Request):
    """Erstellt und liefert das Apple Profile-Service-Profil."""
    base_url = get_base_url(request)
    callback_url = html.escape(f"{base_url}/callback", quote=False)
    payload_uuid = str(uuid.uuid4()).upper()
    domain = urlparse(base_url).hostname or "udid-reader.local"

    mobileconfig = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <dict>
        <key>URL</key>
        <string>{callback_url}</string>
        <key>DeviceAttributes</key>
        <array>
            <string>UDID</string>
            <string>PRODUCT</string>
            <string>VERSION</string>
            <string>SERIAL</string>
        </array>
    </dict>
    <key>PayloadOrganization</key>
    <string>{html.escape(domain)}</string>
    <key>PayloadDisplayName</key>
    <string>UDID Auslesen</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
    <key>PayloadUUID</key>
    <string>{payload_uuid}</string>
    <key>PayloadIdentifier</key>
    <string>app.udid.profile-service</string>
    <key>PayloadDescription</key>
    <string>Temporäres Profil zum Auslesen der Geräte-UDID.</string>
    <key>PayloadType</key>
    <string>Profile Service</string>
</dict>
</plist>"""

    try:
        payload_bytes = sign_mobileconfig_if_configured(mobileconfig.encode("utf-8"))
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        raise HTTPException(status_code=500, detail=f"Fehler beim Signieren des Profils: {exc}") from exc

    return Response(
        content=payload_bytes,
        media_type="application/x-apple-aspen-config",
        headers={
            "Content-Disposition": 'attachment; filename="udid.mobileconfig"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/callback")
async def ios_callback(request: Request):
    """Empfängt den POST-Request von iOS und antwortet zwingend mit HTTP 301."""
    body = await request.body()
    if not body:
        raise HTTPException(status_code=400, detail="Leerer Request-Body.")

    try:
        device_info = extract_plist_from_pkcs7(body)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Fehler beim Plist-Parsing: {exc}") from exc

    base_url = get_base_url(request)
    params = {
        "udid": device_info.get("UDID", ""),
        "product": device_info.get("PRODUCT", ""),
        "version": device_info.get("VERSION", ""),
        "serial": device_info.get("SERIAL", ""),
    }
    target_url = f"{base_url}/?{urlencode(params)}"

    # iOS verlangt bei Profile Service zwingend Status 301
    return RedirectResponse(url=target_url, status_code=301)
