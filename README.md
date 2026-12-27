# WiFiShare

A lightweight, browser-based personal **Wi-Fi file sharing server** for mobile and PC — **no mobile app required**.

## Features
- **Zero-app browser UI** — Responsive dark interface that works on Android, iPhone, Windows, macOS, and Linux.
- **Drag & drop + multi-file upload** with live **speed (MB/s)** and **ETA**, chunked streaming, and auto-retry.
- **Video & audio streaming** with HTTP Range (`206`) support for scrubbing on mobile.
- **Download folders as ZIP** — One-tap archive download for any folder (or the entire root folder).
- **Offline QR code modal** — Pure-Python inline SVG QR generator (no external CDNs).
- **Quick Notes tab** — Share links, text, and snippets between phone and PC.
- **Live auto-refresh** — Syncs changes across connected devices every ~2.5 seconds.
- **Optional PIN protection & `config.json`** — Lock access on shared Wi-Fi networks.
- **HTTPS with local Root CA** — Generates a local Root CA once and auto-renews the server cert if your Wi-Fi IP changes.
- **Windows helpers** — Optional scripts to stop the server or enable auto-start on login.

## Project Structure
```text
wifi-file-share/
├── app/
│   ├── __init__.py
│   └── qr_svg.py              # Offline pure-Python QR code SVG generator
├── scripts/
│   ├── install_autostart.bat  # Add Windows Startup shortcut
│   ├── remove_autostart.bat   # Remove Windows Startup shortcut
│   └── stop_server.bat        # Stop server using .wifishare.pid
├── .gitignore                 # Keeps certs, PIN config, and shared files private
├── config.example.json        # Example configuration template
├── LICENSE                    # MIT License
├── README.md
├── requirements.txt           # Optional: cryptography (for HTTPS mode)
├── server.py                  # Main server and embedded web UI
└── start.bat                  # One-click Windows launcher
```

## Quick Start
1. Clone or download this repository.
2. *(Optional for HTTPS)* Install `cryptography`:
   ```powershell
   pip install -r requirements.txt
   ```
3. Copy `config.example.json` to `config.json` (or just start the server — it creates `config.json` automatically).
4. Double-click **`start.bat`** (or run `python server.py`).
5. Click **QR / Setup** in your PC browser and scan the QR code with your phone.

## Configuration (`config.json`)
```json
{
  "port": 8000,
  "dir": "shared_files",
  "pin": "",
  "https": true
}
```
- Set `"pin": "1234"` to protect access with a PIN.
- Set `"https": false` if you prefer plain `http://` on a trusted home network.
- CLI flags (`--port`, `--dir`, `--pin`, `--https`, `--no-https`) always override `config.json`.

## Remove the Browser HTTPS Warning
1. Open the web UI and click **QR / Setup → Download Trust Certificate** (`WiFiShare-Root-CA.pem`).
2. **Android:** Settings → Security → Encryption & credentials → Install a certificate → CA certificate.
3. **iPhone:** Install the downloaded profile, then Settings → General → About → Certificate Trust Settings → enable **WiFiShare Local Root CA**.
4. **Windows:** Double-click `.certs/ca.pem` → Install Certificate → Local Machine → **Trusted Root Certification Authorities**.

## Windows Scripts
- `scripts\stop_server.bat` — Stop the running server (or press `Ctrl+C` in the server window).
- `scripts\install_autostart.bat` — Launch WiFiShare automatically on Windows login.
- `scripts\remove_autostart.bat` — Remove the auto-start shortcut.

## License
MIT — see [LICENSE](LICENSE).
