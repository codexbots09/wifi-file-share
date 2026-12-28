# Wifi File Share

A sleek, zero-app **personal Wi-Fi file sharing server** for **Mobile & PC** — built with Python's standard library (Python **3.9+**) and a pure-black monochrome glass UI.

> **100% Local & Private:** Files travel only over your local Wi-Fi router (`LAN`). Nothing is ever uploaded to the cloud or seen by your ISP.

![Wifi File Share UI](assets/preview.jpg)

---

## Key Features

| Feature | Description |
| :--- | :--- |
| **Zero-App Browser UI** | Works on Android, iPhone, Windows, macOS, Linux, and Android Termux in any browser. |
| **Files & Folder Upload** | Drag & drop or pick multiple files and nested folders with live **speed (MB/s)** & **ETA**. Atomic name reservation prevents same-name collisions. |
| **Download With or Without ZIP** | Download individual files, **Download All** (without ZIP), or **ZIP** any folder. |
| **⚡ Direct Send (AirDrop-style)** | Send multiple files or folders directly to another online device with **Accept / Decline** popup — nothing saved to `shared_files`. |
| **Direct Transfer History** | **Sent** & **Received** tabs with expandable file lists (`▼ Files`). |
| **Real Folder Saving (Desktop)** | Uses the browser File System Access API on PC Chrome/Edge to save accepted folders directly as real folders (no `.zip`). |
| **Live Auto-Sync** | Detects browser uploads *and* local file changes every ~1.5s + instant sync on tab focus. |
| **Quick Notes** | Share links, text, and snippets between phone and PC. |
| **QR Code (Terminal & Web)** | Pure-Python offline SVG QR modal + scannable Unicode QR code right inside the terminal. |
| **HTTPS + Local Root CA** | Auto-generates a local Root CA (`.certs/ca.pem`) with `NameConstraints` (private IPs + `localhost`) and auto-renews server certs on IP change or near expiry (`< 30 days`). |
| **PIN Lock (Per-Boot)** | Optional PIN in `config.json` with `HttpOnly; SameSite=Strict` session cookies, brute-force rate limiting (`429`), and automatic reset on every server restart. |
| **One-Click Auto Setup** | `start.bat` / `start.sh` auto-install `cryptography` on first run (and suggest `pkg install python-cryptography` on Termux). |

---

## How It Works (Architecture)

```mermaid
flowchart LR
    Phone["📱 Mobile Browser"] <-->|"HTTPS (TLS) over Local Wi-Fi"| Server["🖥️ Wifi File Share (server.py)"]
    PC["💻 PC Browser"] <-->|"HTTPS (TLS) / localhost"| Server
    Server -->|"Files Tab"| Disk["📁 shared_files/"]
    Server -->|"Direct Send Tab"| Relay["⚡ .direct_temp/ (auto-cleaned)"]
    Server -->|"Quick Notes Tab"| Notes["📝 .shared_notes.json"]
```

### Direct Send Flow (Multi-File & Folder with Accept/Decline)

```mermaid
sequenceDiagram
    participant S as 📱 Sender
    participant H as 🖥️ Wifi File Share
    participant R as 💻 Receiver

    S->>H: Select device -> Send Files / Send Folder (signed device token)
    H-->>R: Instant "Incoming Files" modal (file list + sizes)
    alt Receiver clicks Accept & Download
        R->>H: POST /api/direct/respond (accept)
        H-->>R: Streams files (or real folder via Directory Picker)
        Note over H: Server auto-deletes temp files after all files finish sending
    else Receiver clicks Decline
        R->>H: POST /api/direct/respond (decline)
        Note over H: Temp files deleted & sender sees "Declined ✕"
    end
```

---

## Terminal Dashboard Preview

When you start the server, it prints a monochrome side-by-side dashboard with a scannable QR code, URLs, and clean live activity logs:

```text
  ╭────────────────────────────────────────────────────────────────────────╮
  │  Wifi File Share  |  Personal Wi-Fi File Server         HTTPS ONLINE   │
  ╰────────────────────────────────────────────────────────────────────────╯
  [QR CODE]    Connect Phone / Other Devices
               Mobile URL    :  https://192.168.29.7:8000
               This PC       :  https://localhost:8000

               Shared Folder :  .../shared_files
               PIN Lock      :  ON (813813)
               Clear on Start:  OFF

  ── Live Activity ───────────────────────────────────────────────────────
  [12:15:32] 127.0.0.1       [OK] Opened WiFiShare UI
  [12:15:37] 127.0.0.1       "POST /api/login HTTP/1.1" 200 -
  [12:16:04] 192.168.29.90   [UP] Uploaded file
  [12:16:15] 192.168.29.90   [>>] Direct send file
```

---

## Quick Start

**Requirements:** Python **3.9+** (standard library only for `--no-https`; optional `cryptography` for HTTPS mode).

### Windows
Double-click **`start.bat`** — it automatically checks Python 3, installs `requirements.txt` on first run (if needed), and starts the server.

### macOS & Linux
```bash
chmod +x start.sh
./start.sh
```
*(Or run `python3 server.py` directly. Pass `--no-https` to run in plain HTTP mode with zero dependencies.)*

### Android (Termux)
```bash
pkg install python python-cryptography
chmod +x start.sh
./start.sh
```
*(If `cryptography` is unavailable, run `python server.py --no-https` for plain HTTP mode.)*

### Connect Your Phone
1. Make sure your phone and PC are on the **same Wi-Fi network**.
2. Scan the QR code shown in the terminal (or click **QR / Setup** in the PC browser).
3. If using HTTPS for the first time, tap **Advanced → Proceed** (or install the Root CA certificate below).

---

## Project Structure

```text
wifi-file-share/
├── app/
│   ├── __init__.py
│   └── qr_svg.py              # Offline pure-Python SVG & terminal QR generator
├── assets/
│   └── preview.jpg            # Web UI preview screenshot
├── scripts/
│   ├── install_autostart.bat  # Add Windows Startup shortcut
│   ├── remove_autostart.bat   # Remove Windows Startup shortcut
│   └── stop_server.bat        # Safely verify & stop server using .wifishare.pid
├── .gitignore                 # Keeps certs, PIN config, temp & shared files private
├── config.example.json        # Configuration template
├── LICENSE                    # MIT License
├── README.md
├── requirements.txt           # Optional: cryptography (for HTTPS mode)
├── server.py                  # Main HTTP/HTTPS server & embedded UI
├── start.bat                  # One-click Windows launcher (auto-setup)
└── start.sh                   # Launcher for macOS, Linux & Termux (auto-setup)
```

---

## Configuration (`config.json`)

Created automatically on first launch (or copy `config.example.json` to `config.json`):

```json
{
  "port": 8000,
  "dir": "shared_files",
  "pin": "",
  "https": true,
  "clear_on_start": false,
  "min_free_mb": 100
}
```

| Key | Default | What It Does |
| :--- | :--- | :--- |
| `port` | `8000` | Server port (`https://<ip>:8000`). |
| `dir` | `"shared_files"` | Folder used by the **Files** tab. |
| `pin` | `""` | Set e.g. `"1234"` to lock access. Uses `HttpOnly; SameSite=Strict` session cookies and re-prompts on every server restart. |
| `https` | `true` | Enables TLS encryption using a local Root CA (`NameConstraints` restricted to private IPs & `localhost`). |
| `clear_on_start` | `false` | Set `true` to automatically empty `shared_files` every time the server starts. |
| `min_free_mb` | `100` | Minimum free disk space (in MB) to preserve during uploads (`507 Insufficient Storage` if low). |

CLI flags always override `config.json`:
```bash
python server.py --port 9000 --pin 1234 --dir "/path/to/folder" --clear-on-start --no-clear-on-start --min-free-mb 200 --no-https
```

---

## Remove Browser HTTPS Warning Forever (Optional)

1. Open the web UI and click **QR / Setup → Download Trust Certificate** (`WiFiShare-Root-CA.pem`).
2. **Android:** Settings → Security → Encryption & credentials → Install a certificate → **CA certificate**.
3. **iPhone / iPad:** Install the downloaded profile, then Settings → General → About → Certificate Trust Settings → enable **WiFiShare Local Root CA**.
4. **Windows:** Double-click `.certs/ca.pem` (or rename to `.crt`) → Install Certificate → Local Machine → **Trusted Root Certification Authorities**.

### Replacing an Old Root CA
If you installed a Root CA from an older version (before `NameConstraints` were added):
1. Stop the server and delete the `.certs/` folder inside `wifi-file-share/`.
2. Remove the old **WiFiShare Local Root CA** from your device's trusted certificates.
3. Restart the server to generate the new constrained CA and re-install `WiFiShare-Root-CA.pem`.

---

## Privacy & Security

- **ISP / Internet:** Sees **nothing** — all traffic stays inside your local Wi-Fi router.
- **Session & PIN Protection:**
  - `POST /api/login` issues an `HttpOnly; SameSite=Strict` session cookie (`Secure` when HTTPS is active); sessions reset automatically on server restart.
  - Per-IP exponential rate limiting (`HTTP 429` + `Retry-After`) protects against PIN brute-force attacks, with constant-time `hmac.compare_digest` verification.
  - If HTTPS setup fails while a PIN is configured, the server exits instead of silently downgrading to plain HTTP (unless `--no-https` is passed).
- **Cross-Site & Direct Send Safety:**
  - Rejects foreign `Origin` headers on `POST`/`DELETE` and unknown `Host` headers (DNS rebinding protection).
  - Direct Send devices use server-signed tokens (`wifishare_device` / `X-Device-Token`); only the sender can add files and only the receiver can download after accepting.
  - Private keys are restricted to `0600` permissions, and newly generated Root CAs include `NameConstraints` limited to private IP ranges and `localhost`.
- **Reliability:** Non-blocking per-connection TLS handshakes with socket timeouts, atomic same-name upload reservation with partial-file cleanup on failure, and configurable `min_free_mb` disk space checks.
- **GitHub Safety:** `.gitignore` automatically excludes `.certs/`, `config.json`, `shared_files/`, `.direct_temp/`, `.shared_notes.json`, and `.wifishare.pid`.

## License
MIT — see [LICENSE](LICENSE).
