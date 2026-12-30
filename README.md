# Direct Tunnel

**Zero Storage. Straight to Your Device.**

Send large files, videos, and backups directly between laptops and phones right in your browser — no signup, no cloud storage, and no software to install.

**Live App:** [direct-tunnel.onrender.com](https://direct-tunnel.onrender.com)

---

## How to Use

1. Open **[direct-tunnel.onrender.com](https://direct-tunnel.onrender.com)**.
2. **Sender:** Stay on **Send** → click **Create** → share the link (or room code) → drop your files.
3. **Receiver:** Open the link (or switch to **Receive** and enter the room code) → click **Accept & Save**.

## How It Works

```text
Sender Browser ──(Encrypted P2P / Zero-Storage Relay)──► Receiver Browser
                        (0 bytes saved on server)
```

1. **Private Pairing:** Creating a room generates a random room link (`#k=...` keeps the encryption key inside your browser — never sent to the server) or an 8-character code using ephemeral ECDH key exchange with matching verification icons on both screens.
2. **Direct Fast Path (WebRTC P2P):** Both devices try to connect directly to each other first — bypassing the server completely for maximum speed (especially on the same Wi-Fi).
3. **Zero-Storage Relay Fallback:** If a strict mobile network or firewall blocks P2P, encrypted chunks stream through a bounded in-memory WebSocket relay directly to the receiver. Nothing is ever written to disk on the server.
4. **Smart Compression & Verification:** Compressible files (like `.sql`, `.csv`, `.json`, `.txt`) are auto-compressed before sending, while videos and ZIPs skip compression. Chunks are encrypted with AES-256-GCM and verified before saving.

## Features

- **Zero Cloud Storage:** Files stream directly between devices (WebRTC P2P when possible, or a memory-only relay when a network blocks direct connections). Nothing is saved on the server.
- **End-to-End Encrypted:** On HTTPS, files and metadata are encrypted in your browser with AES-256-GCM before leaving your device. Share links keep the encryption key in the `#` fragment, which browsers never send to the server.
- **Fast on Large Files:** Auto-compresses compressible text/database dumps while skipping already-compressed videos and ZIP files. Supports direct-to-disk saving on desktop Chrome/Edge and streaming downloads on mobile Safari/Firefox.
- **Pause, Resume & Integrity Check:** Both sender and receiver can pause/resume, and completed transfers are verified automatically.

## Run Locally

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python tunnel.py
```

## Self-Host (Docker / Render)

- Deploy directly on **Render** using the included `render.yaml` Blueprint.
- Or build and run with `Dockerfile` behind HTTPS (see `Caddyfile`).
