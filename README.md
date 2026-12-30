# Direct Tunnel

**Zero Storage. Straight to Your Device.**

Hybrid **WebRTC DataChannel P2P** with automatic fallback to a **Zero-Storage AES-256-GCM WebSocket Binary Relay** (`ws_per_message_deflate=False`). Nothing is stored on any cloud server.

## Deploy to Render Free (No Credit Card, Singapore Region)

1. Push this folder to a **GitHub repository**.
2. Go to [render.com](https://render.com) → **New → Blueprint** (or **New → Web Service → Docker**).
3. Select your repo (`render.yaml` auto-configures `region: singapore`, `plan: free`, `healthCheckPath: /health`, `FORWARDED_ALLOW_IPS: "*"`).
4. Click **Deploy** — you get a permanent HTTPS URL with **zero browser warning screen** and full SEO (`robots.txt`, `sitemap.xml`, OpenGraph preview tags).

> **Render Free Tier Note:** Hobby (Free) workspaces include **5 GB/month** outbound bandwidth and sleep after 15 min idle (~30–60s wake-up, handled automatically with `"Waking server…"` retry). Transfers that connect via **WebRTC P2P Direct** bypass Render and use **0 GB** of your quota!

## Run Locally

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python tunnel.py
```

For same-Wi-Fi plain HTTP testing:
```bash
.venv/bin/python tunnel.py --port 8080 --insecure-lan
```
*(Browsers disable WebCrypto E2EE, Wake Lock, and `showSaveFilePicker` on plain `http://192.168.x.x`.)*

## Security & Architecture Highlights

- **Zero-Knowledge E2EE:** Link keys stay inside the `#k=` URL fragment (never sent to the server). Manual 8-char Base32 codes use ephemeral ECDH P-256 + matching 4-emoji SAS + mandatory Receiver Accept.
- **Unique Per-File Nonces + Encrypted Metadata:** Dedicated HKDF `chunkKey` (XOR `transferId` into 8B prefix + 4B `chunkIndex`) and `ctrlKey` (random 12B IV encrypting filenames/manifests).
- **Real Integrity Verification:** Flat Merkle SHA-256 verified before saving (`✓ Verified`).
- **Hardened Server:** Strict pre-accept `Origin` & scheme check, non-blocking `OrderedDict` rate limiting, 5-try burn-on-failure, zero `'unsafe-inline'` CSP, RFC 5987 UTF-8 safe `Content-Disposition`, and bounded memory caps tuned for 512 MB RAM.
- **Optional VPS (Oracle Cloud / EC2):** Use the included `Caddyfile` with `flush_interval -1` and enable TCP BBR + 32 MB socket buffers in `/etc/sysctl.conf`.
