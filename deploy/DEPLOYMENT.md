# Arham Connect — Server, TURN & Installer Deployment Guide

Created By: **Arham Khan**  
WhatsApp Contact: **+16064126131** (https://wa.me/16064126131)

---

## 1. Local / LAN Testing (Instant)

1. Start the signaling & relay server:
   ```powershell
   & "$env:USERPROFILE\.dotnet\dotnet.exe" run --project src/ArhamConnect.Server --urls "http://0.0.0.0:5080"
   ```
2. Open the companion website in your browser: `http://localhost:5080`
3. Run `ArhamConnect.exe` on **two** Windows 10/11 PCs on the same network (or pass `--server http://YOUR_LAN_IP:5080`).
4. Note: On remote non-localhost servers, uncheck **Enforce HTTPS/TLS for remote signaling servers** ONLY for private LAN testing. Always enable HTTPS/TLS on the public internet.

## 2. Production VPS Deployment (HTTPS + SignalR + Relay + coturn)

### Requirements
- Linux VPS (Ubuntu 22.04/24.04 recommended, 1+ vCPU, 1+ GB RAM)
- Domain pointing to your VPS IP (e.g., `connect.yourdomain.com`, `turn.yourdomain.com`)
- Open firewall ports:
  - `80/tcp`, `443/tcp` (Nginx HTTPS + WSS)
  - `3478/tcp`, `3478/udp` (STUN/TURN)
  - `5349/tcp` (TURNS TLS)
  - `49152-65535/udp` (TURN relay media range)

### Steps
1. Generate a strong shared secret:
   ```bash
   openssl rand -hex 32
   ```
2. Update `deploy/coturn/turnserver.conf` with your domain, public IP, TLS cert paths, and secret.
3. Update `src/ArhamConnect.Server/appsettings.Production.json` (copy from `.example`) with the same `TURN` secret.
4. Obtain TLS certificates using Certbot:
   ```bash
   sudo certbot certonly --nginx -d connect.yourdomain.com -d turn.yourdomain.com
   ```
5. Start the stack with Docker Compose:
   ```bash
   TURN_SHARED_SECRET=<your-secret> docker compose -f deploy/docker-compose.yml up -d --build
   ```
6. Install `deploy/nginx.conf` into `/etc/nginx/sites-available/arhamconnect`, symlink to `sites-enabled`, test (`nginx -t`), and reload Nginx.
7. Verify health: `https://connect.yourdomain.com/api/health`
8. Verify ICE/TURN credential API: `https://connect.yourdomain.com/api/ice-servers?partnerId=123456789`

## 3. Security Notes
- Passwords are **never** transmitted to or stored on the signaling server. Authentication uses PBKDF2-SHA256 (100,000 iterations) + constant-time HMAC-SHA256 challenge-response.
- All screen frames, mouse/keyboard events, clipboard text, chat messages, and file chunks are encrypted end-to-end with **ECDH P-256 + HKDF-SHA256 + AES-256-GCM** with monotonic replay protection.
- The WebSocket relay server only forwards opaque ciphertext and cannot inspect user sessions.
- SQLite stores only non-sensitive device registry and session audit metadata (`data/arhamconnect.db`).

## 4. Building & Signing the Windows Installer
```powershell
powershell -ExecutionPolicy Bypass -File scripts/Build-All.ps1
```
To Authenticode-sign the executable and installer with your code-signing certificate:
```powershell
powershell -ExecutionPolicy Bypass -File installer/Sign-Release.ps1 -CertPath path\to\cert.pfx -CertPassword "YOUR_CERT_PASSWORD"
```
