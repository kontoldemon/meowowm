# Installation Guide

Cowrie-X runs as a single async Python 3.11+ process or a single non-root Docker container with **zero required databases, message brokers, or web servers**.

## 1. Docker Compose (Recommended)

```bash
git clone https://github.com/kontoldemon/meowowm.git cowrie-x
cd cowrie-x
docker compose up -d
docker compose logs -f
```

Default ports & persisted volumes:
- `2222/tcp`: SSH + SFTP + SCP honeypot
- `./var/log/cowrie-x/`: `events.jsonl` and `tty/<session_id>/tty.log`
- `./var/lib/cowrie-x/`: Ed25519 host key, `anomaly_model.json`, and `downloads/<sha256>`

## 2. Linux Production Install (systemd + Port 22 Redirect)

Never expose your real management SSH on port 22 alongside a honeypot. Move real OpenSSH to a high port (e.g. `22022`) and redirect public `22/tcp -> 2222/tcp` to Cowrie-X.

### Step A: Create an unprivileged user and install Cowrie-X

```bash
sudo useradd -r -m -s /usr/sbin/nologin cowriex
sudo -u cowriex git clone https://github.com/kontoldemon/meowowm.git /opt/cowrie-x
cd /opt/cowrie-x
sudo -u cowriex python3 -m venv .venv
sudo -u cowriex .venv/bin/pip install --upgrade pip
sudo -u cowriex .venv/bin/pip install -e .
# Optional extras:
# sudo -u cowriex .venv/bin/pip install -e ".[llm,geoip]"
```

### Step B: Create `/etc/systemd/system/cowrie-x.service`

```ini
[Unit]
Description=Cowrie-X AsyncSSH Honeypot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=cowriex
Group=cowriex
WorkingDirectory=/opt/cowrie-x
ExecStart=/opt/cowrie-x/.venv/bin/cowrie-x run -c /opt/cowrie-x/configs/cowrie-x.yaml
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/opt/cowrie-x/var

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cowrie-x
sudo systemctl status cowrie-x
```

### Step C: Redirect Port 22 to 2222 (iptables)

> **Warning:** Confirm your management SSH works on your alternate port (e.g. `22022`) **before** applying port 22 redirection!

```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
```

### Step D: Verify Live Telemetry

```bash
# Test from another machine:
ssh -p 2222 root@<your-sensor-ip>

# Watch live colored events on the sensor:
/opt/cowrie-x/.venv/bin/cowrie-x watch /opt/cowrie-x/var/log/cowrie-x/events.jsonl
```

## 3. Local Development (Windows / macOS / Linux)

```bash
git clone https://github.com/kontoldemon/meowowm.git cowrie-x
cd cowrie-x
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest -v
cowrie-x run
```

## 4. Optional GeoIP2 Setup

1. Download `GeoLite2-City.mmdb` from MaxMind.
2. Install the optional reader: `pip install -e ".[geoip]"`.
3. Set `fingerprinting.geoip_db_path: "/path/to/GeoLite2-City.mmdb"` in `configs/cowrie-x.yaml` (or export `COWRIEX_GEOIP_DB`).
