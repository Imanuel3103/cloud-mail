# Cloud Mail SMTP Relay Server (untuk SERVER-IMANUEL)

Layanan ringan FastAPI + `smtplib` untuk menerima permintaan HTTP `POST /send` dari Cloudflare Worker (`cloud-mail`) melalui Cloudflare Tunnel dan meneruskannya ke Postfix lokal (`127.0.0.1:25`).

## 1. Instalasi di SERVER-IMANUEL

```bash
cd /home/imanuel/cloud-mail/relay-server
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt
```

## 2. Konfigurasi `.env`

```bash
cp .env.example .env
# Buat secret acak (gunakan secret yang sama di Cloudflare Worker CUSTOM_MAIL_WEBHOOK_SECRET)
openssl rand -hex 32
nano .env
```

## 3. Jalankan sebagai `systemd` Service

```bash
sudo cp cloud-mail-relay.service /etc/systemd/system/cloud-mail-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now cloud-mail-relay
sudo systemctl status cloud-mail-relay
```

## 4. Hubungkan ke Cloudflare Tunnel (`cloudflared`)

Di dashboard Cloudflare Zero Trust (atau config `cloudflared`), arahkan hostname:
- `mailrelay.imanuel31.my.id` → `http://127.0.0.1:8025`

## 5. Uji Lokal

```bash
curl -s http://127.0.0.1:8025/health
```

## 6. Pengaturan Limit Email (Brevo Free Tier)

`relay-server` menyimpan penghitung penerima (`To + Cc + Bcc`) secara persisten di SQLite (`RATE_LIMIT_DB_PATH`) per hari UTC:
- `DAILY_EMAIL_LIMIT=280` (buffer aman di bawah batas gratis Brevo 300 email/hari; `0` = tanpa batas)
- `HOURLY_EMAIL_LIMIT=0` (`0` = tanpa batas)

Jika batas tercapai, `POST /send` akan mengembalikan `HTTP 429` dan Cloud Mail akan mencatat status gagal dengan pesan limit yang jelas. Cek sisa kuota kapan saja via:
```bash
curl -s -H "Authorization: Bearer <CUSTOM_MAIL_WEBHOOK_SECRET>" http://127.0.0.1:8025/limits
```

## 7. Hubungkan Postfix ke Brevo (`smtp-relay.brevo.com:587`)

```bash
chmod +x setup-brevo-postfix.sh
./setup-brevo-postfix.sh
```
