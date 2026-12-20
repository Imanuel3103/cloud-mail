#!/usr/bin/env bash
set -euo pipefail

BREVO_SMTP_LOGIN="${BREVO_SMTP_LOGIN:-}"
BREVO_SMTP_KEY="${BREVO_SMTP_KEY:-}"

if [ -z "$BREVO_SMTP_LOGIN" ]; then
  read -r -p "Masukkan Brevo SMTP Login (mis. xxx@smtp-brevo.com): " BREVO_SMTP_LOGIN
fi

if [ -z "$BREVO_SMTP_KEY" ]; then
  read -r -s -p "Masukkan Brevo SMTP Key (xsmtpsib-...): " BREVO_SMTP_KEY
  echo
fi

if [ -z "$BREVO_SMTP_LOGIN" ] || [ -z "$BREVO_SMTP_KEY" ]; then
  echo "Error: BREVO_SMTP_LOGIN dan BREVO_SMTP_KEY wajib diisi." >&2
  exit 1
fi

echo "[1/3] Menulis kredensial SASL Postfix ke /etc/postfix/sasl_passwd..."
printf '[smtp-relay.brevo.com]:587 %s:%s\n' "$BREVO_SMTP_LOGIN" "$BREVO_SMTP_KEY" | sudo tee /etc/postfix/sasl_passwd > /dev/null
sudo chmod 600 /etc/postfix/sasl_passwd
sudo postmap /etc/postfix/sasl_passwd

echo "[2/3] Mengatur relayhost Brevo port 587 di Postfix..."
sudo postconf -e 'relayhost = [smtp-relay.brevo.com]:587'
sudo postconf -e 'smtp_sasl_auth_enable = yes'
sudo postconf -e 'smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd'
sudo postconf -e 'smtp_sasl_security_options = noanonymous'
sudo postconf -e 'smtp_sasl_tls_security_options = noanonymous'
sudo postconf -e 'smtp_tls_security_level = encrypt'
sudo postconf -e 'smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt'

echo "[3/3] Restart Postfix dan flush antrean email (postqueue -f)..."
sudo systemctl restart postfix
sudo postqueue -f

echo "Selesai! Cek status antrean dengan: mailq"
