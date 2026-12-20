import base64
import binascii
import hmac
import logging
import os
import smtplib
import sqlite3
import threading
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid, parseaddr
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("cloud-mail-relay")

WEBHOOK_SECRET = os.getenv("CUSTOM_MAIL_WEBHOOK_SECRET", "").strip()
SMTP_HOST = os.getenv("SMTP_HOST", "127.0.0.1").strip()
SMTP_PORT = int(os.getenv("SMTP_PORT", "25"))
SMTP_TIMEOUT = int(os.getenv("SMTP_TIMEOUT", "30"))
SMTP_USE_STARTTLS = os.getenv("SMTP_USE_STARTTLS", "false").strip().lower() in ("1", "true", "yes")
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "").strip()
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
DEFAULT_FROM_EMAIL = os.getenv("DEFAULT_FROM_EMAIL", "").strip()
ALLOWED_FROM_DOMAINS = {
    d.strip().lower().lstrip("@")
    for d in os.getenv("ALLOWED_FROM_DOMAINS", "").split(",")
    if d.strip()
}
MAX_ATTACHMENT_BYTES = int(os.getenv("MAX_ATTACHMENT_BYTES", str(25 * 1024 * 1024)))
DAILY_EMAIL_LIMIT = int(os.getenv("DAILY_EMAIL_LIMIT", "280"))
HOURLY_EMAIL_LIMIT = int(os.getenv("HOURLY_EMAIL_LIMIT", "0"))
RATE_LIMIT_DB_PATH = os.getenv(
    "RATE_LIMIT_DB_PATH",
    str(Path(__file__).resolve().parent / "data" / "rate_limit.db"),
)


class RateLimiter:
    """Persistent SQLite daily/hourly recipient counter (UTC buckets)."""

    def __init__(self, db_path: str, daily_limit: int, hourly_limit: int) -> None:
        self.db_path = Path(db_path)
        self.daily_limit = max(0, daily_limit)
        self.hourly_limit = max(0, hourly_limit)
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS usage_counters (bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL)"
            )
            conn.commit()

    @staticmethod
    def _buckets() -> tuple[str, str, str]:
        now = datetime.now(timezone.utc)
        date_str = now.strftime("%Y-%m-%d")
        hour_str = now.strftime("%Y-%m-%dT%H")
        return date_str, f"day:{date_str}", f"hour:{hour_str}"

    @staticmethod
    def _get_count(conn: sqlite3.Connection, key: str) -> int:
        row = conn.execute("SELECT count FROM usage_counters WHERE bucket_key = ?", (key,)).fetchone()
        return int(row[0]) if row else 0

    @staticmethod
    def _add_count(conn: sqlite3.Connection, key: str, delta: int) -> int:
        conn.execute(
            """
            INSERT INTO usage_counters (bucket_key, count) VALUES (?, MAX(0, ?))
            ON CONFLICT(bucket_key) DO UPDATE SET count = MAX(0, usage_counters.count + ?)
            """,
            (key, delta, delta),
        )
        return RateLimiter._get_count(conn, key)

    def get_stats(self) -> dict:
        date_str, day_key, hour_key = self._buckets()
        with self._lock, sqlite3.connect(self.db_path) as conn:
            daily_sent = self._get_count(conn, day_key)
            hourly_sent = self._get_count(conn, hour_key)
        return {
            "date_utc": date_str,
            "daily_limit": self.daily_limit,
            "daily_sent": daily_sent,
            "daily_remaining": max(0, self.daily_limit - daily_sent) if self.daily_limit > 0 else None,
            "hourly_limit": self.hourly_limit,
            "hourly_sent": hourly_sent,
            "hourly_remaining": max(0, self.hourly_limit - hourly_sent) if self.hourly_limit > 0 else None,
        }

    def reserve(self, recipient_count: int) -> dict:
        date_str, day_key, hour_key = self._buckets()
        with self._lock, sqlite3.connect(self.db_path) as conn:
            daily_sent = self._get_count(conn, day_key)
            hourly_sent = self._get_count(conn, hour_key)

            if self.daily_limit > 0 and daily_sent + recipient_count > self.daily_limit:
                raise HTTPException(
                    status_code=429,
                    detail=(
                        f"Daily email limit reached ({daily_sent}/{self.daily_limit} used today UTC {date_str}, "
                        f"requested {recipient_count})"
                    ),
                )
            if self.hourly_limit > 0 and hourly_sent + recipient_count > self.hourly_limit:
                raise HTTPException(
                    status_code=429,
                    detail=(
                        f"Hourly email limit reached ({hourly_sent}/{self.hourly_limit} used this hour, "
                        f"requested {recipient_count})"
                    ),
                )

            self._add_count(conn, day_key, recipient_count)
            self._add_count(conn, hour_key, recipient_count)
            conn.commit()
        return self.get_stats()

    def release(self, recipient_count: int) -> None:
        _, day_key, hour_key = self._buckets()
        with self._lock, sqlite3.connect(self.db_path) as conn:
            self._add_count(conn, day_key, -recipient_count)
            self._add_count(conn, hour_key, -recipient_count)
            conn.commit()


rate_limiter = RateLimiter(RATE_LIMIT_DB_PATH, DAILY_EMAIL_LIMIT, HOURLY_EMAIL_LIMIT)

app = FastAPI(title="Cloud Mail SMTP Relay", version="1.0.0")


class AttachmentPayload(BaseModel):
    filename: str = "attachment"
    content: str
    contentType: str = "application/octet-stream"
    disposition: str = "attachment"
    contentId: Optional[str] = None


class SendEmailPayload(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_email: str = Field(..., alias="from")
    to: List[str] = Field(..., min_length=1)
    subject: str = ""
    text: str = ""
    html: str = ""
    cc: List[str] = Field(default_factory=list)
    bcc: List[str] = Field(default_factory=list)
    replyTo: Optional[str] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    attachments: List[AttachmentPayload] = Field(default_factory=list)


def _reject_crlf(value: str, field_name: str) -> str:
    if "\r" in value or "\n" in value:
        raise HTTPException(status_code=400, detail=f"Invalid newline in {field_name}")
    return value


def _verify_auth(authorization: Optional[str], x_relay_secret: Optional[str]) -> None:
    if not WEBHOOK_SECRET:
        logger.error("CUSTOM_MAIL_WEBHOOK_SECRET is not configured on relay server")
        raise HTTPException(status_code=500, detail="Relay secret is not configured on server")

    token = ""
    if authorization:
        parts = authorization.split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1].strip()
    elif x_relay_secret:
        token = x_relay_secret.strip()

    if not token or not hmac.compare_digest(token, WEBHOOK_SECRET):
        raise HTTPException(status_code=401, detail="Unauthorized")


def _extract_addresses(addresses: List[str], field_name: str) -> List[str]:
    cleaned: List[str] = []
    for raw in addresses:
        _reject_crlf(raw, field_name)
        _, addr = parseaddr(raw.strip())
        if not addr or "@" not in addr:
            raise HTTPException(status_code=400, detail=f"Invalid email address in {field_name}: {raw}")
        cleaned.append(addr)
    return cleaned


@app.get("/health")
def health():
    return {"status": "ok", "smtp": f"{SMTP_HOST}:{SMTP_PORT}", "limits": rate_limiter.get_stats()}


@app.get("/limits")
def limits(
    authorization: Optional[str] = Header(default=None),
    x_relay_secret: Optional[str] = Header(default=None),
):
    _verify_auth(authorization, x_relay_secret)
    return rate_limiter.get_stats()


@app.post("/send")
def send_email(
    payload: SendEmailPayload,
    authorization: Optional[str] = Header(default=None),
    x_relay_secret: Optional[str] = Header(default=None),
):
    _verify_auth(authorization, x_relay_secret)

    _reject_crlf(payload.from_email, "from")
    _reject_crlf(payload.subject, "subject")

    from_name, sender_addr = parseaddr(payload.from_email.strip())
    if not sender_addr or "@" not in sender_addr:
        if DEFAULT_FROM_EMAIL and "@" in DEFAULT_FROM_EMAIL:
            sender_addr = DEFAULT_FROM_EMAIL
        else:
            raise HTTPException(status_code=400, detail="Invalid 'from' email address")

    sender_domain = sender_addr.rsplit("@", 1)[-1].lower()
    if ALLOWED_FROM_DOMAINS and sender_domain not in ALLOWED_FROM_DOMAINS:
        raise HTTPException(status_code=400, detail=f"Sender domain '{sender_domain}' is not allowed")

    to_addrs = _extract_addresses(payload.to, "to")
    cc_addrs = _extract_addresses(payload.cc, "cc")
    bcc_addrs = _extract_addresses(payload.bcc, "bcc")

    all_recipients = list(dict.fromkeys(to_addrs + cc_addrs + bcc_addrs))
    if not all_recipients:
        raise HTTPException(status_code=400, detail="No valid recipients provided")

    msg = EmailMessage()
    msg["From"] = formataddr((from_name, sender_addr)) if from_name else sender_addr
    msg["To"] = ", ".join(to_addrs)
    if cc_addrs:
        msg["Cc"] = ", ".join(cc_addrs)
    if payload.replyTo:
        _reject_crlf(payload.replyTo, "replyTo")
        _, reply_addr = parseaddr(payload.replyTo.strip())
        if not reply_addr or "@" not in reply_addr:
            raise HTTPException(status_code=400, detail="Invalid replyTo email address")
        msg["Reply-To"] = payload.replyTo.strip()

    msg["Subject"] = payload.subject
    msg["Date"] = formatdate(localtime=True)
    message_id = make_msgid(domain=sender_domain)
    msg["Message-ID"] = message_id

    for header_key, header_val in payload.headers.items():
        _reject_crlf(header_key, "headers")
        _reject_crlf(header_val, f"headers[{header_key}]")
        if header_key.lower() in ("in-reply-to", "references"):
            msg[header_key] = header_val

    text_body = payload.text or ""
    html_body = payload.html or ""
    if text_body and html_body:
        msg.set_content(text_body, subtype="plain", charset="utf-8")
        msg.add_alternative(html_body, subtype="html", charset="utf-8")
    elif html_body:
        msg.set_content(html_body, subtype="html", charset="utf-8")
    else:
        msg.set_content(text_body, subtype="plain", charset="utf-8")

    total_attachment_bytes = 0
    for att in payload.attachments:
        _reject_crlf(att.filename, "attachments.filename")
        raw_b64 = att.content.split(",", 1)[-1] if att.content.startswith("data:") else att.content
        try:
            data = base64.b64decode(raw_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid base64 attachment '{att.filename}': {exc}") from exc

        total_attachment_bytes += len(data)
        if total_attachment_bytes > MAX_ATTACHMENT_BYTES:
            raise HTTPException(status_code=400, detail="Total attachment size exceeds limit")

        mime_parts = (att.contentType or "application/octet-stream").split("/", 1)
        maintype = mime_parts[0].strip() if len(mime_parts) == 2 else "application"
        subtype = mime_parts[1].split(";", 1)[0].strip() if len(mime_parts) == 2 else "octet-stream"

        if att.contentId:
            cid = _reject_crlf(att.contentId.strip("<>"), "attachments.contentId")
            msg.add_related(
                data,
                maintype=maintype,
                subtype=subtype,
                cid=f"<{cid}>",
                filename=att.filename,
            )
        else:
            msg.add_attachment(
                data,
                maintype=maintype,
                subtype=subtype,
                filename=att.filename,
            )

    rate_limiter.reserve(len(all_recipients))

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT) as smtp:
            if SMTP_USE_STARTTLS:
                smtp.starttls()
            if SMTP_USERNAME:
                smtp.login(SMTP_USERNAME, SMTP_PASSWORD)
            smtp.send_message(msg, from_addr=sender_addr, to_addrs=all_recipients)
    except (smtplib.SMTPException, OSError) as exc:
        rate_limiter.release(len(all_recipients))
        logger.exception("SMTP relay failed for sender=%s", sender_addr)
        raise HTTPException(status_code=502, detail=f"SMTP relay failed: {exc}") from exc

    logger.info("Relayed email %s from=%s to_count=%d", message_id, sender_addr, len(all_recipients))
    return {
        "ok": True,
        "messageId": message_id,
        "recipients": len(all_recipients),
        "limits": rate_limiter.get_stats(),
    }
