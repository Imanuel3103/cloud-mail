import base64
import binascii
import hmac
import logging
import os
import smtplib
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid, parseaddr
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
    return {"status": "ok", "smtp": f"{SMTP_HOST}:{SMTP_PORT}"}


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

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT) as smtp:
            if SMTP_USE_STARTTLS:
                smtp.starttls()
            if SMTP_USERNAME:
                smtp.login(SMTP_USERNAME, SMTP_PASSWORD)
            smtp.send_message(msg, from_addr=sender_addr, to_addrs=all_recipients)
    except (smtplib.SMTPException, OSError) as exc:
        logger.exception("SMTP relay failed for sender=%s", sender_addr)
        raise HTTPException(status_code=502, detail=f"SMTP relay failed: {exc}") from exc

    logger.info("Relayed email %s from=%s to_count=%d", message_id, sender_addr, len(all_recipients))
    return {"ok": True, "messageId": message_id, "recipients": len(all_recipients)}
