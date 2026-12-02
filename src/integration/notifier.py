import json
import logging
import os
import smtplib
import threading
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.request import Request, urlopen

from src import config

logger = logging.getLogger(__name__)


def _smtp_configured() -> bool:
    return bool(config.NOTIFY_SMTP_HOST and config.NOTIFY_SMTP_TO)


def is_configured() -> bool:
    return bool(config.NOTIFY_WEBHOOK_URL) or _smtp_configured()


def _render_text(subject: str, text: str, level: str, fields: dict | None) -> str:
    lines = [f"[{level.upper()}] {subject}"]
    if text:
        lines.append(str(text))
    for key, value in (fields or {}).items():
        lines.append(f"{key}: {value}")
    return "\n".join(lines)


def _send_webhook(subject, text, level, fields, sent_at) -> bool:
    body = {
        "text": _render_text(subject, text, level, fields),
        "aae": {"subject": subject, "level": level, "fields": fields or {}, "sent_at": sent_at},
    }
    req = Request(
        config.NOTIFY_WEBHOOK_URL,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(req, timeout=config.NOTIFY_TIMEOUT_SECONDS) as resp:
        resp.read()
        return 200 <= resp.status < 300


def _send_smtp(subject, text, level, fields) -> bool:
    recipients = [r.strip() for r in config.NOTIFY_SMTP_TO.split(",") if r.strip()]
    if not recipients:
        return False
    msg = EmailMessage()
    msg["Subject"] = f"[AAE][{level.upper()}] {subject}"
    msg["From"] = config.NOTIFY_SMTP_FROM or config.NOTIFY_SMTP_USER
    msg["To"] = ", ".join(recipients)
    msg.set_content(_render_text(subject, text, level, fields))

    with smtplib.SMTP(
        config.NOTIFY_SMTP_HOST, config.NOTIFY_SMTP_PORT, timeout=config.NOTIFY_TIMEOUT_SECONDS
    ) as smtp:
        if config.NOTIFY_SMTP_STARTTLS:
            smtp.starttls()
        if config.NOTIFY_SMTP_USER:
            smtp.login(config.NOTIFY_SMTP_USER, config.NOTIFY_SMTP_PASSWORD)
        smtp.send_message(msg, to_addrs=recipients)
    return True


_outbox_lock = threading.Lock()
_outbox_lines: int | None = None


def configured_channels() -> list[str]:
    return (["webhook"] if config.NOTIFY_WEBHOOK_URL else []) + (["smtp"] if _smtp_configured() else [])


def _record(entry: dict) -> None:
    global _outbox_lines
    path = config.NOTIFY_OUTBOX_PATH
    try:
        with _outbox_lock:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            if _outbox_lines is None:
                _outbox_lines = _count_lines(path)
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            _outbox_lines += 1
            keep = max(1, config.NOTIFY_OUTBOX_MAX)
            if _outbox_lines > keep * 2:
                with open(path, encoding="utf-8") as f:
                    tail = f.readlines()[-keep:]
                tmp = path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    f.writelines(tail)
                os.replace(tmp, path)
                _outbox_lines = len(tail)
    except Exception as exc:
        logger.error("notify_outbox_write_failed err=%s", exc)


def _count_lines(path: str) -> int:
    try:
        with open(path, encoding="utf-8") as f:
            return sum(1 for _ in f)
    except FileNotFoundError:
        return 0


def read_outbox(limit: int = 100, level: str | None = None) -> list[dict]:
    try:
        with _outbox_lock, open(config.NOTIFY_OUTBOX_PATH, encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        return []
    out: list[dict] = []
    for line in reversed(lines):
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if level and entry.get("level") != level:
            continue
        out.append(entry)
        if len(out) >= limit:
            break
    return out


def reset_outbox_state() -> None:
    global _outbox_lines
    with _outbox_lock:
        _outbox_lines = None


def notify(subject: str, text: str, level: str = "info", fields: dict | None = None) -> bool:
    sent_at = datetime.now(timezone.utc).isoformat()
    channels = configured_channels()
    entry = {
        "id": uuid.uuid4().hex[:12], "created_at": sent_at, "level": level, "subject": subject,
        "text": text, "fields": fields or {}, "channels": channels,
        "send_enabled": config.NOTIFY_SEND_ENABLED, "result": "", "channel_results": {},
    }

    if not config.NOTIFY_SEND_ENABLED:
        entry["result"] = "send_disabled"
        logger.info("notify_recorded_send_disabled subject=%s level=%s", subject, level)
        _record(entry)
        return True
    if not channels:
        entry["result"] = "not_configured"
        logger.debug("notify_disabled subject=%s level=%s", subject, level)
        _record(entry)
        return True

    sent = False

    if config.NOTIFY_WEBHOOK_URL:
        try:
            if _send_webhook(subject, text, level, fields, sent_at):
                sent = True
                entry["channel_results"]["webhook"] = "ok"
                logger.info("notify_webhook_ok subject=%s level=%s", subject, level)
            else:
                entry["channel_results"]["webhook"] = "bad_status"
                logger.warning("notify_webhook_bad_status subject=%s", subject)
        except Exception as exc:
            entry["channel_results"]["webhook"] = f"error: {type(exc).__name__}"
            logger.error("notify_webhook_failed subject=%s err=%s", subject, exc)

    if _smtp_configured():
        try:
            if _send_smtp(subject, text, level, fields):
                sent = True
                entry["channel_results"]["smtp"] = "ok"
                logger.info("notify_smtp_ok subject=%s level=%s", subject, level)
            else:
                entry["channel_results"]["smtp"] = "no_recipients"
        except Exception as exc:
            entry["channel_results"]["smtp"] = f"error: {type(exc).__name__}"
            logger.error("notify_smtp_failed subject=%s err=%s", subject, exc)

    entry["result"] = "sent" if sent else "failed"
    _record(entry)
    return sent


def notify_async(subject: str, text: str, level: str = "info", fields: dict | None = None) -> threading.Thread:
    thread = threading.Thread(
        target=notify, args=(subject, text, level, fields), daemon=True, name="notify",
    )
    thread.start()
    return thread
