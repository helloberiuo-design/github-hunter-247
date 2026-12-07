"""Telegram Bot API notifier (free). Long messages are split to stay under Telegram's 4096-char limit.

Delivery contract:
- send() returns True ONLY when Telegram answered HTTP 200 with "ok": true for every chunk.
- send() returns False when Telegram or the network failed (reason stored in last_error).
- send() returns None when credentials are missing. The message is written to logs/outbox.txt
  for a later run and is NOT reported as sent. missing_reason() says exactly which secret is absent.

Security: urllib errors contain the request URL, which contains the bot token. This module never
logs str(error); it logs only HTTP status codes or exception class names.
"""
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .config import ROOT
from .logger import get_logger

log = get_logger()
SAFE_LIMIT = 3900
OUTBOX = ROOT / "logs" / "outbox.txt"


def chunk_text(text, limit=SAFE_LIMIT):
    if len(text) <= limit:
        return [text]
    chunks, current = [], ""
    for para in text.split("\n\n"):
        candidate = para if not current else current + "\n\n" + para
        if len(candidate) <= limit:
            current = candidate
            continue
        if current:
            chunks.append(current)
            current = ""
        while len(para) > limit:
            chunks.append(para[:limit])
            para = para[limit:]
        current = para
    if current:
        chunks.append(current)
    return chunks


def send_message(text, token, chat_id, opener=None, sleep=None, retries=3):
    """Send one message. Returns (ok: bool, reason: str). Never raises, never logs the token."""
    opener = opener or urllib.request.urlopen
    sleep = sleep or time.sleep
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = urllib.parse.urlencode(
        {"chat_id": chat_id, "text": text, "disable_web_page_preview": "true"}
    ).encode("utf-8")
    for attempt in range(1, retries + 1):
        try:
            with opener(urllib.request.Request(url, data=data, method="POST"), timeout=20) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            if body.get("ok") is True:
                return True, "confirmed by Telegram"
            return False, "Telegram answered without ok=true"
        except urllib.error.HTTPError as err:
            if err.code == 429 and attempt < retries:
                sleep(5 * attempt)
                continue
            if err.code >= 500 and attempt < retries:
                sleep(2 ** attempt)
                continue
            hint = {401: "bot token rejected", 400: "chat id or message rejected", 403: "bot blocked or not allowed in chat"}
            return False, f"Telegram HTTP {err.code}" + (f" ({hint[err.code]})" if err.code in hint else "")
        except urllib.error.URLError as err:
            if attempt < retries:
                sleep(2 ** attempt)
                continue
            return False, f"network error ({type(err.reason).__name__})"
        except (ValueError, OSError) as err:
            return False, f"unexpected error ({type(err).__name__})"
    return False, "retries exhausted"


class Notifier:
    """send(text) -> True (Telegram confirmed) | False (failed) | None (not configured)."""

    def __init__(self, token, chat_id, opener=None, sleep=None, outbox=OUTBOX):
        self.token = token or None
        self.chat_id = chat_id or None
        self._opener = opener
        self._sleep = sleep or time.sleep
        self.outbox = outbox
        self.last_error = None
        self.status = "not_attempted"

    @property
    def enabled(self):
        return bool(self.token and self.chat_id)

    def missing_reason(self):
        if self.token and self.chat_id:
            return None
        if not self.token and not self.chat_id:
            return "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are both missing"
        if not self.token:
            return "TELEGRAM_BOT_TOKEN is missing"
        return "TELEGRAM_CHAT_ID is missing"

    def send(self, text):
        if not self.enabled:
            self.status = "not_configured"
            self.last_error = self.missing_reason()
            self.outbox.parent.mkdir(exist_ok=True)
            with open(self.outbox, "a", encoding="utf-8") as f:
                f.write(text + "\n" + "-" * 40 + "\n")
            log.warning("Telegram not configured (%s); message saved to logs/outbox.txt, NOT sent", self.last_error)
            return None
        for chunk in chunk_text(text):
            ok, reason = send_message(chunk, self.token, self.chat_id, self._opener, self._sleep)
            if not ok:
                self.status = "failed"
                self.last_error = reason
                log.error("Telegram delivery failed: %s", reason)
                return False
            self._sleep(1)
        self.status = "confirmed"
        self.last_error = None
        return True
