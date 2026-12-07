"""Logging to stdout and to logs/hunter-YYYY-MM-DD.log (logs are uploaded as a workflow artifact).

Never log tokens. Callers must not pass URLs that contain credentials.
"""
import logging
from datetime import datetime, timezone

from .config import ROOT

_FMT = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
_configured = False


def get_logger(name="hunter"):
    global _configured
    logger = logging.getLogger(name)
    if _configured:
        return logger
    _configured = True
    logger.setLevel(logging.INFO)
    logger.propagate = False

    stream = logging.StreamHandler()
    stream.setFormatter(_FMT)
    logger.addHandler(stream)

    log_dir = ROOT / "logs"
    log_dir.mkdir(exist_ok=True)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    file_handler = logging.FileHandler(log_dir / f"hunter-{day}.log", encoding="utf-8")
    file_handler.setFormatter(_FMT)
    logger.addHandler(file_handler)
    return logger
