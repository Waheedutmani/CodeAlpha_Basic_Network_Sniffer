"""
logger.py
Sets up file-based logging for the sniffer using Python's built-in
`logging` module. Every capture session, filter applied, export, and
alert is recorded to logs/sniffer.log for later review/auditing.
"""

import logging
import os

from src.config import LOG_DIR, LOG_FILE


def setup_logger(name="sniffer"):
    """Create and return a configured logger that writes to logs/sniffer.log."""
    os.makedirs(LOG_DIR, exist_ok=True)

    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)

    # Avoid attaching duplicate handlers if setup_logger() is called twice
    if logger.handlers:
        return logger

    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    return logger
