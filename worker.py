"""Render Background Worker entrypoint for 10-second Gmail IMAP polling."""

import logging

from config import Config
from extensions import create_tables, init_db
from features.poller.service import run_forever

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)

if __name__ == "__main__":
    init_db(Config.DATABASE_URL)
    create_tables()
    run_forever(interval_seconds=Config.POLL_INTERVAL_SECONDS)
