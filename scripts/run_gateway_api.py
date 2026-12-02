#!/usr/bin/env python3
import logging
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src import config
from src.dpe import active_anomalies
from src.gateway import gateway
from src.gateway.api import run_server

logging.basicConfig(level=getattr(logging, config.LOG_LEVEL), format=config.LOG_FORMAT)

if __name__ == "__main__":
    restored = gateway.load_state()
    active_anomalies.restore_created(gateway.loaded_episodes())
    logging.getLogger("gateway-api").info("state_restored policies=%d", restored)
    gateway.start_background_checker()
    run_server()
