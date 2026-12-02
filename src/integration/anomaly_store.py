import json
import logging
import urllib.request
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request

from src import config

logger = logging.getLogger(__name__)


def insert_rows(table: str, rows: list[dict], timeout: float | None = None):
    if not rows:
        return
    sep = "&" if "?" in config.CLICKHOUSE_HTTP_URL else "?"
    url = config.CLICKHOUSE_HTTP_URL + sep + urlencode({"query": f"INSERT INTO {table} FORMAT JSONEachRow"})
    body = "".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n" for r in rows).encode("utf-8")
    req = Request(url, data=body, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout or config.CLICKHOUSE_TIMEOUT_SECONDS) as resp:
            resp.read()
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"ClickHouse HTTP {exc.code}: {detail[:300]}") from exc


def record_label(row: dict) -> bool:
    try:
        insert_rows(config.CLICKHOUSE_LABEL_TABLE, [row])
        return True
    except Exception as exc:
        logger.error("label_save_failed anomaly_id=%s reason=%s", row.get("anomaly_id"), exc)
        return False
