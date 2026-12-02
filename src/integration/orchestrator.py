import json
import logging
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from src import config

logger = logging.getLogger(__name__)


def is_configured() -> bool:
    return bool(config.KETI_ORCHESTRATOR_URL)


def endpoint() -> tuple[str, str]:
    if is_configured():
        return "KETI", config.KETI_ORCHESTRATOR_URL
    return "대행", config.ORCHESTRATOR_PROXY_URL


def dispatch(command: dict, url: str | None = None) -> dict:
    if url is None and not is_configured():
        raise RuntimeError("KETI orchestrator is not configured (KETI_ORCHESTRATOR_URL empty)")
    url = url or config.KETI_ORCHESTRATOR_URL

    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if config.KETI_API_TOKEN and url == config.KETI_ORCHESTRATOR_URL:
        headers["Authorization"] = f"Bearer {config.KETI_API_TOKEN}"
    body = json.dumps(command, ensure_ascii=False).encode("utf-8")
    req = Request(url, data=body, method="POST", headers=headers)

    try:
        with urlopen(req, timeout=config.KETI_TIMEOUT_SECONDS) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = resp.status
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"orchestrator HTTP {exc.code}: {detail[:300]}") from exc
    except URLError as exc:
        raise RuntimeError(f"orchestrator connection error: {exc.reason}") from exc

    try:
        parsed = json.loads(raw) if raw.strip() else {}
    except ValueError:
        parsed = {"raw": raw[:1000]}
    if not isinstance(parsed, dict):
        parsed = {"response": parsed}
    parsed.setdefault("http_status", status)
    logger.info(
        "orchestrator_dispatched command=%s request_id=%s status=%d",
        command.get("command"), command.get("request_id"), status,
    )
    return parsed
