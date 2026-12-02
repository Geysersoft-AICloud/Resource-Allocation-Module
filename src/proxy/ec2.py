import datetime
import hashlib
import hmac
import json
import os
import threading
import time
import xml.etree.ElementTree as ET
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from src import config

_EC2_VERSION = "2016-11-15"
_creds_lock = threading.Lock()
_creds_cache: dict = {}


class Ec2Error(RuntimeError):

    def __init__(self, message: str, code: str = ""):
        super().__init__(message)
        self.code = code


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sign(method: str, host: str, path: str, query: dict, headers: dict, payload: bytes,
         region: str, service: str, access_key: str, secret_key: str, amz_date: str) -> str:
    canonical_query = "&".join(f"{quote(k, safe='-_.~')}={quote(str(v), safe='-_.~')}" for k, v in sorted(query.items()))
    lower = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    signed = ";".join(sorted(lower))
    canonical_headers = "".join(f"{k}:{lower[k]}\n" for k in sorted(lower))
    canonical = "\n".join([method, path, canonical_query, canonical_headers, signed, hashlib.sha256(payload).hexdigest()])
    date = amz_date[:8]
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret_key).encode(), date), region), service), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={signature}"


def _imds(path: str, token: str) -> str:
    req = Request(config.AWS_IMDS_URL + path, headers={"X-aws-ec2-metadata-token": token})
    with urlopen(req, timeout=2) as resp:
        return resp.read().decode()


def credentials() -> dict:
    if os.environ.get("AWS_ACCESS_KEY_ID") and os.environ.get("AWS_SECRET_ACCESS_KEY"):
        return {"key": os.environ["AWS_ACCESS_KEY_ID"], "secret": os.environ["AWS_SECRET_ACCESS_KEY"],
                "token": os.environ.get("AWS_SESSION_TOKEN", "")}
    with _creds_lock:
        if _creds_cache and _creds_cache["expires"] - time.time() > 300:
            return _creds_cache["creds"]
        try:
            token = urlopen(Request(config.AWS_IMDS_URL + "/latest/api/token", method="PUT",
                                    headers={"X-aws-ec2-metadata-token-ttl-seconds": "300"}), timeout=2).read().decode()
            role = _imds("/latest/meta-data/iam/security-credentials/", token).strip().splitlines()[0]
            data = json.loads(_imds(f"/latest/meta-data/iam/security-credentials/{role}", token))
        except (HTTPError, URLError, OSError, IndexError, ValueError) as exc:
            raise Ec2Error(f"AWS 자격 증명 없음 — 데이터 노드에 IAM 역할이 없거나 메타데이터를 읽지 못함: {exc}", "NoCredentials") from exc
        expires = datetime.datetime.strptime(data["Expiration"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        _creds_cache.update(creds={"key": data["AccessKeyId"], "secret": data["SecretAccessKey"], "token": data["Token"]},
                            expires=expires.timestamp())
        return _creds_cache["creds"]


def call(action: str, params: dict) -> ET.Element:
    region = config.AWS_REGION
    host = f"ec2.{region}.amazonaws.com"
    url = config.EC2_ENDPOINT_URL or f"https://{host}/"
    creds = credentials()
    body = urlencode({"Action": action, "Version": _EC2_VERSION, **params}).encode()
    amz_date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    headers = {"content-type": "application/x-www-form-urlencoded; charset=utf-8", "host": host, "x-amz-date": amz_date}
    if creds["token"]:
        headers["x-amz-security-token"] = creds["token"]
    headers["Authorization"] = sign("POST", host, "/", {}, headers, body, region, "ec2", creds["key"], creds["secret"], amz_date)
    try:
        with urlopen(Request(url, data=body, method="POST", headers=headers), timeout=15) as resp:
            raw = resp.read()
    except HTTPError as exc:
        root = _strip(ET.fromstring(exc.read() or b"<Response/>"))
        code = root.findtext(".//Code") or str(exc.code)
        raise Ec2Error(f"EC2 {action} 실패 {code}: {root.findtext('.//Message') or ''}", code) from exc
    except (URLError, OSError) as exc:
        raise Ec2Error(f"EC2 {action} 연결 실패: {exc}", "Connection") from exc
    return _strip(ET.fromstring(raw))


def _strip(root: ET.Element) -> ET.Element:
    for el in root.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


def find_by_private_ip(ip: str) -> dict:
    root = call("DescribeInstances", {"Filter.1.Name": "private-ip-address", "Filter.1.Value.1": ip})
    found = [{"id": it.findtext("instanceId"), "state": it.findtext("instanceState/name")}
             for it in root.iter("item") if it.findtext("instanceId") and it.find("instanceState") is not None]
    found = [f for f in found if f["state"] != "terminated"]
    if len(found) != 1:
        raise Ec2Error(f"내부 IP {ip}의 EC2 인스턴스를 하나로 찾지 못함({len(found)}개)", "NotFound")
    return found[0]


def state(instance_id: str) -> str:
    root = call("DescribeInstances", {"InstanceId.1": instance_id})
    value = root.findtext(".//instanceState/name")
    if not value:
        raise Ec2Error(f"인스턴스 {instance_id} 상태를 읽지 못함", "NotFound")
    return value


def start(instance_id: str) -> None:
    call("StartInstances", {"InstanceId.1": instance_id})


def stop(instance_id: str) -> None:
    call("StopInstances", {"InstanceId.1": instance_id})
