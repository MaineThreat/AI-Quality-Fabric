"""Publish ``data/lake`` to S3-compatible object storage (MinIO, SeaweedFS, AWS S3).

A minimal AWS Signature V4 client on the standard library: single-shot signed PUTs with a
real payload hash. This avoids SDK features (aws-chunked streaming, trailing checksums) that
some S3-compatible stores persist verbatim, which would corrupt Parquet files.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlparse


def _canonical_query(query: dict[str, str] | None) -> str:
    """SigV4 canonical query string; also used verbatim in the URL so signature and request agree."""
    return "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in sorted((query or {}).items()))


class S3:
    def __init__(self, endpoint: str, access_key: str, secret_key: str, region: str = "us-east-1"):
        self.endpoint = endpoint if "://" in endpoint else f"http://{endpoint}"
        if urlparse(self.endpoint).scheme not in ("http", "https"):
            raise ValueError(f"object-store endpoint must be http(s), got {self.endpoint!r}")
        self.host = urlparse(self.endpoint).netloc
        self.access_key, self.secret_key, self.region = access_key, secret_key, region

    @classmethod
    def from_env(cls) -> S3:
        return cls(os.getenv("S3_ENDPOINT", "http://localhost:9000"), os.environ["S3_ACCESS_KEY"],
                   os.environ["S3_SECRET_KEY"], os.getenv("S3_REGION", "us-east-1"))

    def _sign(self, method: str, path: str, payload: bytes, query: dict[str, str] | None = None) -> dict[str, str]:
        now = datetime.now(UTC)
        amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(payload).hexdigest()
        headers = {"host": self.host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
        signed = ";".join(sorted(headers))
        cquery = _canonical_query(query)
        canonical = "\n".join([method, quote(path), cquery, *(f"{k}:{headers[k]}" for k in sorted(headers)), "",
                               signed, payload_hash])
        scope = f"{day}/{self.region}/s3/aws4_request"
        to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        key = f"AWS4{self.secret_key}".encode()
        for part in (day, self.region, "s3", "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
        headers["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
                                    f"SignedHeaders={signed}, Signature={sig}")
        return headers

    def request(self, method: str, path: str, payload: bytes = b"", query: dict[str, str] | None = None) -> int:
        return self._send(method, path, payload, query)[0]

    def _send(self, method: str, path: str, payload: bytes = b"", query: dict[str, str] | None = None) -> tuple[int, bytes]:
        url = self.endpoint + quote(path) + (("?" + _canonical_query(query)) if query else "")
        req = urllib.request.Request(url, data=payload or None, method=method,
                                     headers=self._sign(method, path, payload, query))
        try:
            # bandit B310: scheme restricted to http(s) in __init__
            with urllib.request.urlopen(req, timeout=60) as resp:  # nosec B310
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            if method == "PUT" and path.count("/") == 1 and e.code == 409:  # bucket already exists
                return e.code, b""
            raise RuntimeError(f"{method} {path} -> {e.code}: {e.read()[:300]!r}") from e

    def ensure_bucket(self, bucket: str) -> None:
        self.request("PUT", f"/{bucket}")

    def put(self, bucket: str, key: str, data: bytes) -> None:
        self.request("PUT", f"/{bucket}/{key}", data)

    def get(self, bucket: str, key: str) -> bytes:
        return self._send("GET", f"/{bucket}/{key}")[1]

    def list(self, bucket: str, prefix: str = "") -> list[tuple[str, int]]:
        """ListObjectsV2 (first 1000 keys) -> [(key, size)]."""
        body = self._send("GET", f"/{bucket}", query={"list-type": "2", "prefix": prefix})[1]
        ns = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
        # bandit B314: response of the configured endpoint; expat resolves no external entities
        root = ET.fromstring(body)  # nosec B314
        return [(c.findtext("s3:Key", namespaces=ns), int(c.findtext("s3:Size", namespaces=ns)))
                for c in root.findall("s3:Contents", ns)]


def upload(data_dir: Path, bucket: str = "lake") -> int:
    s3 = S3.from_env()
    for b in (bucket, "warehouse"):  # data bucket + Hive file-metastore bucket
        s3.ensure_bucket(b)
    n = 0
    for f in sorted((data_dir / "lake").glob("*/*.parquet")):
        s3.put(bucket, f"{f.parent.name}/{f.name}", f.read_bytes())
        n += 1
        print(f"uploaded s3://{bucket}/{f.parent.name}/{f.name} ({f.stat().st_size} bytes)")
    return n


if __name__ == "__main__":
    sys.exit(0 if upload(Path(sys.argv[1] if len(sys.argv) > 1 else "data")) else 1)
