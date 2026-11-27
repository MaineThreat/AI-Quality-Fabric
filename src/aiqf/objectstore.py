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
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlparse


class S3:
    def __init__(self, endpoint: str, access_key: str, secret_key: str, region: str = "us-east-1"):
        self.endpoint = endpoint if "://" in endpoint else f"http://{endpoint}"
        self.host = urlparse(self.endpoint).netloc
        self.access_key, self.secret_key, self.region = access_key, secret_key, region

    @classmethod
    def from_env(cls) -> S3:
        return cls(os.getenv("S3_ENDPOINT", "http://localhost:9000"), os.environ["S3_ACCESS_KEY"],
                   os.environ["S3_SECRET_KEY"], os.getenv("S3_REGION", "us-east-1"))

    def _sign(self, method: str, path: str, payload: bytes) -> dict[str, str]:
        now = datetime.now(UTC)
        amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(payload).hexdigest()
        headers = {"host": self.host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
        signed = ";".join(sorted(headers))
        canonical = "\n".join([method, quote(path), "", *(f"{k}:{headers[k]}" for k in sorted(headers)), "",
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

    def request(self, method: str, path: str, payload: bytes = b"") -> int:
        req = urllib.request.Request(self.endpoint + quote(path), data=payload or None, method=method,
                                     headers=self._sign(method, path, payload))
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            if method == "PUT" and path.count("/") == 1 and e.code == 409:  # bucket already exists
                return e.code
            raise RuntimeError(f"{method} {path} -> {e.code}: {e.read()[:300]!r}") from e

    def ensure_bucket(self, bucket: str) -> None:
        self.request("PUT", f"/{bucket}")

    def put(self, bucket: str, key: str, data: bytes) -> None:
        self.request("PUT", f"/{bucket}/{key}", data)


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
