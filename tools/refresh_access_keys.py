"""Publish a short-lived Cloudflare Access JWKS cache without storing credentials."""

import argparse
import base64
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import ssl
import tempfile

MAX_BYTES = 64 * 1024
TEAM = re.compile(
    r"https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.cloudflareaccess\.com"
)
BASE64URL = re.compile(r"[A-Za-z0-9_-]+")


def normalized(issuer, payload):
    keys = payload["keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 16:
        raise ValueError("unexpected Cloudflare key count")
    found = {}
    for key in keys:
        kid = key.get("kid")
        if (
            not isinstance(kid, str)
            or not 1 <= len(kid) <= 128
            or kid in found
            or key.get("kty") != "RSA"
            or key.get("alg", "RS256") != "RS256"
            or key.get("use", "sig") != "sig"
        ):
            raise ValueError("unexpected Access signing key")
        values = {}
        for field in ("n", "e"):
            raw = key[field]
            if (
                not isinstance(raw, str)
                or len(raw) > 2048
                or not BASE64URL.fullmatch(raw)
            ):
                raise ValueError("invalid RSA public component")
            values[field] = int.from_bytes(
                base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            )
        if not 2048 <= values["n"].bit_length() <= 8192 or values["e"] != 65537:
            raise ValueError("unsupported RSA public component")
        found[kid] = {k: key[k] for k in ("kty", "kid", "n", "e")}
    return {"issuer": issuer, "keys": list(found.values())}


def fetch(issuer):
    if not TEAM.fullmatch(issuer):
        raise ValueError("expected a Cloudflare team HTTPS issuer")
    # Direct HTTPS with system trust. There is no redirect, endpoint, or proxy override.
    conn = HTTPSConnection(
        issuer.removeprefix("https://"), timeout=8, context=ssl.create_default_context()
    )
    try:
        conn.request(
            "GET", "/cdn-cgi/access/certs", headers={"Accept": "application/json"}
        )
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Access keyset fetch returned HTTP {response.status}")
        body = response.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise ValueError("oversized Access keyset")
        return normalized(issuer, json.loads(body))
    finally:
        conn.close()


def publish(destination, keyset):
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o640)
            stream.write(json.dumps(keyset, separators=(",", ":")).encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("issuer")
    parser.add_argument("destination", type=Path)
    options = parser.parse_args()
    publish(options.destination, fetch(options.issuer))


if __name__ == "__main__":
    main()
