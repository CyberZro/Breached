"""Ephemeral RSA fixtures shared by the local phase gates."""

import base64
import json
import subprocess


def make_key(directory, name):
    private = directory / (name + ".pem")
    public = directory / (name + ".pub")
    subprocess.run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            private,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True
    )
    modulus = subprocess.check_output(
        ["openssl", "rsa", "-in", private, "-noout", "-modulus"], text=True
    )
    n = (
        base64.urlsafe_b64encode(bytes.fromhex(modulus.strip().split("=", 1)[1]))
        .decode()
        .rstrip("=")
    )
    return private, public, {"kty": "RSA", "kid": name, "n": n, "e": "AQAB"}


def token(private_key, kid, claims):
    def encode(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=")

    body = b".".join(
        encode(json.dumps(item).encode())
        for item in ({"alg": "RS256", "kid": kid}, claims)
    )
    signature = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", private_key], input=body
    )
    return (body + b"." + encode(signature)).decode()
