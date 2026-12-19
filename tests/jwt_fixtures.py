"""Sign synthetic RS256 tokens without using the API's token verifier."""

import base64
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def sign_rs256_test_jwt(key: rsa.RSAPrivateKey, claims: dict[str, object]) -> str:
    def encode(data: bytes) -> bytes:
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    message = b".".join((encode(b'{"alg":"RS256"}'), encode(json.dumps(claims).encode())))
    signature = encode(key.sign(message, padding.PKCS1v15(), hashes.SHA256()))
    return b".".join((message, signature)).decode("ascii")
