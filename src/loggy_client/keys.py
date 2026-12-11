# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The client's EC P-384 keypair: creation, storage, fingerprint and request signing.

Wire format (protocol v1), shared with the gateway:

* The public key travels as base64 of its DER SubjectPublicKeyInfo, in ``X-Loggy-Key``.
* The fingerprint is ``SHA256:`` + unpadded base64 of the SHA-256 of that DER, the same shape
  ``ssh-keygen -l`` prints, so an admin can compare it by eye.
* A request is signed with ECDSA over SHA-384. What is signed is the canonical string built by
  :func:`canonical_string`: protocol tag, endpoint name, timestamp, nonce and the SHA-384 of the
  body exactly as sent (after compression).
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import stat

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PROTOCOL_TAG = "LOGGY-V1"
HEADER_KEY = "X-Loggy-Key"
HEADER_TIMESTAMP = "X-Loggy-Timestamp"
HEADER_NONCE = "X-Loggy-Nonce"
HEADER_SIGNATURE = "X-Loggy-Signature"


def generate() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP384R1())


def load_or_create(path: str) -> ec.EllipticCurvePrivateKey:
    """Loads the private key at ``path``, or makes one there (mode 0600) if there is none."""
    if os.path.exists(path):
        with open(path, "rb") as fh:
            key = serialization.load_pem_private_key(fh.read(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp384r1":
            raise ValueError(f"{path} is not an EC P-384 private key")
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & 0o077:
            os.chmod(path, 0o600)
        return key
    key = generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    # O_EXCL: never write over a key that appeared in the meantime
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return key


def public_der(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def fingerprint(der: bytes) -> str:
    digest = hashlib.sha256(der).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def canonical_string(endpoint: str, timestamp: int, nonce: str, body: bytes) -> bytes:
    return "\n".join(
        (PROTOCOL_TAG, endpoint, str(int(timestamp)), nonce, hashlib.sha384(body).hexdigest())
    ).encode("ascii")


def sign_request(key: ec.EllipticCurvePrivateKey, endpoint: str, body: bytes, timestamp: float) -> dict[str, str]:
    """Returns the four headers that authenticate ``body`` sent to ``endpoint``."""
    nonce = secrets.token_hex(16)
    ts = int(timestamp)
    signature = key.sign(canonical_string(endpoint, ts, nonce, body), ec.ECDSA(hashes.SHA384()))
    return {
        HEADER_KEY: base64.b64encode(public_der(key)).decode("ascii"),
        HEADER_TIMESTAMP: str(ts),
        HEADER_NONCE: nonce,
        HEADER_SIGNATURE: base64.b64encode(signature).decode("ascii"),
    }
