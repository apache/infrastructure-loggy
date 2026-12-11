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

"""What the client tells the gateway about the machine it runs on.

An admin sees this on the pending list when deciding whether to approve the client's key.
"""

from __future__ import annotations

import base64
import hashlib
import os
import platform
import socket
import typing

SSH_KEYS = (
    "/etc/ssh/ssh_host_rsa_key.pub",  # what Loggy fingerprints; the others stand in where there is no RSA key
    "/etc/ssh/ssh_host_ed25519_key.pub",
    "/etc/ssh/ssh_host_ecdsa_key.pub",
)


def node_name() -> str:
    """The FQDN of the machine, found the way Loggy finds it"""
    try:
        local_hostname = socket.gethostname()
        canonical_names = [
            address[3]
            for address in socket.getaddrinfo(local_hostname, None, 0, socket.SOCK_DGRAM, 0, socket.AI_CANONNAME)
            if address[3]
        ]
        if canonical_names:
            prefix = f"{local_hostname}."
            for name in canonical_names:
                if name.startswith(prefix):
                    return name
            return canonical_names[0]
    except OSError:
        pass
    return socket.getfqdn()


def os_release(path: str = "/etc/os-release") -> dict[str, str]:
    """ID, VERSION_ID, VERSION_CODENAME and PRETTY_NAME of the distribution, as far as they are known"""
    wanted = {"ID": "id", "VERSION_ID": "version_id", "VERSION_CODENAME": "codename", "PRETTY_NAME": "pretty_name"}
    found: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                key, sep, value = line.strip().partition("=")
                if sep and key in wanted:
                    found[wanted[key]] = value.strip().strip("\"'")
    except OSError:
        pass
    return found


def ssh_fingerprints(paths: typing.Iterable[str] = SSH_KEYS) -> tuple[str, str]:
    """MD5 (colon-separated hex) and SHA-256 (unpadded base64) fingerprints of the SSH host key,
    as Loggy computes them; two empty strings if there is no key to read"""
    for path in paths:
        try:
            with open(path, encoding="ascii", errors="replace") as fh:
                key = base64.b64decode(fh.read().strip().split()[1].encode("ascii"))
        except (OSError, IndexError, ValueError):
            continue
        plain = hashlib.md5(key).hexdigest()  # noqa: S324 - a fingerprint for display, as ssh-keygen -E md5
        md5 = ":".join(a + b for a, b in zip(plain[::2], plain[1::2]))
        sha = base64.b64encode(hashlib.sha256(key).digest()).decode("ascii").rstrip("=")
        return md5, sha
    return "", ""


def client_info(hostname: str | None, version: str) -> dict[str, typing.Any]:
    md5, sha = ssh_fingerprints()
    uname = platform.uname()
    info: dict[str, typing.Any] = {
        "hostname": hostname or node_name(),
        "os": os_release(),
        "kernel": uname.release,
        "arch": uname.machine,
        "python": platform.python_version(),
        "client_version": version,
        "pid": os.getpid(),
    }
    if md5:
        info["ssh_fingerprint"] = md5
        info["ssh_fingerprint_sha"] = sha
    return info
