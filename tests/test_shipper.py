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
"""The shipper against a stand-in gateway that checks signatures the way the real one does."""

import base64
import gzip
import http.server
import json
import threading
import time

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from loggy_client import config, keys, shipper, state


class FakeGateway:
    def __init__(self):
        self.status = "approved"
        self.fail = 0  # answer this many requests with a 503 first
        self.skew = 0.0
        self.requests = []
        self.docs = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                endpoint = self.path.rsplit("/", 1)[1]
                code, answer = outer.handle(endpoint, self.headers, body)
                data = json.dumps(answer).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def handle(self, endpoint, headers, body):
        if self.fail:
            self.fail -= 1
            return 503, {"error": "backend"}
        now = time.time() + self.skew
        stamp = int(headers[keys.HEADER_TIMESTAMP])
        if abs(now - stamp) > 300:
            return 401, {"error": "clock_skew", "server_time": now}
        der = base64.b64decode(headers[keys.HEADER_KEY])
        public = serialization.load_der_public_key(der)
        try:
            public.verify(
                base64.b64decode(headers[keys.HEADER_SIGNATURE]),
                keys.canonical_string(endpoint, stamp, headers[keys.HEADER_NONCE], body),
                ec.ECDSA(hashes.SHA384()),
            )
        except InvalidSignature:
            return 401, {"error": "bad_signature"}
        payload = json.loads(gzip.decompress(body))
        self.requests.append((endpoint, keys.fingerprint(der), payload))
        if self.status == "pending":
            return 202, {"status": "pending"}
        if self.status == "denied":
            return 403, {"status": "denied"}
        if endpoint == "ingest":
            self.docs.extend(payload["docs"])
            return 200, {"status": "ok", "accepted": len(payload["docs"]), "rejected": []}
        return 200, {"status": "approved", "hostname": "h"}

    def close(self):
        self.server.shutdown()


@pytest.fixture
def gateway():
    fake = FakeGateway()
    yield fake
    fake.close()


def make(gateway_urls, tmp_path, **options):
    key = keys.load_or_create(str(tmp_path / "key.pem"))
    queue = state.Queue()
    positions = state.State(str(tmp_path / "state.json"))
    link = shipper.Gateway(gateway_urls, key, timeout=5.0, failback=options.pop("failback", 300.0))
    sender = shipper.Shipper(link, queue, positions, lambda: {"hostname": "h"}, lambda: {"files": 1},
                             max_docs=options.pop("max_docs", 2), max_idle=0.05, pending_poll=0.05, **options)
    return sender, queue, positions, key


def entry(n, path="/var/log/a.log"):
    return state.Entry(source=path, ident=(1, 2), position=n * 10, doc_id=f"id{n}", doc={"message": f"m{n}"})


def wait_for(condition, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return False


def test_key_file_is_private_and_stable(tmp_path):
    path = tmp_path / "sub" / "key.pem"
    first = keys.load_or_create(str(path))
    assert path.stat().st_mode & 0o777 == 0o600
    assert first.curve.name == "secp384r1"
    again = keys.load_or_create(str(path))
    assert keys.public_der(first) == keys.public_der(again)
    assert keys.fingerprint(keys.public_der(first)).startswith("SHA256:")


def test_documents_are_sent_signed_and_positions_committed(gateway, tmp_path):
    sender, queue, positions, key = make([gateway.url], tmp_path)
    sender.start()
    for n in (1, 2, 3):
        queue.put(entry(n))
    assert wait_for(lambda: len(gateway.docs) == 3)
    assert wait_for(lambda: (positions.get("/var/log/a.log") or {}).get("offset") == 30)
    sender.shutdown()
    assert [d["id"] for d in gateway.docs] == ["id1", "id2", "id3"]
    endpoint, fingerprint, payload = gateway.requests[-1]
    assert fingerprint == keys.fingerprint(keys.public_der(key))
    assert payload["client"]["hostname"] == "h" and payload["stats"]["files"] == 1
    assert state.State(str(tmp_path / "state.json")).get("/var/log/a.log")["offset"] == 30


def test_pending_client_holds_its_place_until_approved(gateway, tmp_path):
    gateway.status = "pending"
    sender, queue, positions, _ = make([gateway.url], tmp_path)
    sender.start()
    queue.put(entry(1))
    assert wait_for(lambda: sender.status == "pending")
    time.sleep(0.2)
    assert gateway.docs == [] and positions.get("/var/log/a.log") is None
    gateway.status = "approved"
    assert wait_for(lambda: len(gateway.docs) == 1)
    sender.shutdown()
    assert positions.get("/var/log/a.log")["offset"] == 10


def test_approval_withdrawn_mid_stream_keeps_the_batch(gateway, tmp_path):
    sender, queue, positions, _ = make([gateway.url], tmp_path)
    sender.start()
    assert wait_for(lambda: sender.status == "approved")
    gateway.status = "denied"
    queue.put(entry(1))
    assert wait_for(lambda: sender.status == "denied")
    assert gateway.docs == [] and positions.get("/var/log/a.log") is None
    gateway.status = "approved"
    assert wait_for(lambda: len(gateway.docs) == 1, timeout=10)
    sender.shutdown()


def test_failover_and_failback(gateway, tmp_path):
    second = FakeGateway()
    try:
        sender, queue, _, _ = make(["http://127.0.0.1:9", gateway.url, second.url], tmp_path, failback=0.3)
        sender.start()
        queue.put(entry(1))
        assert wait_for(lambda: len(gateway.docs) == 1)  # the first is dead, the second takes it
        assert sender.gateway.current == 1 and second.docs == []
        gateway.fail = 100  # the second starts failing: on to the third
        queue.put(entry(2))
        assert wait_for(lambda: len(second.docs) == 1)
        sender.shutdown()
    finally:
        second.close()


def test_clock_skew_is_corrected_from_the_gateways_time(gateway, tmp_path):
    gateway.skew = 7200.0
    sender, queue, _, _ = make([gateway.url], tmp_path)
    sender.start()
    queue.put(entry(1))
    assert wait_for(lambda: len(gateway.docs) == 1)
    assert abs(sender.gateway.clock_offset - 7200.0) < 5
    sender.shutdown()


def test_shutdown_does_not_commit_past_an_unsent_batch(tmp_path):
    sender, queue, positions, _ = make(["http://127.0.0.1:9"], tmp_path)
    sender.status = shipper.APPROVED
    sender.start()
    queue.put(entry(1))
    time.sleep(0.3)
    queue.put(entry(2))
    sender.shutdown(wait=5)
    assert positions.get("/var/log/a.log") is None


def test_config(tmp_path):
    cfg = config.parse({"paths": ["/var/log/"], "gateway": {"hosts": ["https://gw1.example.org/", "https://gw2.example.org"]}})
    assert cfg.gateways == ["https://gw1.example.org/", "https://gw2.example.org"] and cfg.max_docs == 250
    # Loggy's sample file nests the paths under analyzer
    assert config.parse({"analyzer": {"paths": ["/x1/log/"]}, "gateway": {"hosts": "http://localhost:8080"}}).paths == ["/x1/log/"]
    with pytest.raises(config.ConfigError, match="plain http"):
        config.parse({"paths": ["/var/log"], "gateway": {"hosts": ["http://gw.example.org"]}})
    with pytest.raises(config.ConfigError, match="gateway"):
        config.parse({"paths": ["/var/log"]})
    with pytest.raises(config.ConfigError, match="redact"):
        config.parse({"paths": ["/var/log"], "gateway": {"hosts": ["https://g"]}, "redact": {"puppet": "maybe"}})
