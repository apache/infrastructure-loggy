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

"""Sends what the readers found to the ingest gateway, and records what the gateway took.

Protocol v1, over HTTPS. Two endpoints, both POST with a gzip-compressed JSON body:

``/api/v1/hello``   who the client is, and its counters. The answer says whether its key is
                    approved, pending, denied or revoked. Sent at start, while waiting for approval,
                    and as a heartbeat when there is nothing to send.
``/api/v1/ingest``  the same, plus ``docs``: a list of ``{"id": ..., "doc": {...}}``.

Every request carries the client's public key and an ECDSA P-384 signature (see keys.py). A key
the gateway has not seen is put on its pending list; nothing is stored for it until an admin
approves it. Until then the client keeps its place in the log files and asks again.

Answers:
  200  taken (ingest) / approved (hello)
  202  the key is pending approval; nothing was stored
  401  bad signature, or a clock too far off: the answer has the gateway's time, and the request
       is signed again with it
  403  the key was denied or revoked
  413  too large: the batch is halved
  5xx  the gateway or its backend is in trouble: the next gateway on the list is tried

With several gateways listed, the first is used; the others are fallen back on in order, and the
first is tried again after ``failback`` seconds.
"""

from __future__ import annotations

import gzip
import json
import logging
import threading
import time
import typing

import urllib3

from . import keys, state

LOGGER = logging.getLogger(__name__)

APPROVED, PENDING, DENIED, REVOKED, UNKNOWN = "approved", "pending", "denied", "revoked", "unknown"
MAX_BACKOFF = 60.0


class Unreachable(Exception):
    """No gateway on the list could be reached, or all of them answered with a server error"""


class Gateway:
    """The list of gateways, the one in use, and a signed request to it"""

    def __init__(
        self,
        hosts: list[str],
        key: typing.Any,
        ca_file: str | None = None,
        timeout: float = 30.0,
        failback: float = 300.0,
    ) -> None:
        self.hosts = [host.rstrip("/") for host in hosts]
        self.key = key
        self.timeout = urllib3.Timeout(connect=min(10.0, timeout), read=timeout)
        self.failback = failback
        self.current = 0
        self._switched = 0.0
        self.clock_offset = 0.0  # gateway time minus ours, once a gateway has told us we are off
        pool_args: dict[str, typing.Any] = {"retries": False}
        if ca_file:
            pool_args["ca_certs"] = ca_file
        self.http = urllib3.PoolManager(**pool_args)

    def _post(self, host: str, endpoint: str, body: bytes) -> tuple[int, dict[str, typing.Any]]:
        headers = keys.sign_request(self.key, endpoint, body, time.time() + self.clock_offset)
        headers["Content-Type"] = "application/json"
        headers["Content-Encoding"] = "gzip"
        headers["User-Agent"] = "loggy-client"
        response = self.http.request(
            "POST", f"{host}/api/v1/{endpoint}", body=body, headers=headers, timeout=self.timeout, redirect=False
        )
        try:
            answer = json.loads(response.data.decode("utf-8"))
            if not isinstance(answer, dict):
                answer = {}
        except ValueError:
            answer = {}
        return response.status, answer

    def request(self, endpoint: str, payload: dict[str, typing.Any]) -> tuple[int, dict[str, typing.Any]]:
        """Sends ``payload``. Returns the status and the answer of the first gateway that gave
        one that is not a server error; raises Unreachable if none did."""
        body = gzip.compress(json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8"), compresslevel=5)
        if self.current and time.monotonic() - self._switched >= self.failback:
            self.current = 0  # give the first gateway another go
        last_error = "no gateways"
        for step in range(len(self.hosts)):
            index = (self.current + step) % len(self.hosts)
            host = self.hosts[index]
            try:
                status, answer = self._post(host, endpoint, body)
                if status == 401 and answer.get("error") == "clock_skew" and "server_time" in answer:
                    self.clock_offset = float(answer["server_time"]) - time.time()
                    LOGGER.warning("Our clock is %.0f s off the gateway's; signing with the gateway's time",
                                   -self.clock_offset)  # fmt: skip
                    status, answer = self._post(host, endpoint, body)
            except (urllib3.exceptions.HTTPError, OSError) as e:
                last_error = f"{host}: {type(e).__name__}: {e}"
                LOGGER.debug("Gateway %s", last_error)
                continue
            if status >= 500:
                last_error = f"{host}: HTTP {status} {answer.get('error', '')}"
                continue
            if index != self.current:
                LOGGER.warning("Now using gateway %s", host)
                self.current = index
                self._switched = time.monotonic()
            return status, answer
        raise Unreachable(last_error)


class Shipper(threading.Thread):
    def __init__(
        self,
        gateway: Gateway,
        queue: state.Queue,
        positions: state.State,
        client_info: typing.Callable[[], dict[str, typing.Any]],
        stats: typing.Callable[[], dict[str, typing.Any]],
        max_docs: int = 250,
        max_idle: float = 15.0,
        heartbeat: float = 60.0,
        pending_poll: float = 30.0,
    ) -> None:
        super().__init__(name="shipper", daemon=True)
        self.gateway = gateway
        self.queue = queue
        self.state = positions
        self.client_info = client_info
        self.stats = stats
        self.max_docs = max_docs
        self.max_idle = max_idle
        self.heartbeat = heartbeat
        self.pending_poll = pending_poll
        self.stop = threading.Event()
        self.status = UNKNOWN
        self.sent = 0
        self.rejected = 0
        self.failures = 0
        self._last_contact = 0.0
        self._last_save = 0.0
        self._start_time = time.time()
        self._held: list[state.Entry] = []  # a batch that was being sent when we were told to stop

    # -- talking to the gateway ----------------------------------------------------------------

    def _envelope(self) -> dict[str, typing.Any]:
        info = self.client_info()
        info["time"] = time.time()
        stats = self.stats()
        stats.update(sent=self.sent, rejected=self.rejected, failures=self.failures,
                     uptime=int(time.time() - self._start_time))  # fmt: skip
        return {"v": 1, "client": info, "stats": stats}

    def _set_status(self, status: str, answer: dict[str, typing.Any]) -> None:
        if status == self.status:
            return
        self.status = status
        if status == APPROVED:
            LOGGER.info("The gateway accepts our key; sending as %s", answer.get("hostname", "?"))
        elif status == PENDING:
            LOGGER.warning(
                "Our key (%s) is waiting for an admin's approval at the gateway; holding our place until then",
                keys.fingerprint(keys.public_der(self.gateway.key)),
            )
        else:
            LOGGER.error("The gateway refuses our key: %s. Nothing will be sent until an admin changes that", status)

    def _status_of(self, code: int, answer: dict[str, typing.Any]) -> str | None:
        """What an answer says about our key, or None if it says nothing about it"""
        if code == 200:
            return APPROVED
        if code == 202:
            return PENDING
        if code == 403:
            return REVOKED if answer.get("status") == REVOKED else DENIED
        return None

    def hello(self) -> bool:
        """Asks the gateway where we stand. Returns whether an answer came."""
        try:
            code, answer = self.gateway.request("hello", self._envelope())
        except Unreachable as e:
            LOGGER.warning("No gateway reachable: %s", e)
            return False
        self._last_contact = time.monotonic()
        status = self._status_of(code, answer)
        if status is None:
            LOGGER.error("The gateway answered hello with HTTP %d: %s", code, answer.get("error", ""))
            return False
        self._set_status(status, answer)
        return True

    def _send(self, entries: list[state.Entry]) -> bool:
        """Sends the documents of ``entries``. True when they are dealt with for good (taken, or
        refused in a way that sending again cannot mend); False to try again later."""
        payload = self._envelope()
        payload["docs"] = [{"id": e.doc_id, "doc": e.doc} for e in entries]
        try:
            code, answer = self.gateway.request("ingest", payload)
        except Unreachable as e:
            self.failures += 1
            LOGGER.warning("No gateway reachable, %d documents held back: %s", len(entries), e)
            return False
        self._last_contact = time.monotonic()
        status = self._status_of(code, answer)
        if status is not None:
            self._set_status(status, answer)
        if code == 200:
            refused = answer.get("rejected") or []
            self.sent += len(entries) - len(refused)
            self.rejected += len(refused)
            if refused:
                LOGGER.warning("The backend refused %d of %d documents, e.g. %s", len(refused), len(entries), refused[0])
            return True
        if status is not None:
            return False  # pending, denied or revoked: keep the documents
        if code == 413 and len(entries) > 1:
            half = len(entries) // 2
            return self._send(entries[:half]) and self._send(entries[half:])
        # 400, a 413 for a single document, or something unforeseen: sending it again would get the
        # same answer for ever and hold up everything behind it
        self.rejected += len(entries)
        LOGGER.error("The gateway refused %d documents for good (HTTP %d: %s); dropping them",
                     len(entries), code, answer.get("error", ""))  # fmt: skip
        return True

    # -- the loop ------------------------------------------------------------------------------

    def _wait_for_approval(self) -> None:
        delay = 2.0
        while not self.stop.is_set() and self.status != APPROVED:
            reached = self.hello()
            if self.status == APPROVED:
                return
            if not reached:
                wait, delay = delay, min(delay * 2, MAX_BACKOFF)
            elif self.status == PENDING:
                wait = self.pending_poll
            else:
                wait = self.pending_poll * 10  # denied or revoked: an admin may yet change it
            self.stop.wait(wait)

    def _commit(self, entries: list[state.Entry]) -> None:
        for entry in entries:
            self.state.commit(entry)
        if time.monotonic() - self._last_save >= 2.0:
            self.save()

    def save(self) -> None:
        try:
            self.state.save()
            self._last_save = time.monotonic()
        except OSError as e:
            LOGGER.error("Cannot save state to %s: %s", self.state.path, e)

    def run(self) -> None:
        while not self.stop.is_set():
            if self.status != APPROVED:
                self._wait_for_approval()
                continue
            batch = self.queue.take(self.max_docs, self.max_idle, wait=1.0)
            if not batch:
                if time.monotonic() - self._last_contact >= self.heartbeat:
                    self.hello()
                if time.monotonic() - self._last_save >= 2.0:
                    self.save()
                continue
            if self.deliver(batch):
                self._commit(batch)
            else:
                self._held = batch
        self.save()

    def deliver(self, batch: list[state.Entry]) -> bool:
        """Sends a batch until it is dealt with. False only if we were told to stop first."""
        docs = [entry for entry in batch if entry.doc is not None]
        delay = 1.0
        while docs:
            if self.stop.is_set():
                return False
            if self.status != APPROVED:
                self._wait_for_approval()
                continue
            if self._send(docs):
                break
            if self.status == APPROVED:
                self.stop.wait(delay)
                delay = min(delay * 2, MAX_BACKOFF)
        return True

    def shutdown(self, wait: float = 10.0) -> None:
        """Stops, after one last try to send what is queued. Whatever is not acknowledged stays
        uncommitted, and is read again from the files at the next start."""
        self.stop.set()
        self.join(timeout=wait)
        if self.is_alive():
            return  # still in a request: leave the positions as they are
        if self.status == APPROVED:
            entries = self._held + self.queue.drain()
            group: list[state.Entry] = []
            docs = 0
            for entry in [*entries, None]:
                if entry is not None and (entry.doc is None or docs < self.max_docs):
                    group.append(entry)
                    docs += entry.doc is not None
                    continue
                # Positions are committed in order, and only up to the first batch that fails
                if docs and not self._send([e for e in group if e.doc is not None]):
                    break
                for done in group:
                    self.state.commit(done)
                group, docs = ([entry], int(entry.doc is not None)) if entry is not None else ([], 0)
        self.save()


class Printer(threading.Thread):
    """Stands in for the Shipper in a dry run: prints the documents, sends and saves nothing"""

    def __init__(self, queue: state.Queue) -> None:
        super().__init__(name="printer", daemon=True)
        self.queue = queue
        self.stop = threading.Event()

    def run(self) -> None:
        while not self.stop.is_set():
            for entry in self.queue.take(250, 0.5, wait=0.5):
                if entry.doc is not None:
                    print(json.dumps(entry.doc, default=str), flush=True)

    def shutdown(self) -> None:
        self.stop.set()
        self.join(timeout=2.0)
        for entry in self.queue.drain():
            if entry.doc is not None:
                print(json.dumps(entry.doc, default=str), flush=True)
