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

"""An optional second input: the systemd journal.

Off unless ``journald.enabled`` is set. It follows ``journalctl -o json --follow`` and files each
entry as type ``syslog``, with the fields a syslog line gives (date, host, type, message) plus
``unit``, ``priority``, ``severity`` and ``facility``. ``filepath`` is ``journald``.

The journal knows each entry's time to the microsecond, in UTC, so ``entry_timestamp`` needs no
guessing here. The position is the journal's cursor, saved once the gateway has the entry.

A machine that also runs rsyslog writes most of these entries to /var/log/syslog too. Follow one
or the other for a given service, or name the units to take from the journal (``journald.units``).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import subprocess
import threading
import typing

from . import enrich, parser, state, timestamps

LOGGER = logging.getLogger(__name__)
JOURNALCTL = "journalctl"


def to_doc(entry: dict[str, typing.Any]) -> tuple[dict[str, typing.Any], float] | None:
    """A journal entry (as journalctl -o json prints it) as a syslog document, and its time"""
    message = entry.get("MESSAGE")
    if isinstance(message, list):  # bytes that are not UTF-8 come as a list of numbers
        try:
            message = bytes(message).decode("utf-8", errors="replace")
        except (ValueError, TypeError):
            return None
    if not isinstance(message, str) or not message.strip():
        return None
    try:
        stamp = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
    except (KeyError, ValueError, TypeError):
        return None
    ident = entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or "unknown"
    pid = entry.get("_PID") or entry.get("SYSLOG_PID")
    when = datetime.datetime.fromtimestamp(stamp, tz=datetime.timezone.utc)
    doc: dict[str, typing.Any] = {
        "date": when.isoformat(timespec="microseconds"),
        "host": entry.get("_HOSTNAME", ""),
        "type": f"{ident}[{pid}]" if pid else str(ident),
        "message": message,
        "filepath": "journald",
        "logtype": "syslog",
    }
    unit = entry.get("_SYSTEMD_UNIT") or entry.get("UNIT") or entry.get("_SYSTEMD_USER_UNIT")
    if unit:
        doc["unit"] = unit
    try:
        priority = int(entry.get("PRIORITY", ""))
        doc["priority"] = priority
        doc["severity"] = enrich.SEVERITIES[priority]
    except (ValueError, TypeError, IndexError):
        pass
    try:
        doc["facility"] = enrich.FACILITIES[int(entry.get("SYSLOG_FACILITY", ""))]
    except (ValueError, TypeError, IndexError):
        pass
    return doc, stamp


class JournalReader(threading.Thread):
    def __init__(
        self, log_parser: parser.Parser, queue: state.Queue, positions: state.State, units: typing.Iterable[str] = ()
    ) -> None:
        super().__init__(name="journald", daemon=True)
        self.parser = log_parser
        self.queue = queue
        self.state = positions
        self.units = list(units)
        self.stop = threading.Event()
        self.process: subprocess.Popen[str] | None = None
        self.entries = 0

    def _command(self, cursor: str | None) -> list[str]:
        command = [JOURNALCTL, "--output=json", "--follow", "--no-pager", "--quiet"]
        command += [f"--after-cursor={cursor}"] if cursor else ["--lines=0"]
        for unit in self.units:
            command += ["--unit", unit]
        return command

    def handle(self, line: str) -> None:
        try:
            entry = json.loads(line)
        except ValueError:
            return
        cursor = entry.get("__CURSOR") if isinstance(entry, dict) else None
        if not cursor:
            return
        converted = to_doc(entry)
        if converted is None:
            self.queue.put(state.Entry(source="journald", ident=None, position=cursor))
            return
        doc, stamp = converted
        doc["entry_timestamp"] = timestamps.format_utc(stamp)
        self.parser.enrich(doc, stamp)
        self.parser.stamp(doc, self.parser.clock.now())
        doc_id = hashlib.sha256(b"journald:" + cursor.encode("utf-8")).hexdigest()[:40]
        self.entries += 1
        self.queue.put(state.Entry(source="journald", ident=None, position=cursor, doc_id=doc_id, doc=doc))

    def run(self) -> None:
        cursor = self.state.journal_cursor
        while not self.stop.is_set():
            try:
                self.process = subprocess.Popen(  # noqa: S603 - a fixed command, no shell
                    self._command(cursor), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                    encoding="utf-8", errors="replace",
                )
            except OSError as e:
                LOGGER.error("Cannot run journalctl, the journal will not be followed: %s", e)
                return
            got_any = False
            assert self.process.stdout is not None  # noqa: S101 - stdout=PIPE above
            for line in self.process.stdout:
                if self.stop.is_set():
                    break
                while self.queue.full() and not self.stop.is_set():
                    self.queue.wait_for_room(1.0)
                got_any = True
                self.handle(line)
            self.process.wait()
            if self.stop.is_set():
                break
            if cursor and not got_any:
                # A cursor the journal no longer has (rotated away) makes journalctl give up at once
                LOGGER.warning("journalctl ended; starting again from the present")
                cursor = None
            else:
                cursor = self.state.journal_cursor or cursor
            self.stop.wait(5.0)

    def shutdown(self) -> None:
        self.stop.set()
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
