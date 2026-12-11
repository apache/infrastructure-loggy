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

"""What the client remembers between runs, and the queue between reading and sending.

The state file holds, for every file followed, how far the gateway has acknowledged it. A line is
only ever counted as done when the gateway has taken it (or when it matched no log type and there
was nothing to send), so the log files themselves are the spool: after an outage, a restart, or a
wait for approval, reading resumes where the acknowledgements stopped.
"""

from __future__ import annotations

import collections
import dataclasses
import json
import os
import threading
import time
import typing

Doc = dict[str, typing.Any]


@dataclasses.dataclass
class Entry:
    """Something read from a source. ``doc`` is None for a line that produced nothing to send:
    it still moves the source's position forward once everything before it is acknowledged."""

    source: str  # the file's path, or "journald"
    ident: typing.Any  # (device, inode) of the file the position is in; None for the journal
    position: typing.Any  # byte offset after this entry, or a journal cursor
    doc_id: str | None = None
    doc: Doc | None = None
    queued_at: float = 0.0


class State:
    """Positions acknowledged so far, kept in a JSON file that is replaced atomically."""

    def __init__(self, path: str | None) -> None:
        self.path = path
        self.files: dict[str, dict[str, typing.Any]] = {}
        self.journal_cursor: str | None = None
        self.first_run = True
        # Which file is at each path right now. An acknowledgement for the file that used to be
        # there (rotated away, still being finished) must not replace the newer file's position.
        self._current: dict[str, tuple[int, int]] = {}
        self._dirty = False
        self._lock = threading.Lock()
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
                self.files = dict(data.get("files", {}))
                self.journal_cursor = data.get("journal_cursor")
                self.first_run = False
            except (OSError, ValueError):
                # Unreadable state is treated as no state: start at the end of everything again
                self.files = {}

    def get(self, path: str) -> dict[str, typing.Any] | None:
        with self._lock:
            entry = self.files.get(path)
            return dict(entry) if entry else None

    def commit(self, entry: Entry) -> None:
        with self._lock:
            if entry.source == "journald":
                self.journal_cursor = entry.position
            else:
                dev, inode = entry.ident
                current = self._current.get(entry.source)
                saved = self.files.get(entry.source)
                if current is not None and current != (dev, inode) and saved and saved.get("inode") == current[1]:
                    return
                self.files[entry.source] = {"dev": dev, "inode": inode, "offset": entry.position}
            self._dirty = True

    def set_current(self, path: str, ident: tuple[int, int]) -> None:
        with self._lock:
            self._current[path] = ident

    def forget_current(self, path: str) -> None:
        with self._lock:
            self._current.pop(path, None)

    def forget(self, path: str) -> None:
        with self._lock:
            if self.files.pop(path, None) is not None:
                self._dirty = True

    def mark_initialised(self) -> None:
        with self._lock:
            self.first_run = False
            self._dirty = True

    def save(self, force: bool = False) -> None:
        if not self.path:
            return
        with self._lock:
            if not (self._dirty or force):
                return
            data = {"version": 1, "saved": time.time(), "files": self.files, "journal_cursor": self.journal_cursor}
            self._dirty = False
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)


class Queue:
    """Entries waiting to be sent, in the order they were read.

    Bounded by the number of documents: when it is full the readers stop reading, and the files
    keep the rest."""

    def __init__(self, max_docs: int = 5000) -> None:
        self.max_docs = max_docs
        self._entries: collections.deque[Entry] = collections.deque()
        self._docs = 0
        self._cond = threading.Condition()

    def __len__(self) -> int:
        return self._docs

    def full(self) -> bool:
        return self._docs >= self.max_docs

    def put(self, entry: Entry) -> None:
        with self._cond:
            entry.queued_at = time.monotonic()
            if entry.doc is None:
                # Positions with nothing to send only matter as "the latest": keep one per run
                last = self._entries[-1] if self._entries else None
                if last is not None and last.doc is None and last.source == entry.source and last.ident == entry.ident:
                    last.position = entry.position
                    return
            else:
                self._docs += 1
            self._entries.append(entry)
            self._cond.notify_all()

    def wait_for_room(self, timeout: float) -> bool:
        with self._cond:
            if self._docs >= self.max_docs:
                self._cond.wait(timeout)
            return self._docs < self.max_docs

    def take(self, max_docs: int, max_idle: float, wait: float) -> list[Entry]:
        """A batch, once there are ``max_docs`` documents or the oldest entry has waited
        ``max_idle`` seconds; otherwise nothing, after at most ``wait`` seconds."""
        deadline = time.monotonic() + wait
        with self._cond:
            while True:
                if self._entries:
                    age = time.monotonic() - self._entries[0].queued_at
                    only_positions = self._docs == 0
                    if self._docs >= max_docs or age >= max_idle or (only_positions and age >= 1.0):
                        break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._cond.wait(min(remaining, 0.5))
            batch: list[Entry] = []
            docs = 0
            while self._entries:
                if self._entries[0].doc is not None:
                    if docs >= max_docs:
                        break
                    docs += 1
                batch.append(self._entries.popleft())
            self._docs -= docs
            self._cond.notify_all()
            return batch

    def drain(self) -> list[Entry]:
        """Everything, now: for shutdown"""
        with self._cond:
            batch = list(self._entries)
            self._entries.clear()
            self._docs = 0
            self._cond.notify_all()
            return batch
