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

"""Finds the log files under the configured paths and follows them as they grow.

Files are followed by polling: every ``poll_interval`` each known file is stat'ed and anything new
is read; every ``scan_interval`` the directories are walked for files that have appeared. That
needs no inotify watches, and behaves the same on every release and file system.

Rotation is handled by identity (device and inode), not by name:

* the name now leads to another file (logrotate's default): the old file is read to its end and
  for a little longer, since daemons keep writing to it until they reopen their log; the new file
  is read from the top;
* the file got shorter (copytruncate): reading starts again from the top;
* the client was not running when it happened: the rotated file is looked for next to the name
  (``x.log.1``, ``x.log-20261210`` ...) and its unread tail is read first.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import glob
import hashlib
import logging
import os
import stat
import threading
import time
import typing

from . import logtypes, parser, state

LOGGER = logging.getLogger(__name__)

# Rotated, compressed and binary files. Loggy skips ".gz" and ".1" to ".7"; this is a superset.
DEFAULT_EXCLUDES = (
    "*.gz", "*.xz", "*.bz2", "*.zst", "*.zip", "*.[0-9]", "*.[0-9][0-9]",
    "*-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]", "*.journal", "*.journal~", "*/wtmp", "*/btmp",
    "*/lastlog", "*/faillog", "*/tallylog", "*.swp", "*.tmp", "*~", "*.pid", "*.lock", "*.db", "*.sqlite",
)  # fmt: skip

CHUNK = 1 << 20  # at most this much is read from one file in one pass
MAX_LINE = 64 * 1024  # a longer "line" is cut here
MAX_EXTRA_LINES = 500  # continuation lines folded into one multi-line entry, at most
MAX_EXTRA_BYTES = 256 * 1024


@dataclasses.dataclass
class Pending:
    """A multi-line entry that may still get more lines"""

    doc: dict[str, typing.Any]
    logtype: logtypes.LogType
    doc_id: str
    position: int
    extra: list[str] = dataclasses.field(default_factory=list)
    size: int = 0


@dataclasses.dataclass
class Tracked:
    path: str  # the name documents are filed under
    real_path: str  # where the bytes are; differs from path for a rotated file being finished
    ident: tuple[int, int]
    offset: int  # of the first byte not yet turned into an entry
    fh: typing.BinaryIO | None = None
    size: int = 0
    binary: bool = False
    pending: Pending | None = None
    last_data: float = 0.0
    drain_until: float | None = None  # set for a rotated file: when to stop following it
    unmatched: int = 0
    lines: int = 0


class Tailer:
    def __init__(
        self,
        paths: typing.Iterable[str],
        log_parser: parser.Parser,
        queue: state.Queue,
        positions: state.State,
        excludes: typing.Iterable[str] = (),
        poll_interval: float = 1.0,
        scan_interval: float = 10.0,
        backfill_max_bytes: int = 64 << 20,
        rotate_grace: float = 30.0,
        multiline_flush: float = 2.0,
        idle_close: float = 300.0,
    ) -> None:
        self.paths = [p for p in paths if p]
        self.parser = log_parser
        self.queue = queue
        self.state = positions
        self.excludes = tuple(DEFAULT_EXCLUDES) + tuple(excludes)
        self.poll_interval = poll_interval
        self.scan_interval = scan_interval
        self.backfill_max_bytes = backfill_max_bytes
        self.rotate_grace = rotate_grace
        self.multiline_flush = multiline_flush
        self.idle_close = idle_close
        self.files: dict[str, Tracked] = {}
        self.draining: list[Tracked] = []
        self.stop = threading.Event()
        self._last_scan = 0.0
        self._first_scan = positions.first_run
        self.lines_total = 0
        self.docs_total = 0
        self.unmatched_total = 0
        self._unmatched_by_path: dict[str, int] = {}

    # -- discovery -----------------------------------------------------------------------------

    def excluded(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, pattern) for pattern in self.excludes)

    def _candidates(self) -> typing.Iterator[str]:
        for base in self.paths:
            for root in glob.glob(base) if glob.has_magic(base) else [base]:
                if os.path.isdir(root):
                    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
                        for name in filenames:
                            yield os.path.join(dirpath, name)
                elif os.path.exists(root):
                    yield root

    def scan(self) -> None:
        """Starts following files that have appeared"""
        self._last_scan = time.monotonic()
        seen = set()
        for path in self._candidates():
            if path in seen or path in self.files or self.excluded(path):
                continue
            seen.add(path)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            self._track(path, st, rotated=False)
        if self._first_scan:
            self._first_scan = False
            self.state.mark_initialised()

    def _track(self, path: str, st: os.stat_result, rotated: bool) -> None:
        """Decides where reading of a newly noticed file starts"""
        ident = (st.st_dev, st.st_ino)
        saved = self.state.get(path)
        if rotated:
            offset = 0  # it took the place of a file we were following: all of it is new
        elif saved and (saved.get("dev"), saved.get("inode")) == ident and saved.get("offset", 0) <= st.st_size:
            offset = int(saved.get("offset", 0))
        elif saved:
            # Another file than the one we were reading, or a shorter one: rotated while we were away
            offset = 0
            self._drain_rotated(path, (saved.get("dev"), saved.get("inode")), int(saved.get("offset", 0)))
        elif self._first_scan:
            offset = st.st_size  # the very first run: only what is written from now on
        elif st.st_size > self.backfill_max_bytes:
            LOGGER.warning("%s is new to us and %d bytes long; starting at its end", path, st.st_size)
            offset = st.st_size
        else:
            offset = 0
        tracked = Tracked(path=path, real_path=path, ident=ident, offset=offset, size=st.st_size)
        tracked.last_data = time.monotonic()
        self.files[path] = tracked
        self.state.set_current(path, ident)
        if saved is None and offset:
            # Remember where we started, so that a restart does not take the file for a new one
            self.queue.put(state.Entry(source=path, ident=ident, position=offset))
        LOGGER.debug("Following %s from offset %d", path, offset)

    def _find_rotated(self, path: str, ident: tuple[typing.Any, typing.Any]) -> str | None:
        """The name a rotated file went to, if it is still next to the original"""
        for candidate in sorted(glob.glob(glob.escape(path) + "[.-]*")):
            if candidate.endswith((".gz", ".xz", ".bz2", ".zst")):
                continue
            try:
                st = os.stat(candidate)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) == ident:
                return candidate
        return None

    def _drain_rotated(self, path: str, ident: tuple[typing.Any, typing.Any], offset: int) -> None:
        """Queues the unread tail of a file that was rotated away, to be read before its successor"""
        real = self._find_rotated(path, ident)
        if real is None:
            return
        try:
            size = os.stat(real).st_size
        except OSError:
            return
        if size <= offset:
            return
        LOGGER.info("Reading the rest of %s (rotated to %s) from offset %d", path, real, offset)
        tracked = Tracked(path=path, real_path=real, ident=(int(ident[0]), int(ident[1])), offset=offset, size=size)
        tracked.drain_until = time.monotonic()  # read to its end once, then let go
        self._read(tracked, everything=True)
        self._retire(tracked)

    # -- reading -------------------------------------------------------------------------------

    def _emit(self, tracked: Tracked, doc: dict[str, typing.Any], doc_id: str, position: int) -> None:
        self.docs_total += 1
        self.queue.put(
            state.Entry(source=tracked.path, ident=tracked.ident, position=position, doc_id=doc_id, doc=doc)
        )

    def _mark(self, tracked: Tracked, position: int) -> None:
        self.queue.put(state.Entry(source=tracked.path, ident=tracked.ident, position=position))

    def _flush_pending(self, tracked: Tracked) -> None:
        pending = tracked.pending
        if pending is None:
            return
        tracked.pending = None
        self.parser.finish(pending.doc, pending.logtype, pending.extra)
        self._emit(tracked, pending.doc, pending.doc_id, pending.position)

    def _line(self, tracked: Tracked, raw: bytes, start: int, end: int, now: float) -> None:
        self.lines_total += 1
        tracked.lines += 1
        text = raw[:MAX_LINE].decode("utf-8", errors="replace").rstrip("\r\n")
        if not text.strip():
            self._flush_pending(tracked)  # a blank line ends a multi-line entry
            self._mark(tracked, end)
            return
        parsed = self.parser.parse(tracked.path, text, now)
        pending = tracked.pending
        if parsed is None:
            if (
                pending is not None
                and len(pending.extra) < MAX_EXTRA_LINES
                and pending.size < MAX_EXTRA_BYTES
                and (pending.logtype.continuation is None or pending.logtype.continuation.match(text))
            ):
                pending.extra.append(text)
                pending.size += len(text)
                pending.position = end
                return
            self._flush_pending(tracked)
            tracked.unmatched += 1
            self.unmatched_total += 1
            self._unmatched_by_path[tracked.path] = self._unmatched_by_path.get(tracked.path, 0) + 1
            self._mark(tracked, end)
            return
        self._flush_pending(tracked)
        ident = f"{tracked.ident[0]}:{tracked.ident[1]}:{start}:".encode("ascii")
        doc_id = hashlib.sha256(ident + raw).hexdigest()[:40]
        if parsed.logtype is not None and parsed.logtype.multiline:
            tracked.pending = Pending(doc=parsed.doc, logtype=parsed.logtype, doc_id=doc_id, position=end)
        else:
            self._emit(tracked, parsed.doc, doc_id, end)

    def _open(self, tracked: Tracked) -> bool:
        if tracked.fh is not None:
            return True
        try:
            fh = open(tracked.real_path, "rb")  # noqa: SIM115 - kept open across passes
        except OSError as e:
            LOGGER.debug("Cannot open %s: %s", tracked.real_path, e)
            return False
        st = os.fstat(fh.fileno())
        if (st.st_dev, st.st_ino) != tracked.ident:
            fh.close()  # replaced between stat and open; the next pass sees the rotation
            return False
        tracked.fh = fh
        return True

    def _read(self, tracked: Tracked, everything: bool = False) -> bool:
        """Reads what is new in one file. Returns whether there is more waiting."""
        if tracked.binary or not self._open(tracked):
            return False
        fh = tracked.fh
        assert fh is not None  # noqa: S101 - _open() just made sure
        now_mono = time.monotonic()
        while True:
            if self.queue.full() and not everything:
                return True
            try:
                size = os.fstat(fh.fileno()).st_size
            except OSError:
                return False
            tracked.size = size
            if size < tracked.offset:
                LOGGER.info("%s was truncated; reading it from the top", tracked.path)
                self._flush_pending(tracked)
                tracked.offset = 0
            if size == tracked.offset:
                return False
            try:
                fh.seek(tracked.offset)
                data = fh.read(CHUNK)
            except OSError as e:
                LOGGER.warning("Cannot read %s: %s", tracked.real_path, e)
                return False
            if not data:
                return False
            if tracked.offset == 0 and b"\0" in data[:4096]:
                LOGGER.info("%s looks binary; not following it", tracked.path)
                tracked.binary = True
                self._close(tracked)
                return False
            tracked.last_data = now_mono
            now = self.parser.clock.now()
            start = tracked.offset
            position = 0
            while True:
                newline = data.find(b"\n", position)
                if newline < 0:
                    break
                self._line(tracked, data[position:newline], start + position, start + newline + 1, now)
                position = newline + 1
            if position == 0 and len(data) >= MAX_LINE:
                # No line end in sight: take what there is as one (cut) line, and move on
                self._line(tracked, data, start, start + len(data), now)
                position = len(data)
            tracked.offset = start + position
            if position == 0:
                return False  # an unfinished line: wait for the rest of it
            if tracked.offset >= size and not everything:
                return False
            if not everything:
                return True

    def _close(self, tracked: Tracked) -> None:
        if tracked.fh is not None:
            try:
                tracked.fh.close()
            except OSError:
                pass
            tracked.fh = None

    def _retire(self, tracked: Tracked) -> None:
        self._flush_pending(tracked)
        self._close(tracked)

    def _check_rotation(self, tracked: Tracked) -> bool:
        """True if the file is still the one at its path"""
        try:
            st: os.stat_result | None = os.stat(tracked.path)
        except OSError:
            st = None
        if st is not None and (st.st_dev, st.st_ino) == tracked.ident:
            tracked.size = st.st_size
            return True
        # The name leads elsewhere now (or nowhere). Finish the old file, then follow the new one.
        del self.files[tracked.path]
        if tracked.fh is None and not tracked.binary:
            real = self._find_rotated(tracked.path, tracked.ident)
            if real is not None:
                tracked.real_path = real
        if not tracked.binary and (tracked.fh is not None or tracked.real_path != tracked.path):
            self._read(tracked, everything=True)
            tracked.drain_until = time.monotonic() + self.rotate_grace
            self.draining.append(tracked)
        else:
            self._retire(tracked)
        if st is not None and stat.S_ISREG(st.st_mode) and not self.excluded(tracked.path):
            LOGGER.info("%s was rotated; following the new file", tracked.path)
            self._track(tracked.path, st, rotated=True)
        else:
            self.state.forget_current(tracked.path)
        return False

    def poll(self) -> bool:
        """One pass over every file. Returns whether any file has more waiting to be read."""
        more = False
        now = time.monotonic()
        for tracked in list(self.draining):
            if self._read(tracked):
                more = True
                tracked.drain_until = now + self.rotate_grace
            elif tracked.drain_until is not None and now >= tracked.drain_until:
                self._retire(tracked)
                self.draining.remove(tracked)
        for tracked in list(self.files.values()):
            if not self._check_rotation(tracked):
                continue
            if tracked.binary:
                continue
            if tracked.size != tracked.offset or tracked.fh is not None:
                if self._read(tracked):
                    more = True
            idle = now - tracked.last_data
            if tracked.pending is not None and idle >= self.multiline_flush:
                self._flush_pending(tracked)
            if tracked.fh is not None and idle >= self.idle_close and tracked.pending is None:
                self._close(tracked)
        return more

    def run(self) -> None:
        """Follows the files until ``stop`` is set"""
        while not self.stop.is_set():
            if time.monotonic() - self._last_scan >= self.scan_interval:
                try:
                    self.scan()
                except OSError as e:
                    LOGGER.warning("Scan failed: %s", e)
            more = self.poll()
            if self.queue.full():
                self.queue.wait_for_room(1.0)
            elif not more:
                self.stop.wait(self.poll_interval)
        for tracked in list(self.files.values()) + self.draining:
            self._retire(tracked)

    # -- reporting -----------------------------------------------------------------------------

    def stats(self) -> dict[str, typing.Any]:
        files = list(self.files.values())
        top = sorted(self._unmatched_by_path.items(), key=lambda item: -item[1])[:25]
        return {
            "files": len(files),
            "lag_bytes": sum(max(0, t.size - t.offset) for t in files if not t.binary),
            "lines": self.lines_total,
            "docs": self.docs_total,
            "unmatched": self.unmatched_total,
            "unmatched_by_path": dict(top),
            "queued": len(self.queue),
        }
