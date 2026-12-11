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

"""Turns one line of a log file into the JSON object Loggy would have made of it.

Fields every document gets here: the fields of its type, ``filepath``, ``logtype``, ``timestamp``
(epoch seconds when the line was read, as in Loggy), ``@timestamp`` (the same moment, as text in
UTC), ``sequence_id`` (orders entries read in the same second) and, when the entry carries a date
that can be read, ``entry_timestamp`` (that date, in UTC).

``host``, ``@node``, ``@version``, the fingerprints and ``@received`` are stamped by the gateway.
"""

from __future__ import annotations

import fnmatch
import json
import re
import threading
import typing

from . import enrich, logtypes, qmail, redact, slapd, timestamps

Doc = dict[str, typing.Any]
_HEX_ESCAPE = re.compile(r"\\x..")


class Parsed(typing.NamedTuple):
    doc: Doc
    logtype: logtypes.LogType | None  # None for a <%JSON%> line and for an "unknown" entry


class Parser:
    def __init__(self, clock: timestamps.Clock | None = None, ship_unmatched: typing.Iterable[str] = ()) -> None:
        self.clock = clock or timestamps.Clock()
        self.ship_unmatched = tuple(ship_unmatched)
        self._order: dict[str, tuple[logtypes.LogType, ...]] = {}
        self._sequence: dict[str, list[int]] = {}  # logtype -> [second, counter]
        self._lock = threading.Lock()  # the journal reader stamps documents from its own thread
        self.qmail = qmail.Analyser()
        self.puppet = redact.PuppetRedactor()
        self.slapd = slapd.Tracker()

    def _types_for(self, path: str) -> tuple[logtypes.LogType, ...]:
        """The types to try for a file, those hinted by its path first"""
        order = self._order.get(path)
        if order is None:
            hinted = [t for t in logtypes.TYPES if t.path_hint is not None and t.path_hint.search(path)]
            rest = [t for t in logtypes.TYPES if t not in hinted and not t.path_only]
            order = tuple(hinted + rest)
            if len(self._order) > 4096:  # paths come and go (dated file names); don't grow forever
                self._order.clear()
            self._order[path] = order
        return order

    def _sequence_id(self, logtype: str, now: float) -> int:
        second = int(now)
        with self._lock:
            state = self._sequence.setdefault(logtype, [second, 0])
            if state[0] != second:
                state[0], state[1] = second, 0
            state[1] += 1
            return second * 10000 + state[1]

    def stamp(self, doc: Doc, now: float) -> Doc:
        """What every document gets, whatever its type"""
        logtype = str(doc["logtype"])
        doc["timestamp"] = now
        doc["@timestamp"] = timestamps.format_utc(now)
        doc["sequence_id"] = self._sequence_id(logtype, now)
        if "geo_lat" in doc and "geo_long" in doc:
            try:
                doc["geo_location"] = {"lat": float(doc["geo_lat"]), "lon": float(doc["geo_long"])}
            except (ValueError, TypeError):
                pass
        enrich.access(doc)
        return doc

    def _entry_time(self, doc: Doc, logtype: logtypes.LogType) -> float | None:
        """Reads the entry's own date into entry_timestamp. Returns it as seconds since the epoch."""
        if logtype.name == "qmail":
            stamp = qmail.tai64n(str(doc.get("mid", "")))
        elif logtype.date_field is None:
            return None
        else:
            text = doc.get(logtype.date_field)
            if not isinstance(text, str):
                return None
            stamp = timestamps.parse(text, self.clock, logtype.date_kinds or timestamps.ANY_ORDER)
        if stamp is not None:
            doc["entry_timestamp"] = timestamps.format_utc(stamp)
        elif logtype.date_field == "entry_timestamp":
            del doc["entry_timestamp"]  # not a time after all; the mapping would refuse it
        return stamp

    def enrich(self, doc: Doc, stamp: float | None) -> None:
        """Adds the fields that can be read out of an entry of a known type"""
        name = doc["logtype"]
        enricher = enrich.ENRICHERS.get(name)
        if enricher is not None:
            enricher(doc)
        if name == "qmail":
            self.qmail(doc, stamp)
        elif name == "slapd":
            self.slapd(doc)
        elif name == "syslog":
            program = str(doc.get("program", "")).lower()
            if program.startswith("puppet"):
                self.puppet(doc)
            elif program.startswith("qmail"):
                self.qmail(doc, stamp)

    def _json_line(self, path: str, logtype: str, text: str, now: float) -> Parsed | None:
        try:
            try:
                doc = json.loads(text)
            except json.JSONDecodeError:
                doc = json.loads(_HEX_ESCAPE.sub("?", text))  # in case \x[..] has been used
        except json.JSONDecodeError:
            return None
        if not isinstance(doc, dict):
            return None
        doc["filepath"] = path
        doc["logtype"] = logtype
        # As Loggy: an epoch in entry_timestamp becomes the date format the index expects
        entry = doc.get("entry_timestamp")
        if isinstance(entry, (int, float)) and not isinstance(entry, bool):
            entry = str(entry)
        if isinstance(entry, str):
            stamp = timestamps.parse_epoch(entry, self.clock)
            if stamp is not None:
                doc["entry_timestamp"] = timestamps.format_utc(stamp)
        return Parsed(self.stamp(doc, now), None)

    def parse(self, path: str, line: str, now: float | None = None) -> Parsed | None:
        """The document for one line, or None if the line is of no known type."""
        if now is None:
            now = self.clock.now()
        line = line.rstrip()
        if not line:
            return None
        m = logtypes.JSON_LINE.match(line)
        if m:
            return self._json_line(path, m.group(1), m.group(2), now)
        for logtype in self._types_for(path):
            m = logtype.regex.match(line)
            if not m:
                continue
            doc: Doc = {key: value for key, value in m.groupdict().items() if value is not None}
            doc["filepath"] = path
            doc["logtype"] = logtype.name
            self.enrich(doc, self._entry_time(doc, logtype))
            return Parsed(self.stamp(doc, now), logtype)
        if self.ship_unmatched and any(fnmatch.fnmatch(path, pattern) for pattern in self.ship_unmatched):
            return Parsed(self.stamp({"filepath": path, "logtype": "unknown", "message": line}, now), None)
        return None

    @staticmethod
    def finish(doc: Doc, logtype: logtypes.LogType, extra: list[str]) -> None:
        """Completes a multi-line entry with the lines that followed it"""
        finisher = enrich.FINISHERS.get(logtype.name)
        if finisher is not None:
            finisher(doc, extra)
