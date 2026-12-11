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

"""Turning the date text of a log entry into a point in time.

Why this needs care: what a machine writes depends on its release and its settings.

* Ubuntu 18.04 - 22.04: rsyslog writes the traditional format, ``Dec 10 09:17:01``. It has no
  year and no zone; it is the host's local time.
* Ubuntu 24.04 and later (26.04 included): rsyslog writes RFC 3339 with microseconds and the zone
  offset, ``2026-12-10T09:17:01.123456+00:00``.
* The journal has microseconds since the epoch, in UTC.
* Applications each have their own: Apache access logs carry a zone, Apache error logs, Tomcat,
  dpkg, fail2ban and cloud-init do not.

So: a stamp with a zone is taken as it is; a stamp without one is read in the host's local zone
(or the zone named in the client's config); a stamp without a year gets the year from the clock,
stepping back a year when that would otherwise put the entry in the future (a "Dec 31" line read
on January 1st).

Everything here returns seconds since the epoch (a float), or None when the text is not a date.
"""

from __future__ import annotations

import calendar
import datetime
import re
import time
import zoneinfo

MONTHS = {
    name: number
    for number, name in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), start=1
    )
}

# How far into the future a year-less stamp may land before it is taken to be from last year.
FUTURE_SLACK = 2 * 86400

OUTPUT_FORMAT = "%Y/%m/%d %H:%M:%S"  # what Loggy stores, and what the loggy-* mapping expects

_RFC3339 = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[T ]\s*(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?"
)
_BSD = re.compile(r"(?:(\d{4})\s+)?([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:\s+(\d{4}))?")
_CLF = re.compile(r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}))?")
_SLASH = re.compile(r"(\d{4})/(\d{2})/(\d{2})\s+(\d{2}):(\d{2}):(\d{2})")
_TOMCAT = re.compile(r"(\d{1,2})-([A-Za-z]{3})-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?")
_JUL = re.compile(r"([A-Za-z]{3})\s+(\d{1,2}),\s+(\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})\s+([AP]M)")
_EPOCH = re.compile(r"(\d{9,10})(?:\.(\d+))?")
_EPOCH_MS = re.compile(r"\d{13}")


class Clock:
    """The zone that zone-less stamps are read in, and the present moment.

    ``zone`` is an IANA name ("Europe/Copenhagen", "UTC"), or None for the host's own zone.
    ``now`` can be fixed, for tests."""

    def __init__(self, zone: str | None = None, now: float | None = None) -> None:
        self.zone = zoneinfo.ZoneInfo(zone) if zone else None
        self._now = now

    def now(self) -> float:
        return self._now if self._now is not None else time.time()

    def local(self, year: int, month: int, day: int, hour: int, minute: int, second: int, frac: float) -> float:
        """A wall-clock time in this clock's zone, as seconds since the epoch."""
        naive = datetime.datetime(year, month, day, hour, minute, second)
        if self.zone is not None:
            aware = naive.replace(tzinfo=self.zone)
        else:
            aware = naive.astimezone()  # a naive datetime is taken to be in the system's zone
        return aware.timestamp() + frac


def _fraction(digits: str | None) -> float:
    return float("0." + digits) if digits else 0.0


def _offset(text: str) -> int:
    """'+01:00', '-0530' or 'Z' as seconds east of UTC"""
    if text in ("Z", "z"):
        return 0
    sign = -1 if text[0] == "-" else 1
    digits = text[1:].replace(":", "")
    return sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)


def _utc(year: int, month: int, day: int, hour: int, minute: int, second: int) -> float:
    return float(calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0)))


def _build(
    clock: Clock, year: int, month: int, day: int, hour: int, minute: int, second: int, frac: float, zone: str | None
) -> float | None:
    try:
        if second == 60:  # a leap second, which neither calendar nor datetime will take
            second = 59
        if zone:
            return _utc(year, month, day, hour, minute, second) - _offset(zone) + frac
        return clock.local(year, month, day, hour, minute, second, frac)
    except (ValueError, OverflowError):
        return None


def parse_rfc3339(text: str, clock: Clock) -> float | None:
    """2026-12-10T09:17:01.123456+00:00, and its relatives with a space, a comma or no zone"""
    m = _RFC3339.search(text)
    if not m:
        return None
    y, mo, d, h, mi, s = (int(g) for g in m.groups()[:6])
    return _build(clock, y, mo, d, h, mi, s, _fraction(m.group(7)), m.group(8))


def parse_bsd(text: str, clock: Clock) -> float | None:
    """'Dec 10 09:17:01', the traditional syslog stamp. Also with the year in front or behind
    ('Thu Dec 10 09:17:01.123456 2026', as Apache's error log writes it)."""
    m = _BSD.search(text)
    if not m:
        return None
    month = MONTHS.get(m.group(2).lower())
    if month is None:
        return None
    day, h, mi, s = int(m.group(3)), int(m.group(4)), int(m.group(5)), int(m.group(6))
    frac = _fraction(m.group(7))
    year_text = m.group(8) or m.group(1)
    if year_text:
        return _build(clock, int(year_text), month, day, h, mi, s, frac, None)
    # No year: this year, unless that is in the future, then the last year in which the date exists
    now = clock.now()
    this_year = time.gmtime(now).tm_year
    for year in range(this_year, this_year - 5, -1):
        stamp = _build(clock, year, month, day, h, mi, s, frac, None)
        if stamp is not None and stamp <= now + FUTURE_SLACK:
            return stamp
    return None


def parse_clf(text: str, clock: Clock) -> float | None:
    """10/Dec/2026:09:17:01 +0000, the Apache/Tomcat access log stamp"""
    m = _CLF.search(text)
    if not m:
        return None
    month = MONTHS.get(m.group(2).lower())
    if month is None:
        return None
    return _build(
        clock, int(m.group(3)), month, int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)), 0.0,
        m.group(7),
    )


def parse_slash(text: str, clock: Clock) -> float | None:
    """2026/12/10 09:17:01, as rsync writes"""
    m = _SLASH.search(text)
    if not m:
        return None
    y, mo, d, h, mi, s = (int(g) for g in m.groups())
    return _build(clock, y, mo, d, h, mi, s, 0.0, None)


def parse_tomcat(text: str, clock: Clock) -> float | None:
    """10-Dec-2026 09:17:01.123, Tomcat 8 and later"""
    m = _TOMCAT.search(text)
    if not m:
        return None
    month = MONTHS.get(m.group(2).lower())
    if month is None:
        return None
    return _build(
        clock, int(m.group(3)), month, int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)),
        _fraction(m.group(7)), None,
    )


def parse_jul(text: str, clock: Clock) -> float | None:
    """Dec 10, 2026 9:17:01 AM, java.util.logging's default (Tomcat 7 and older)"""
    m = _JUL.search(text)
    if not m:
        return None
    month = MONTHS.get(m.group(1).lower())
    if month is None:
        return None
    hour = int(m.group(4)) % 12
    if m.group(7) == "PM":
        hour += 12
    return _build(clock, int(m.group(3)), month, int(m.group(2)), hour, int(m.group(5)), int(m.group(6)), 0.0, None)


def parse_epoch(text: str, clock: Clock) -> float | None:  # noqa: ARG001 - same signature as the others
    """Seconds since the epoch, with or without a fraction; or milliseconds (13 digits)"""
    text = text.strip()
    if _EPOCH_MS.fullmatch(text):
        return int(text) / 1000.0
    m = _EPOCH.fullmatch(text)
    if not m:
        return None
    return int(m.group(1)) + _fraction(m.group(2))


def parse_hexepoch(text: str, clock: Clock) -> float | None:
    """slapd 2.6's log file stamp: seconds since the epoch and nanoseconds, both in hex (6b1b7ac9.2b86ffc3)"""
    m = _HEXEPOCH.match(text)
    if not m:
        return None
    nanoseconds = int(m.group(2), 16)
    if nanoseconds >= 1_000_000_000:
        return None
    return int(m.group(1), 16) + nanoseconds / 1e9


_HEXEPOCH = re.compile(r"^([0-9a-f]{8,16})\.([0-9a-f]{8})$")

PARSERS = {
    "rfc3339": parse_rfc3339,
    "bsd": parse_bsd,
    "clf": parse_clf,
    "slash": parse_slash,
    "tomcat": parse_tomcat,
    "jul": parse_jul,
    "epoch": parse_epoch,
    "hexepoch": parse_hexepoch,  # only for types that name it; not in ANY_ORDER
}
# Tried in this order when a log type does not say what it writes. Most specific first.
ANY_ORDER = ("rfc3339", "clf", "tomcat", "jul", "slash", "bsd", "epoch")


def parse(text: str | None, clock: Clock, kinds: tuple[str, ...] = ANY_ORDER) -> float | None:
    """The time that ``text`` names, trying each of ``kinds`` in turn."""
    if not text:
        return None
    for kind in kinds:
        stamp = PARSERS[kind](text, clock)
        if stamp is not None:
            return stamp
    return None


def format_utc(stamp: float) -> str:
    """Seconds since the epoch as Loggy's ``yyyy/MM/dd HH:mm:ss``, in UTC"""
    return time.strftime(OUTPUT_FORMAT, time.gmtime(stamp))
