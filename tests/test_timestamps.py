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
import pytest

from loggy_client import timestamps

NOW = 1796894221.0  # 2026-12-10 09:17:01 UTC
UTC = timestamps.Clock("UTC", now=NOW)
CPH = timestamps.Clock("Europe/Copenhagen", now=NOW)


def fmt(stamp):
    return timestamps.format_utc(stamp)


def test_traditional_syslog_is_local_time_without_year():
    # Ubuntu 18.04 - 22.04
    assert fmt(timestamps.parse("Dec 10 09:17:01", UTC)) == "2026/12/10 09:17:01"
    assert fmt(timestamps.parse("Dec 10 09:17:01", CPH)) == "2026/12/10 08:17:01"
    assert fmt(timestamps.parse("Dec  1 00:00:01", UTC)) == "2026/12/01 00:00:01"


def test_rfc3339_syslog_carries_its_zone():
    # Ubuntu 24.04 and later
    for clock in (UTC, CPH):
        assert fmt(timestamps.parse("2026-12-10T09:17:01.123456+00:00", clock)) == "2026/12/10 09:17:01"
        assert fmt(timestamps.parse("2026-12-10T10:17:01.5+01:00", clock)) == "2026/12/10 09:17:01"
        assert fmt(timestamps.parse("2026-12-10T09:17:01Z", clock)) == "2026/12/10 09:17:01"
    assert timestamps.parse("2026-12-10T09:17:01.250000+00:00", UTC) == pytest.approx(NOW + 0.25)


def test_year_rollover():
    january = timestamps.Clock("UTC", now=1798761700.0)  # 2027-01-01 00:01:40 UTC
    assert fmt(timestamps.parse("Dec 31 23:59:58", january)) == "2026/12/31 23:59:58"
    assert fmt(timestamps.parse("Jan  1 00:00:05", january)) == "2027/01/01 00:00:05"


def test_leap_day_without_year():
    march_2029 = timestamps.Clock("UTC", now=1867000000.0)  # 2029 is not a leap year
    assert fmt(timestamps.parse("Feb 29 12:00:00", march_2029)) == "2028/02/29 12:00:00"


def test_dst_summer_time():
    assert fmt(timestamps.parse("Jul 10 09:17:01", CPH)) == "2026/07/10 07:17:01"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("10/Dec/2026:09:17:01 +0000", "2026/12/10 09:17:01"),
        ("10/Dec/2026:10:17:01 +0100", "2026/12/10 09:17:01"),
        ("Thu Dec 10 09:17:01.123456 2026", "2026/12/10 09:17:01"),
        ("2026/12/10 09:17:01", "2026/12/10 09:17:01"),
        ("2026-12-10 09:17:01,123", "2026/12/10 09:17:01"),
        ("10-Dec-2026 09:17:01.123", "2026/12/10 09:17:01"),
        ("Dec 10, 2026 9:17:01 PM", "2026/12/10 21:17:01"),
        ("Dec 10, 2026 12:17:01 AM", "2026/12/10 00:17:01"),
        ("1796894221", "2026/12/10 09:17:01"),
        ("1796894221.123", "2026/12/10 09:17:01"),
        ("1796894221000", "2026/12/10 09:17:01"),
    ],
)
def test_other_formats(text, expected):
    assert fmt(timestamps.parse(text, UTC)) == expected


def test_not_a_date():
    assert timestamps.parse("hello world", UTC) is None
    assert timestamps.parse("Foo 99 25:61:61", UTC) is None
    assert timestamps.parse("", UTC) is None
