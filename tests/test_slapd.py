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
import pathlib
import re

import pytest

from loggy_client import parser, redact, slapd, timestamps

NOW = 1796894221.0
PATH = "/var/log/slapd/slapd.log"
# Real slapd 2.6.10 output (logfile-only, loglevel stats sync): binds over ldaps and StartTLS,
# a failed bind, a search, modify/add/delete, a password change and an anonymous whoami
SAMPLE = pathlib.Path(__file__).parent / "data" / "slapd-2.6.10-sample.log"
B = "dc=apache,dc=org"


@pytest.fixture
def p():
    redact.set_mode("secrets")
    return parser.Parser(timestamps.Clock("UTC", now=NOW))


def docs(p, lines, path=PATH):
    out = []
    for line in lines:
        result = p.parse(path, line, NOW)
        if result:
            out.append(result.doc)
    return out


def sample(p):
    return docs(p, SAMPLE.read_text().splitlines())


def test_hexepoch():
    clock = timestamps.Clock("UTC", now=NOW)
    assert timestamps.parse_hexepoch("6b1b7cd2.189d4b30", clock) == pytest.approx(0x6B1B7CD2 + 0x189D4B30 / 1e9)
    assert timestamps.parse_hexepoch("6b1b7cd2.ffffffff", clock) is None  # more than a second of nanoseconds
    assert timestamps.parse_hexepoch("Dec 10 09:17:01", clock) is None
    assert "hexepoch" not in timestamps.ANY_ORDER


def test_only_audit_events_are_kept(p):
    # Every line dropped must be one meant to be: searches, UNBIND and slapd's own bookkeeping
    meant_to_drop = re.compile(
        r"^[0-9a-f]+\.[0-9a-f]+ 0x[0-9a-f]+ (?:conn=\d+ op=\d+ (?:SRCH|SEARCH RESULT|UNBIND)\b"
        r"|slap_(?:get|queue|graduate_commit)_csn:|accesslog_response:|slapd starting)"
    )
    lines = SAMPLE.read_text().splitlines()
    dropped = [line for line in lines if p.parse(PATH, line, NOW) is None]
    assert len(lines) == 114 and len(dropped) == 49
    assert all(meant_to_drop.match(line) for line in dropped), [ln for ln in dropped if not meant_to_drop.match(ln)]
    kept = sample(parser.Parser(timestamps.Clock("UTC", now=NOW)))
    assert len(kept) == 65
    assert {d["ldap_action"] for d in kept} >= {
        "accept", "tls", "bind", "result", "modify", "add", "delete", "extended", "passwd_modify", "starttls", "closed",
    }
    assert all(d["logtype"] == "slapd" for d in kept)


def test_timestamp_and_fields(p):
    doc = docs(p, ["6b1b7cd2.189d4b30 0xffff67349f80 conn=1000 fd=12 ACCEPT from IP=172.17.0.2:36566 (IP=0.0.0.0:636)"])[0]
    assert doc["entry_timestamp"] == timestamps.format_utc(0x6B1B7CD2 + 0x189D4B30 / 1e9)
    assert (doc["ldap_conn"], doc["ldap_fd"], doc["ldap_action"]) == ("1000", "12", "accept")
    assert (doc["client_ip"], doc["client_port"], doc["ldap_listener"]) == ("172.17.0.2", "36566", "636")


def test_failed_bind_carries_ip_and_dn(p):
    kept = sample(p)
    failed = [d for d in kept if d["ldap_action"] == "result" and d.get("ldap_err") == "49"]
    assert len(failed) == 1
    doc = failed[0]
    assert doc["ldap_result_of"] == "bind" and doc["ldap_outcome"] == "failure"
    assert doc["ldap_bind_dn"] == f"uid=posixuser,ou=people,{B}"
    assert doc["client_ip"] == "172.17.0.2"
    assert "ldap_auth_dn" not in doc


def test_changes_say_who_and_from_where(p):
    kept = sample(p)
    apadmin = f"uid=apadmin,ou=people,{B}"
    mod = next(d for d in kept if d["ldap_action"] == "modify" and "ldap_attrs" not in d)
    assert mod["ldap_dn"] == f"uid=posixuser,ou=people,{B}"
    assert (mod["ldap_auth_dn"], mod["client_ip"]) == (apadmin, "172.17.0.2")
    attrs = next(d for d in kept if d.get("ldap_attrs"))
    assert (attrs["ldap_attrs"], attrs["ldap_dn"]) == ("loginShell", f"uid=posixuser,ou=people,{B}")
    results = {d["ldap_result_of"]: d for d in kept if d["ldap_action"] == "result" and d["ldap_result_of"] != "bind"}
    assert results["modify"]["ldap_dn"] == f"uid=posixuser,ou=people,{B}"
    assert results["add"]["ldap_dn"] == results["delete"]["ldap_dn"] == f"uid=tmpuser,ou=people,{B}"
    for name in ("modify", "add", "delete"):
        assert results[name]["ldap_outcome"] == "success"
        assert results[name]["ldap_auth_dn"] == apadmin


def test_tls_fields(p):
    tls = next(d for d in sample(p) if d["ldap_action"] == "tls")
    assert (tls["ldap_ssf"], tls["ldap_tls_proto"], tls["ldap_tls_cipher"]) == ("256", "TLS1.3", "AES-256-GCM")


def test_ipv6_client(p):
    doc = docs(p, ["6b1b7cd2.189d4b30 0xffff1 conn=7 fd=9 ACCEPT from IP=[2001:db8::5]:50000 (IP=[::]:636)"])[0]
    assert (doc["client_ip"], doc["client_port"], doc["ldap_listener"]) == ("2001:db8::5", "50000", "636")


def test_failed_rebind_drops_the_identity(p):
    t = "6b1b7cd2.189d4b30 0xffff1 conn=8 "
    kept = docs(p, [
        t + "fd=9 ACCEPT from IP=10.0.0.1:1 (IP=0.0.0.0:636)",
        t + f'op=0 BIND dn="uid=a,ou=people,{B}" method=128',
        t + "op=0 RESULT tag=97 err=0 qtime=0.000001 etime=0.000001 text=",
        t + f'op=1 BIND dn="uid=b,ou=people,{B}" method=128',
        t + "op=1 RESULT tag=97 err=49 qtime=0.000001 etime=0.000001 text=",
        t + f'op=2 MOD dn="uid=c,ou=people,{B}"',
    ])  # fmt: skip
    assert kept[2]["ldap_auth_dn"] == f"uid=a,ou=people,{B}"
    assert "ldap_auth_dn" not in kept[-1]


def test_connection_numbers_reused_after_a_restart(p):
    t = "6b1b7cd2.189d4b30 0xffff1 conn=1000 "
    first = docs(p, [t + "fd=9 ACCEPT from IP=10.0.0.1:1 (IP=0.0.0.0:636)", t + f'op=0 BIND dn="uid=a,ou=people,{B}" method=128',
                     t + "op=0 RESULT tag=97 err=0 qtime=0.000001 etime=0.000001 text="])
    assert first[-1]["ldap_auth_dn"] == f"uid=a,ou=people,{B}"
    again = docs(p, [t + "fd=9 ACCEPT from IP=10.0.0.2:2 (IP=0.0.0.0:636)", t + f'op=0 MOD dn="uid=x,ou=people,{B}"'])
    assert again[-1]["client_ip"] == "10.0.0.2" and "ldap_auth_dn" not in again[-1]


def test_closed_forgets_and_memory_is_bounded():
    tracker = slapd.Tracker(max_connections=2)
    for conn in ("1", "2", "3"):
        tracker({"ldap_conn": conn, "ldap_fd": "9", "message": f"ACCEPT from IP=10.0.0.{conn}:1 (IP=0.0.0.0:636)"})
    assert list(tracker._conns) == ["2", "3"]
    tracker({"ldap_conn": "3", "ldap_fd": "9", "message": "closed"})
    assert list(tracker._conns) == ["2"]


def test_slapd_lines_elsewhere_are_not_slapd(p):
    line = "6b1b7cd2.189d4b30 0xffff1 conn=7 fd=9 ACCEPT from IP=10.0.0.1:1 (IP=0.0.0.0:636)"
    result = p.parse("/var/log/syslog", line, NOW)
    assert result is None or result.doc["logtype"] != "slapd"
