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
from loggy_client import journal, parser, state, timestamps

ENTRY = {
    "__CURSOR": "s=abc;i=1", "__REALTIME_TIMESTAMP": "1796894221123456", "_HOSTNAME": "host1",
    "SYSLOG_IDENTIFIER": "sshd", "_PID": "77", "PRIORITY": "6", "SYSLOG_FACILITY": "4",
    "_SYSTEMD_UNIT": "ssh.service", "MESSAGE": "Accepted publickey for root from 10.0.0.5 port 22 ssh2",
}


def test_journal_entry_becomes_a_syslog_document():
    import json

    queue, positions = state.Queue(), state.State(None)
    reader = journal.JournalReader(parser.Parser(timestamps.Clock("UTC", now=1796894300.0)), queue, positions)
    reader.handle(json.dumps(ENTRY))
    reader.handle(json.dumps({**ENTRY, "__CURSOR": "s=abc;i=2", "MESSAGE": [104, 105, 255]}))
    reader.handle("not json")
    first, second = queue.drain()
    doc = first.doc
    assert (doc["logtype"], doc["filepath"], doc["host"], doc["type"]) == ("syslog", "journald", "host1", "sshd[77]")
    assert doc["date"] == "2026-12-10T09:17:01.123456+00:00" and doc["entry_timestamp"] == "2026/12/10 09:17:01"
    assert (doc["unit"], doc["priority"], doc["severity"], doc["facility"]) == ("ssh.service", 6, "info", "auth")
    assert (doc["program"], doc["user"], doc["client_ip"], doc["action"]) == ("sshd", "root", "10.0.0.5", "accepted")
    assert doc["@timestamp"] == "2026/12/10 09:18:20"  # when it was read, not when it happened
    assert second.doc["message"].startswith("hi")
    positions.commit(second)
    assert positions.journal_cursor == "s=abc;i=2"
    assert reader._command("s=abc;i=2")[-1] == "--after-cursor=s=abc;i=2"
    assert "--lines=0" in reader._command(None)
