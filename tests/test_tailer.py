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
import os

import pytest

from loggy_client import parser, state, tailer, timestamps

LINE = "Dec 10 09:17:0{n} host1 app[1]: message number {n}\n"


class Rig:
    """A tailer over a temporary directory, with a state file, driven by hand"""

    def __init__(self, tmp_path, **options):
        self.dir = tmp_path / "logs"
        self.dir.mkdir(exist_ok=True)
        self.statefile = str(tmp_path / "state.json")
        self.options = options
        self.start()

    def start(self):
        self.state = state.State(self.statefile)
        self.queue = state.Queue(self.options.get("max_queue", 1000))
        self.parser = parser.Parser(timestamps.Clock("UTC", now=1796894221.0))
        self.tailer = tailer.Tailer(
            [str(self.dir)], self.parser, self.queue, self.state, rotate_grace=0.0,
            multiline_flush=self.options.get("multiline_flush", 0.0),
            backfill_max_bytes=self.options.get("backfill_max_bytes", 1 << 20),
        )
        self.tailer.scan()

    def write(self, name, text, mode="a"):
        with open(self.dir / name, mode) as fh:
            fh.write(text)

    def read(self, ack=True):
        """One pass; returns the messages of the documents found. With ack, they count as delivered."""
        self.tailer.scan()
        self.tailer.poll()
        self.tailer.poll()  # a second pass flushes multi-line entries and finishes rotated files
        entries = self.queue.drain()
        if ack:
            for entry in entries:
                self.state.commit(entry)
            self.state.save(force=True)
        return [e.doc["message"] for e in entries if e.doc is not None]

    def restart(self):
        self.start()


def lines(*numbers):
    return "".join(LINE.format(n=n) for n in numbers)


def messages(*numbers):
    return [f"message number {n}" for n in numbers]


def test_first_run_starts_at_the_end_and_later_files_from_the_top(tmp_path):
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "old.log").write_text(lines(1, 2))
    rig = Rig(tmp_path)
    assert rig.read() == []  # history is not sent
    rig.write("old.log", lines(3))
    rig.write("new.log", lines(4, 5))  # appeared after the first scan: read from the top
    assert sorted(rig.read()) == messages(3, 4, 5)


def test_restart_resumes_where_acknowledgements_stopped(tmp_path):
    rig = Rig(tmp_path)
    rig.write("a.log", lines(1, 2))
    assert rig.read() == messages(1, 2)
    rig.write("a.log", lines(3))
    assert rig.read(ack=False) == messages(3)  # read, but never acknowledged
    rig.write("a.log", lines(4))
    rig.restart()
    assert rig.read() == messages(3, 4)  # 3 is sent again, 1 and 2 are not
    rig.restart()
    assert rig.read() == []


def test_same_line_gets_the_same_id_when_read_again(tmp_path):
    rig = Rig(tmp_path)
    rig.write("a.log", lines(1))
    rig.tailer.scan(), rig.tailer.poll()
    first = rig.queue.drain()
    rig.state.save(force=True)  # the first scan is on record, the line is not acknowledged
    rig.restart()
    rig.tailer.poll()
    second = rig.queue.drain()
    ids = lambda entries: [e.doc_id for e in entries if e.doc]  # noqa: E731
    assert ids(first) == ids(second) and len(ids(first)) == 1


def test_unfinished_line_waits_for_its_end(tmp_path):
    rig = Rig(tmp_path)
    rig.write("a.log", "Dec 10 09:17:01 host1 app[1]: half a ")
    assert rig.read() == []
    rig.write("a.log", "line\n")
    assert rig.read() == ["half a line"]


def test_rotation_by_rename(tmp_path):
    rig = Rig(tmp_path)
    rig.write("a.log", lines(1))
    assert rig.read() == messages(1)
    rig.write("a.log", lines(2))  # written just before the rotation, not yet read
    os.rename(rig.dir / "a.log", rig.dir / "a.log.1")
    rig.write("a.log", lines(3))
    assert rig.read() == messages(2, 3)
    assert rig.read() == []


def test_rotation_while_the_client_was_down(tmp_path):
    rig = Rig(tmp_path)
    rig.write("a.log", lines(1))
    assert rig.read() == messages(1)
    rig.write("a.log", lines(2))
    os.rename(rig.dir / "a.log", rig.dir / "a.log.1")
    rig.write("a.log", lines(3))
    rig.restart()
    assert rig.read() == messages(2, 3)


def test_copytruncate(tmp_path):
    rig = Rig(tmp_path)
    rig.write("a.log", lines(1, 2))
    assert rig.read() == messages(1, 2)
    rig.write("a.log", lines(3), mode="w")
    assert rig.read() == messages(3)


def test_rotated_compressed_and_binary_files_are_ignored(tmp_path):
    rig = Rig(tmp_path)
    for name in ("a.log.1", "a.log.2.gz", "a.log-20261210", "b.log.gz"):
        rig.write(name, lines(1))
    with open(rig.dir / "wtmpx", "wb") as fh:
        fh.write(b"\0\0\0\1binary\n" * 10)
    assert rig.read() == []
    assert not any(name.endswith((".1", ".gz", "-20261210")) for name in rig.tailer.files)


def test_unmatched_lines_are_counted_and_move_the_position(tmp_path):
    rig = Rig(tmp_path)
    rig.write("a.log", "no known format\n" + lines(1) + "nor this\n")
    assert rig.read() == messages(1)
    stats = rig.tailer.stats()
    assert stats["unmatched"] == 2 and stats["lines"] == 3 and stats["docs"] == 1
    assert list(stats["unmatched_by_path"].values()) == [2]
    rig.restart()
    assert rig.read() == []  # the unmatched tail is not read again


def test_tomcat_stack_trace_is_one_document(tmp_path):
    rig = Rig(tmp_path)
    rig.write("catalina.out", (
        "10-Dec-2026 09:17:01.123 SEVERE [http-nio-8080-exec-1] org.apache.catalina.core.StandardWrapperValve.invoke Servlet.service() threw exception\n"
        "\tjava.lang.NullPointerException: boom\n"
        "\t\tat org.example.Foo.bar(Foo.java:42)\n"
        "\tCaused by: java.io.IOException: gone\n"
        "10-Dec-2026 09:17:02.000 INFO [main] org.apache.catalina.startup.Catalina.start Server startup in [12] milliseconds\n"
    ))
    rig.tailer.scan(), rig.tailer.poll(), rig.tailer.poll()
    docs = [e.doc for e in rig.queue.drain() if e.doc]
    assert [d["level"] for d in docs] == ["SEVERE", "INFO"]
    assert docs[0]["message"].count("\n") == 3 and "Foo.java:42" in docs[0]["message"] and docs[0]["lines"] == 4
    assert rig.tailer.stats()["unmatched"] == 0


def test_tomcat_old_two_line_format(tmp_path):
    rig = Rig(tmp_path)
    rig.write("catalina.out", "Dec 10, 2026 9:17:01 AM org.apache.catalina.startup.Catalina start\nINFO: Server startup in 512 ms\n")
    rig.tailer.scan(), rig.tailer.poll(), rig.tailer.poll()
    (doc,) = [e.doc for e in rig.queue.drain() if e.doc]
    assert (doc["logtype"], doc["level"], doc["message"], doc["method"]) == ("tomcat", "INFO", "Server startup in 512 ms", "start")
    assert doc["entry_timestamp"] == "2026/12/10 09:17:01"


def test_multiline_entry_is_not_acknowledged_in_halves(tmp_path):
    rig = Rig(tmp_path, multiline_flush=3600.0)
    rig.write("catalina.out", "10-Dec-2026 09:17:01.123 SEVERE [main] a.B.c failed\n\tat x.Y.z(Y.java:1)\n")
    assert rig.read() == []  # still open: more lines may follow
    rig.restart()  # nothing was acknowledged, so the whole entry is read again
    rig.write("catalina.out", "10-Dec-2026 09:17:02.000 INFO [main] a.B.c next\n")
    rig.tailer.poll()
    docs = [e.doc for e in rig.queue.drain() if e.doc]
    assert docs[0]["message"] == "failed\n\tat x.Y.z(Y.java:1)"


def test_apt_history_block(tmp_path):
    (tmp_path / "logs" / "apt").mkdir(parents=True)
    rig = Rig(tmp_path)
    rig.write("apt/history.log", (
        "\nStart-Date: 2026-12-10  09:17:01\nCommandline: apt-get install -y jq\nRequested-By: alice (1000)\n"
        "Install: jq:amd64 (1.6-2.1)\nEnd-Date: 2026-12-10  09:17:05\n\n"
    ))
    (message,) = rig.read()
    rig.restart()
    assert message.startswith("Start-Date:") and "End-Date" in message


def test_backpressure_stops_reading_when_the_queue_is_full(tmp_path):
    rig = Rig(tmp_path, max_queue=3)
    rig.write("a.log", lines(*range(1, 10)))
    rig.tailer.scan()
    rig.tailer.poll()
    assert len(rig.queue) <= 9 and rig.queue.full()


def test_big_unknown_file_starts_at_its_end(tmp_path):
    rig = Rig(tmp_path, backfill_max_bytes=100)
    rig.read()  # the first scan is over
    rig.write("huge.log", lines(1, 2, 3, 4, 5))
    assert rig.read() == []
    rig.write("huge.log", lines(6))
    assert rig.read() == messages(6)
