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

"""The log entry types the client knows, and how each is recognised.

The first eight (apache_access ... lastlog) are Loggy's, with Loggy's field names. Their patterns
are widened where Loggy's missed real entries (IPv6 clients, Apache error lines with no client),
and Loggy's own permissive syslog pattern is kept as the last resort, so that whatever Loggy
matched still matches. The rest are additions: tomcat, tomcat_access, audit, dpkg, apt,
unattended_upgrades, cloud_init and slapd.

A type may be tied to a path: ``path_hint`` moves it to the front for files whose path matches,
``path_only`` keeps it away from every other file. Enrichment (extra fields pulled out of the
message) lives in enrich.py.
"""

from __future__ import annotations

import dataclasses
import re

IP = r"[0-9a-fA-F:.]+"

SYSLOG_DATE = (
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"  # Dec 10 09:17:01 (Ubuntu <= 22.04)
    r"|(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"  # RFC 3339 (Ubuntu >= 24.04)
)


@dataclasses.dataclass(frozen=True)
class LogType:
    name: str
    regex: re.Pattern[str]
    # Which timestamp formats the type's date field may be in (see timestamps.PARSERS)
    date_field: str | None = None
    date_kinds: tuple[str, ...] = ()
    path_hint: re.Pattern[str] | None = None
    path_only: bool = False
    # A multi-line type: lines that match nothing and directly follow an entry belong to it
    multiline: bool = False
    # What a continuation line must look like, for a multi-line type that is strict about it
    continuation: re.Pattern[str] | None = None


TYPES: tuple[LogType, ...] = (
    LogType(
        "apache_access",
        re.compile(
            rf"(?P<client_ip>{IP})\s"
            r"(?P<identity>\S*)\s"
            r"(?P<user>\S*)\s"
            r"\[(?P<time_txt>.*?)\]\s"
            r'"(?P<request>.*?)"\s'
            r"(?P<status>\d+)\s"
            r"(?P<bytes>\S*)\s"
            r'"(?P<referer>.*?)"\s'
            r'"(?P<user_agent>.*?)"\s*'
        ),
        date_field="time_txt",
        date_kinds=("clf",),
    ),
    LogType(
        "apache_error",
        re.compile(
            r"\[(?P<date>[A-Z][a-z]{2} [A-Z][a-z]{2} .*?)\]\s+"
            r"\[(?P<module>.*?)\]\s+"
            r"\[(?P<pid>.*?)\]\s+"
            rf"(?:\[client\s+(?P<client_ip>{IP}?)(?::\d+)?\]\s+)?"
            r"(?P<message>.+)"
        ),
        date_field="date",
        date_kinds=("bsd",),
    ),
    # Loggy's own apache_error pattern, unchanged, for error logs with another date layout
    LogType(
        "apache_error",
        re.compile(
            r"\[(?P<date>.*?)\]\s+"
            r"\[(?P<module>.*?)\]\s+"
            r"\[(?P<pid>.*?)\]\s+"
            r"\[client\s+(?P<client_ip>[0-9.]+):\d+\]\s+"
            r"(?P<message>.+)"
        ),
        date_field="date",
    ),
    # RFC 5424, as rsyslog's RSYSLOG_SyslogProtocol23Format writes it: <PRI>1 TIME HOST APP PROCID MSGID SD MSG
    LogType(
        "syslog",
        re.compile(
            r"<(?P<pri>\d{1,3})>1\s+"
            r"(?P<date>\d{4}-\d{2}-\d{2}T\S+)\s+"
            r"(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<procid>\S+)\s+(?P<msgid>\S+)\s+"
            r"(?P<sd>-|(?:\[.*?\])+)\s*"
            r"(?P<message>.*)"
        ),
        date_field="date",
        date_kinds=("rfc3339",),
    ),
    # What /var/log/syslog, auth.log, kern.log and friends hold, in either stamp style
    LogType(
        "syslog",
        re.compile(
            r"(?:<(?P<pri>\d{1,3})>)?"
            rf"(?P<date>{SYSLOG_DATE})\s+(?:<[0-9.]+>\s+)?"
            r"(?P<host>\S+)\s+"
            r"(?P<type>\S+?):\s+"
            r"(?P<message>.+)"
        ),
        date_field="date",
        date_kinds=("rfc3339", "bsd"),
        path_hint=re.compile(r"/(?:syslog|messages|auth\.log|kern\.log|daemon\.log|mail\.log|ufw\.log|cron\.log)"),
    ),
    LogType(
        "fail2ban",
        re.compile(r"(?P<date>\S+ \d+:\d+:[\d,]+)\s+(?P<type>fail2ban\.[^:]+):\s+(?P<message>.+)"),
        date_field="date",
        date_kinds=("rfc3339",),
    ),
    # Before rsync, whose looser pattern would otherwise take these lines (as it does in Loggy)
    LogType(
        "pylogs",
        re.compile(r"(?P<date>\S+ \S+)\s+\[pylog\]\s+\[(?P<type>[\S.]+)\]:\s+(?P<message>.+)"),
        date_field="date",
    ),
    LogType(
        "rsync",
        re.compile(r"(?P<date>\S+ \d+:\d+:[\d,]+)\s+\[(?P<pid>[\S.]+)\]\s+(?P<message>.+)"),
        date_field="date",
        date_kinds=("slash", "rfc3339"),
    ),
    LogType(
        "cloud_init",
        re.compile(
            r"(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+) - "
            r"(?P<module>[^\[\s]+)\[(?P<level>[A-Z]+)\]: (?P<message>.*)"
        ),
        date_field="date",
        date_kinds=("rfc3339",),
        path_hint=re.compile(r"cloud-init"),
    ),
    # Tomcat 8+: 10-Dec-2026 09:17:01.123 INFO [main] org.apache.catalina.startup.Catalina.start Server startup ...
    LogType(
        "tomcat",
        re.compile(
            r"(?P<date>\d{1,2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2}[.,]\d+)\s+"
            r"(?P<level>[A-Z]+)\s+\[(?P<thread>[^\]]*)\]\s+"
            r"(?P<class>\S+)\s+(?P<message>.*)"
        ),
        date_field="date",
        date_kinds=("tomcat",),
        path_hint=re.compile(r"tomcat|catalina", re.I),
        multiline=True,
    ),
    # Tomcat 7 and older (java.util.logging): "Dec 10, 2026 9:17:01 AM org.apache.X method", then "INFO: text"
    LogType(
        "tomcat",
        re.compile(
            r"(?P<date>[A-Z][a-z]{2} \d{1,2}, \d{4} \d{1,2}:\d{2}:\d{2} [AP]M)\s+"
            r"(?P<class>\S+)(?:\s+(?P<method>\S+))?\s*$"
        ),
        date_field="date",
        date_kinds=("jul",),
        path_hint=re.compile(r"tomcat|catalina", re.I),
        multiline=True,
    ),
    # Tomcat's access log valve: the common log format, with no referer or user agent
    LogType(
        "tomcat_access",
        re.compile(
            rf"(?P<client_ip>{IP})\s(?P<identity>\S*)\s(?P<user>\S*)\s"
            r"\[(?P<time_txt>.*?)\]\s"
            r'"(?P<request>.*?)"\s(?P<status>\d+)\s(?P<bytes>\S+)\s*$'
        ),
        date_field="time_txt",
        date_kinds=("clf",),
        path_hint=re.compile(r"(?:tomcat|catalina).*access|access.*(?:tomcat|catalina)|localhost_access_log", re.I),
        path_only=True,
    ),
    LogType(
        "audit",
        re.compile(r"type=(?P<type>\S+)\s+msg=audit\((?P<entry_timestamp>\d+\.\d+):(?P<audit_id>\d+)\):\s*(?P<message>.*)"),
        date_field="entry_timestamp",
        date_kinds=("epoch",),
        path_hint=re.compile(r"/audit/"),
    ),
    LogType(
        "dpkg",
        re.compile(r"(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<action>[a-z-]+)\s+(?P<message>.+)"),
        date_field="date",
        date_kinds=("rfc3339",),
        path_hint=re.compile(r"/dpkg\.log"),
        path_only=True,
    ),
    # /var/log/apt/history.log: a block of "Key: value" lines from Start-Date to a blank line
    LogType(
        "apt",
        re.compile(r"Start-Date:\s+(?P<date>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*$"),
        date_field="date",
        date_kinds=("rfc3339",),
        path_hint=re.compile(r"/apt/history\.log"),
        path_only=True,
        multiline=True,
        continuation=re.compile(r"[A-Z][A-Za-z-]+:\s"),
    ),
    LogType(
        "unattended_upgrades",
        re.compile(r"(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+)\s+(?P<level>[A-Z]+)\s+(?P<message>.*)"),
        date_field="date",
        date_kinds=("rfc3339",),
        path_hint=re.compile(r"/unattended-upgrades/"),
        path_only=True,
    ),
    # A list's subscription log, <list dir>/Log: "1765358221 +m user@example.org"
    LogType(
        "ezmlm",
        re.compile(r"(?P<entry_timestamp>\d{9,10}) (?P<op>[-+])(?P<mode>[a-z]*) (?P<address>\S+@\S+)(?:\s+(?P<from>.*))?$"),
        date_field="entry_timestamp",
        date_kinds=("epoch",),
        path_hint=re.compile(r"/Log$"),
        path_only=True,
    ),
    # multilog output (qmail-send, qmail-smtpd and anything else under daemontools): a TAI64N
    # label, which Loggy calls "mid", and the text. qmail.py reads both.
    LogType("qmail", re.compile(r"(?P<mid>@[a-f0-9]+)\s+(?P<message>.+)")),
    LogType(
        "lastlog",
        re.compile(
            r"USER: (?P<user>([-.a-z0-9]+))\((?P<uid>(\d+))\);\s+T: \[(?P<time_txt>([^]]+))\];"
            r"(?: EPOCH: (?P<entry_timestamp>[0-9.]+);)? LINE: (?P<term>(pts/\d+|tty\d+|system)); "
            r"HOST: (?P<client_ip>[0-9a-f:.]+)"
        ),
        date_field="entry_timestamp",
        date_kinds=("epoch",),
    ),
    # OpenLDAP slapd 2.6's own log file (logfile/logfile-only, loglevel stats):
    #   6b1b7ac9.2b86ffc3 0xffff54dbdf80 conn=1333 fd=12 ACCEPT from IP=172.17.0.2:50009 (IP=0.0.0.0:636)
    # Only connection, bind, change and extended-operation events match. Searches (SRCH, SEARCH
    # RESULT), UNBIND and replication bookkeeping (slap_get_csn: ...) are most of stats' volume
    # and match nothing, so they are dropped. slapd.py links the lines of a connection.
    LogType(
        "slapd",
        re.compile(
            r"(?P<entry_timestamp>[0-9a-f]{8,16}\.[0-9a-f]{8})\s+(?P<ldap_thread>0x[0-9a-f]+)\s+"
            r"conn=(?P<ldap_conn>\d+)\s+(?:fd=(?P<ldap_fd>\d+)|op=(?P<ldap_op>\d+))\s+"
            r"(?P<message>(?:ACCEPT|closed|TLS established|BIND|RESULT|MOD|ADD|DEL|MODRDN|EXT|PASSMOD|STARTTLS|WHOAMI)\b.*)"
        ),
        date_field="entry_timestamp",
        date_kinds=("hexepoch",),
        path_hint=re.compile(r"/slapd/slapd\.log$"),
        path_only=True,
    ),
    # Loggy's own syslog pattern, unchanged, for whatever the stricter ones above let through
    LogType(
        "syslog",
        re.compile(
            r"(?P<date>(\S+\s+\d+\s+\d+:\d+:\d+)|([-+:.T\d]+))\s+(<[0-9.]+>\s+)?"
            r"(?P<host>\S+)\s+"
            r"(?P<type>\S+):\s+"
            r"(?P<message>.+)"
        ),
        date_field="date",
    ),
)

JSON_LINE = re.compile(r"^<%JSON:([^>%]+)%>\s*(.+)")
