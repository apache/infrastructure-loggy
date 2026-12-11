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

"""Extra fields pulled out of an entry once its type is known.

Nothing here renames or removes a field Loggy has: it only adds. The added names are the same
across types where they mean the same thing (``user``, ``client_ip``, ``action``, ``program``,
``pid``), so one query finds a login whether sshd, sudo or PAM logged it.
"""

from __future__ import annotations

import re
import typing

from . import qmail

Doc = dict[str, typing.Any]

FACILITIES = (
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
    "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6",
    "local7",
)  # fmt: skip
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")

_PROGRAM = re.compile(r"^(?P<program>.+?)(?:\[(?P<pid>\d+)\])?$")
_IP = r"[0-9a-fA-F:.]+"

# sshd, and sshd-session which OpenSSH 9.8+ (Ubuntu 24.10 and later) logs as
_SSHD = (
    (
        "accepted",
        re.compile(rf"Accepted (?P<auth_method>\S+) for (?P<user>\S+) from (?P<client_ip>{_IP}) port (?P<client_port>\d+)"),
    ),
    (
        "failed",
        re.compile(
            rf"Failed (?P<auth_method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<client_ip>{_IP})"
            r" port (?P<client_port>\d+)"
        ),
    ),
    ("invalid_user", re.compile(rf"Invalid user (?P<user>\S*) from (?P<client_ip>{_IP})(?: port (?P<client_port>\d+))?")),
    (
        "disconnected",
        re.compile(
            rf"Disconnected from (?:(?:authenticating|invalid) )?(?:user (?P<user>\S+) )?(?P<client_ip>{_IP})"
            r" port (?P<client_port>\d+)"
        ),
    ),
    (
        "connection_closed",
        re.compile(
            rf"Connection closed by (?:(?:authenticating|invalid) )?(?:user (?P<user>\S+) )?(?P<client_ip>{_IP})"
            r" port (?P<client_port>\d+)"
        ),
    ),
    (
        "disconnect",
        re.compile(rf"Received disconnect from (?P<client_ip>{_IP}) port (?P<client_port>\d+)"),
    ),
    ("connection", re.compile(rf"Connection from (?P<client_ip>{_IP}) port (?P<client_port>\d+)")),
    (
        "max_auth",
        re.compile(
            rf"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<client_ip>{_IP})"
        ),
    ),
    ("no_identification", re.compile(rf"Did not receive identification string from (?P<client_ip>{_IP})")),
)
_SUDO = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<problem>[^;]*?) ; )?TTY=(?P<tty>\S+) ; PWD=(?P<pwd>.*?) ; "
    r"USER=(?P<sudo_user>\S+) ;(?: GROUP=\S+ ;)? COMMAND=(?P<command>.*)$"
)
_PAM = re.compile(
    r"(?P<pam_module>pam_\w+)\((?P<pam_service>[^:)]+):(?P<pam_type>[^)]+)\): (?P<rest>.*)"
)
_PAM_SESSION = re.compile(r"session (?P<what>opened|closed) for user (?P<user>[^\s(]+)")
_PAM_AUTHFAIL = re.compile(r"authentication failure;.*?(?:\brhost=(?P<client_ip>\S*))?(?:\s+user=(?P<user>\S+))?$")
_CRON = re.compile(r"^\((?P<user>[^)]+)\) (?P<what>CMD|RELOAD|ERROR|INFO|LIST|REPLACE|BEGIN EDIT|END EDIT|DELETE)"
                   r"(?: \((?P<command>.*)\))?")
_SU = re.compile(r"\(to (?P<sudo_user>\S+)\) (?P<user>\S+) on (?P<tty>\S+)")
_LOGIND = re.compile(r"New session (?P<session>\S+) of user (?P<user>[^\s.]+)")
_KERNEL_TIME = re.compile(r"^\[\s*(?P<kernel_time>\d+\.\d+)\]\s*")
_UFW = re.compile(r"\[UFW (?P<ufw_action>[A-Z ]+?)\]\s+(?P<rest>.*)")
_KV_UPPER = re.compile(r"\b([A-Z]+)=(\S*)")
_OOM = re.compile(r"Out of memory: Killed process (?P<oom_pid>\d+) \((?P<oom_comm>[^)]+)\)")
_PUPPET_RESOURCE = re.compile(r"^\((?P<puppet_resource>/[^)]*)\)\s*")
_PUPPET_RUN = re.compile(r"Applied catalog in (?P<puppet_runtime>[\d.]+) seconds")
_F2B = re.compile(
    r"^(?:\[\d+\]:\s*)?(?P<level>[A-Z]+)\s+\[(?P<jail>[^\]]+)\]\s+(?P<action>[A-Z][A-Za-z]+)\s+(?P<client_ip>[0-9a-fA-F:.]+)"
)
_F2B_TYPE = re.compile(r"^(?P<program>fail2ban\.\S+)\s+\[(?P<pid>\d+)\]$")
_AUDIT_KV = re.compile(r"""\b([A-Za-z_][\w-]*)=("[^"]*"|'[^']*'|\S+)""")
_AUDIT_KEEP = {
    "pid", "ppid", "uid", "auid", "euid", "ses", "comm", "exe", "key", "success", "res", "acct", "addr",
    "hostname", "terminal", "syscall", "op", "unit",
}  # fmt: skip
_DPKG_PKG = re.compile(r"^(?P<package>[^\s:]+)(?::(?P<arch>\S+))?(?:\s+(?P<rest>.*))?$")
_REQUEST = re.compile(r"([A-Z]+)\s+(.+)\s+HTTP/.+")
_JUL_SECOND_LINE = re.compile(r"^(?P<level>SEVERE|WARNING|INFO|CONFIG|FINE|FINER|FINEST):\s?(?P<message>.*)$")
_APT_LINE = re.compile(r"^(?P<key>[A-Z][A-Za-z-]+):\s+(?P<value>.*)$")


def _add(doc: Doc, match: re.Match[str] | None, skip: tuple[str, ...] = ()) -> bool:
    """Copies the named groups that matched into the document, without replacing what is there"""
    if match is None:
        return False
    for name, value in match.groupdict().items():
        if value is not None and name not in skip and name not in doc:
            doc[name] = value
    return True


def _priority(doc: Doc) -> None:
    pri = doc.pop("pri", None)
    if pri is None:
        return
    try:
        number = int(pri)
    except ValueError:
        return
    if 0 <= number <= 191:
        doc["priority"] = number & 7
        doc["severity"] = SEVERITIES[number & 7]
        doc["facility"] = FACILITIES[number >> 3]


def syslog(doc: Doc) -> None:
    # RFC 5424 entries arrive with app/procid; give them the "type" every other syslog entry has
    if "app" in doc:
        app, procid = doc.pop("app"), doc.pop("procid", "-")
        doc["type"] = f"{app}[{procid}]" if procid.isdigit() else app
        for name in ("msgid", "sd"):
            if doc.get(name) in ("-", "", None):
                doc.pop(name, None)
    _priority(doc)
    m = _PROGRAM.match(doc.get("type", ""))
    if not m:
        return
    program = m.group("program")
    doc["program"] = program
    if m.group("pid"):
        doc["pid"] = m.group("pid")
    message = doc.get("message", "")
    name = program.lower()

    pam = _PAM.search(message)
    if pam:
        _add(doc, pam, skip=("rest",))
        rest = pam.group("rest")
        session = _PAM_SESSION.search(rest)
        if session:
            doc["action"] = "session_" + session.group("what")
            doc.setdefault("user", session.group("user"))
        elif "authentication failure" in rest:
            doc["action"] = "auth_failure"
            _add(doc, _PAM_AUTHFAIL.search(rest))
        return

    if name.startswith("sshd"):
        for action, pattern in _SSHD:
            if _add(doc, pattern.search(message)):
                doc["action"] = action
                break
    elif name == "sudo":
        m2 = _SUDO.match(message)
        if _add(doc, m2, skip=("problem",)):
            doc["action"] = "sudo_denied" if m2 and m2.group("problem") else "sudo"
            if m2 and m2.group("problem"):
                doc["problem"] = m2.group("problem")
    elif name in ("cron", "crond", "anacron"):
        m2 = _CRON.match(message)
        if _add(doc, m2, skip=("what",)) and m2:
            doc["action"] = "cron_" + m2.group("what").lower().replace(" ", "_")
    elif name == "su":
        if _add(doc, _SU.search(message)):
            doc["action"] = "su"
    elif name == "systemd-logind":
        if _add(doc, _LOGIND.search(message)):
            doc["action"] = "session_new"
    elif name == "kernel":
        _kernel(doc, message)
    elif name.startswith("puppet"):
        _add(doc, _PUPPET_RESOURCE.match(message))
        _add(doc, _PUPPET_RUN.search(message))


def _kernel(doc: Doc, message: str) -> None:
    _add(doc, _KERNEL_TIME.match(message))
    ufw = _UFW.search(message)
    if ufw:
        doc["ufw_action"] = ufw.group("ufw_action")
        doc["action"] = "ufw_" + ufw.group("ufw_action").lower().replace(" ", "_")
        pairs = dict(_KV_UPPER.findall(ufw.group("rest")))
        for source, target in (
            ("IN", "in_iface"), ("OUT", "out_iface"), ("SRC", "src_ip"), ("DST", "dst_ip"), ("PROTO", "proto"),
            ("SPT", "src_port"), ("DPT", "dst_port"),
        ):  # fmt: skip
            if pairs.get(source):
                doc[target] = pairs[source]
        if "src_ip" in doc:
            doc.setdefault("client_ip", doc["src_ip"])
        return
    if _add(doc, _OOM.search(message)):
        doc["action"] = "oom_kill"


def fail2ban(doc: Doc) -> None:
    m = _F2B_TYPE.match(doc.get("type", "").strip())
    if m:
        doc["program"], doc["pid"] = m.group("program"), m.group("pid")
    m = _F2B.match(doc.get("message", ""))
    if m:
        _add(doc, m)
        doc["action"] = doc["action"].lower()


def audit(doc: Doc) -> None:
    message = doc.get("message", "")
    for key, value in _AUDIT_KV.findall(message):
        if key == "msg" and value[:1] in "'\"":
            # msg='op=login acct="root" exe="/usr/sbin/sshd" hostname=1.2.3.4 addr=1.2.3.4 res=success'
            for inner_key, inner_value in _AUDIT_KV.findall(value[1:-1]):
                if inner_key in _AUDIT_KEEP:
                    doc.setdefault(inner_key, inner_value.strip("\"'"))
        elif key in _AUDIT_KEEP:
            doc.setdefault(key, value.strip("\"'"))
    if "acct" in doc:
        doc.setdefault("user", doc["acct"])
    if doc.get("addr") not in (None, "?", ""):
        doc.setdefault("client_ip", doc["addr"])


def dpkg(doc: Doc) -> None:
    action, message = doc.get("action", ""), doc.get("message", "")
    if action == "status":
        state, _, message = message.partition(" ")
        doc["state"] = state
    elif action in ("startup", "conffile"):
        return
    m = _DPKG_PKG.match(message)
    if not m:
        return
    doc["package"] = m.group("package")
    if m.group("arch"):
        doc["arch"] = m.group("arch")
    versions = (m.group("rest") or "").split()
    if len(versions) >= 2:
        doc["old_version"], doc["version"] = versions[0], versions[1]
    elif versions:
        doc["version"] = versions[0]


def access(doc: Doc) -> None:
    """What Loggy does to an entry with a request line and a byte count, before sending it"""
    if "bytes" in doc:
        try:
            doc["bytes"] = int(doc["bytes"])
        except (ValueError, TypeError):
            doc["bytes"] = 0
    if "request" in doc and "url" not in doc and isinstance(doc["request"], str):
        m = _REQUEST.match(doc["request"])
        if m:
            doc["url"] = m.group(2)


def tomcat_finish(doc: Doc, extra: list[str]) -> None:
    """Folds the lines that followed a Tomcat entry (a stack trace, or the second line of the old
    two-line format) into it"""
    if not extra:
        return
    if "level" not in doc:
        m = _JUL_SECOND_LINE.match(extra[0])
        if m:
            doc["level"] = m.group("level")
            doc["message"] = m.group("message")
            extra = extra[1:]
    if extra:
        head = doc.get("message", "")
        doc["message"] = "\n".join(([head] if head else []) + extra)
        doc["lines"] = len(extra) + 1


def apt_finish(doc: Doc, extra: list[str]) -> None:
    """Turns an apt history block into fields: commandline, requested_by, install, upgrade, ..."""
    lines = ["Start-Date: " + doc.get("date", "")]
    for line in extra:
        m = _APT_LINE.match(line)
        if m:
            key = m.group("key").lower().replace("-", "_")
            if key not in ("start_date",):
                doc[key] = m.group("value")
        lines.append(line)
    doc["message"] = "\n".join(lines)
    for key in ("install", "upgrade", "remove", "purge", "downgrade", "reinstall"):
        if key in doc:
            doc.setdefault("action", key)
            break


ENRICHERS: dict[str, typing.Callable[[Doc], None]] = {
    "syslog": syslog,
    "fail2ban": fail2ban,
    "audit": audit,
    "dpkg": dpkg,
    "apache_access": access,
    "tomcat_access": access,
    "ezmlm": qmail.ezmlm_subscription,
}
FINISHERS: dict[str, typing.Callable[[Doc, list[str]], None]] = {
    "tomcat": tomcat_finish,
    "apt": apt_finish,
}
