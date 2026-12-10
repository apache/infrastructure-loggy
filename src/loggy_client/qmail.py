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

"""Makes sense of qmail and ezmlm log entries.

Loggy files every multilog line (``@4000000067...  text``) as type ``qmail`` with two fields: the
stamp, in ``mid``, and the rest, in ``message``. Both stay. On top of that:

* the stamp is a TAI64N label: it is decoded into ``entry_timestamp``;
* qmail-send's entries are taken apart: ``action`` (new_msg, info_msg, starting_delivery,
  delivery, end_msg, bounce, status ...), ``msg``, ``delivery``, ``qp``, ``uid``, ``bytes``,
  ``sender``, ``recipient``, ``channel`` (local/remote), ``result`` (success/failure/deferral),
  ``response``, ``remote_ip``, ``smtp_code``;
* entries about the same message are tied together. qmail logs the sender on one line, the
  recipient on another and the outcome on a third, linked only by numbers that it reuses. The
  analyser remembers them, so the outcome of a delivery is one document with sender, recipient,
  size and how long it took (``duration``);
* ezmlm shows in the addresses and in the output of local deliveries: ``list``, ``list_action``
  (post, subscribe, unsubscribe, bounce, confirm, moderate ...), ``list_msgnum`` and
  ``subscriber`` come from the address (VERP return paths included), ``ezmlm`` is the ezmlm
  programs that ran, ``ezmlm_status`` the worst they reported;
* tcpserver and rblsmtpd entries (the smtpd log) give ``client_ip``, ``pid`` and the outcome.

ezmlm's own subscription logs (the ``Log`` file of a list: ``<epoch> +<mode> <address>``) are a
type of their own, ``ezmlm``, set up in logtypes.py and finished here.
"""

from __future__ import annotations

import re
import typing

Doc = dict[str, typing.Any]

TAI_EPOCH = 1 << 62
TAI_OFFSET = 10  # multilog stamps are 10 s ahead of UTC, as tai64nlocal assumes

_TAI64N = re.compile(r"^@([0-9a-f]{16})([0-9a-f]{8})?")
_SPLOGGER_STAMP = re.compile(r"^(\d{9,10}\.\d+)\s+")
_ADDRESS = r"[^\s<>]*"

_NEW = re.compile(r"^new msg (?P<msg>\d+)")
_INFO = re.compile(rf"^info msg (?P<msg>\d+): bytes (?P<bytes>\d+) from <(?P<sender>{_ADDRESS})> qp (?P<qp>\d+) uid (?P<uid>\d+)")
_START = re.compile(
    rf"^starting delivery (?P<delivery>\d+): msg (?P<msg>\d+) to (?P<channel>local|remote) (?P<recipient>{_ADDRESS})"
)
_DELIVERY = re.compile(r"^delivery (?P<delivery>\d+): (?P<result>success|failure|deferral|report_mangled):?\s*(?P<response>.*)$")
_END = re.compile(r"^end msg (?P<msg>\d+)")
_BOUNCE = re.compile(r"^(?P<kind>bounce|double bounce|triple bounce)(?:: discarding bounce/| msg )(?P<msg>\d+)(?: qp (?P<qp>\d+))?")
_STATUS = re.compile(
    r"^status: local (?P<local_active>\d+)/(?P<local_max>\d+) remote (?P<remote_active>\d+)/(?P<remote_max>\d+)"
)
_LEVEL = re.compile(r"^(?P<level>warning|alert|info):\s")
_REMOTE_IP = re.compile(r"^(?P<remote_ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)[ _](?:accepted|failed|does)")
_SMTP_CODE = re.compile(r"(?:Remote host said:|said:)\s*(?P<smtp_code>[245]\d\d)[ -]")
_EZMLM_PROGRAM = re.compile(r"\b(ezmlm-[a-z]+): (info|warning|fatal|error|usage)\b")

_TCP_STATUS = re.compile(r"^tcpserver: status: (?P<connections>\d+)/(?P<connections_max>\d+)")
_TCP_PID = re.compile(r"^tcpserver: pid (?P<pid>\d+) from (?P<client_ip>\S+)")
_TCP_OK = re.compile(
    r"^tcpserver: (?P<what>ok|deny) (?P<pid>\d+) (?P<local_host>[^:]*):(?P<local_ip>[^: ]+|\[?[0-9a-f:]+\]?):(?P<local_port>\d+) "
    r"(?P<client_host>[^:]*):(?P<client_ip>[0-9.]+|[0-9a-f:]+?):(?P<client_user>[^:]*):(?P<client_port>\d+)"
)
_TCP_END = re.compile(r"^tcpserver: end (?P<pid>\d+) status (?P<exit_status>\d+)")
_RBL = re.compile(r"^rblsmtpd: (?P<client_ip>\S+) pid (?P<pid>\d+): (?P<smtp_code>\d{3}) (?P<response>.*)$")

# ezmlm addresses: list-command[-argument]@host. Only commands that are unlikely to be the tail of
# an ordinary mailbox name ("sales-info@") are taken as a sign of a list.
_LIST_COMMANDS = {
    "unsubscribe": "unsubscribe", "subscribe": "subscribe", "return": "bounce", "owner": "owner",
    "help": "help", "digest": "digest", "accept": "moderate_accept", "reject": "moderate_reject",
    "allow": "allow", "deny": "deny", "index": "archive", "thread": "archive", "get": "archive",
    "sc": "confirm_subscribe", "uc": "confirm_unsubscribe", "tc": "confirm", "vc": "confirm", "rc": "confirm",
}  # fmt: skip
_LIST_ADDRESS = re.compile(
    r"^(?P<local>[^@]+?)-(?P<command>" + "|".join(sorted(_LIST_COMMANDS, key=len, reverse=True)) + r")"
    r"(?:[-.](?P<argument>[^@]*))?@(?P<host>[^@]+)$",
    re.I,
)
_VERP = re.compile(r"^(?:(?P<msgnum>\d+)-)?(?P<user>[^@=]+)=(?P<host>[^@=]+)$")
_COOKIE = re.compile(r"^\d+\.[a-z0-9]+-", re.I)  # the timestamp and cookie of a confirmation address
_MAX_TRACKED = 20000


def tai64n(label: str) -> float | None:
    """Seconds since the epoch (UTC) for a TAI64N label such as @4000000067584f1a0c1d2e3f"""
    m = _TAI64N.match(label)
    if not m:
        return None
    seconds = int(m.group(1), 16) - TAI_EPOCH - TAI_OFFSET
    if not 0 < seconds < 1 << 36:
        return None
    return seconds + (int(m.group(2), 16) / 1e9 if m.group(2) else 0.0)


def list_address(address: str, doc: Doc, sender: bool = False) -> None:
    """Fills in list, list_action, list_msgnum and subscriber from an ezmlm address.

    A sender only counts when it is a return path (list-return-...): that is what ezmlm sends
    list mail as, with the message number, and the subscriber once qmail has expanded it."""
    if address.endswith("-@[]"):  # qmail's VERP form: list-return-123-@host-@[]
        address = address[: -len("-@[]")]
    m = _LIST_ADDRESS.match(address)
    if not m:
        return
    command = m.group("command").lower()
    if sender and command != "return":
        return
    doc.setdefault("list", f"{m.group('local')}@{m.group('host')}")
    doc.setdefault("list_action", "distribute" if sender else _LIST_COMMANDS[command])
    argument = m.group("argument") or ""
    if command == "return":
        verp = _VERP.match(argument)
        if verp:
            if verp.group("msgnum"):
                doc.setdefault("list_msgnum", verp.group("msgnum"))
            doc.setdefault("subscriber", f"{verp.group('user')}@{verp.group('host')}")
        elif argument.rstrip("-").isdigit():
            doc.setdefault("list_msgnum", argument.rstrip("-"))
    elif "=" in argument:
        # dev-subscribe-user=example.org@lists.example.org, and confirmations that end the same way
        user, _, host = _COOKIE.sub("", argument).rpartition("=")
        if user and host:
            doc.setdefault("subscriber", f"{user}@{host}")


class Analyser:
    """Holds what has been seen of the messages and deliveries in flight, per log file"""

    def __init__(self) -> None:
        self._messages: dict[tuple[str, str], Doc] = {}
        self._deliveries: dict[tuple[str, str], Doc] = {}

    def _remember(self, table: dict[tuple[str, str], Doc], key: tuple[str, str], value: Doc) -> None:
        if len(table) >= _MAX_TRACKED:
            for old in list(table)[: _MAX_TRACKED // 4]:  # the oldest quarter: long since finished or lost
                del table[old]
        table[key] = value

    def __call__(self, doc: Doc, stamp: float | None = None) -> None:
        """Adds what can be read out of doc["message"]. ``stamp`` is the entry's own time."""
        text = doc.get("message")
        if not isinstance(text, str):
            return
        source = str(doc.get("filepath", ""))
        splogger = _SPLOGGER_STAMP.match(text)
        if splogger:  # qmail under splogger: syslog entry, with qmail's own stamp in front
            stamp = float(splogger.group(1))
            text = text[splogger.end():]
        text = text.strip()

        m = _INFO.match(text)
        if m:
            doc.update(m.groupdict(), action="info_msg")
            self._remember(self._messages, (source, m.group("msg")), {
                "sender": m.group("sender"), "bytes": m.group("bytes"), "qp": m.group("qp"), "uid": m.group("uid"),
            })  # fmt: skip
            list_address(m.group("sender"), doc, sender=True)
            return
        m = _START.match(text)
        if m:
            doc.update(m.groupdict(), action="starting_delivery")
            known = self._messages.get((source, m.group("msg")), {})
            for name in ("sender", "bytes"):
                if name in known:
                    doc.setdefault(name, known[name])
            self._remember(self._deliveries, (source, m.group("delivery")), {
                "msg": m.group("msg"), "channel": m.group("channel"), "recipient": m.group("recipient"),
                "started": stamp, **{k: v for k, v in known.items() if k in ("sender", "bytes")},
            })  # fmt: skip
            self._lists(doc)
            return
        m = _DELIVERY.match(text)
        if m:
            doc["action"] = "delivery"
            doc["delivery"] = m.group("delivery")
            doc["result"] = m.group("result")
            response = m.group("response").replace("_", " ").replace("/", "\n").strip()
            if response:
                doc["response"] = response
            started = self._deliveries.pop((source, m.group("delivery")), None)
            if started:
                begun = started.pop("started", None)
                for name, value in started.items():
                    doc.setdefault(name, value)
                if begun is not None and stamp is not None and stamp >= begun:
                    doc["duration"] = round(stamp - begun, 3)
            _add(doc, _REMOTE_IP.match(m.group("response")))
            _add(doc, _SMTP_CODE.search(response))
            programs = _EZMLM_PROGRAM.findall(response)
            if programs:
                doc["ezmlm"] = sorted({name for name, _ in programs})
                levels = {level for _, level in programs}
                doc["ezmlm_status"] = next(
                    (level for level in ("fatal", "error", "usage", "warning", "info") if level in levels), "info"
                )
            self._lists(doc)
            return
        m = _NEW.match(text)
        if m:
            doc.update(msg=m.group("msg"), action="new_msg")
            return
        m = _END.match(text)
        if m:
            doc.update(msg=m.group("msg"), action="end_msg")
            known = self._messages.pop((source, m.group("msg")), None)
            if known:
                for name in ("sender", "bytes"):
                    doc.setdefault(name, known[name])
            return
        m = _BOUNCE.match(text)
        if m:
            doc.update(msg=m.group("msg"), action=m.group("kind").replace(" ", "_"))
            if m.group("qp"):
                doc["qp"] = m.group("qp")
            known = self._messages.get((source, m.group("msg")))
            if known:
                doc.setdefault("sender", known["sender"])
            return
        m = _STATUS.match(text)
        if m:
            doc.update({name: int(value) for name, value in m.groupdict().items()}, action="status")
            return
        for pattern, action in ((_TCP_OK, None), (_TCP_PID, "connect"), (_TCP_END, "end"), (_TCP_STATUS, "status")):
            m = pattern.match(text)
            if m:
                doc.update({k: v for k, v in m.groupdict().items() if v and k != "what"})
                doc["action"] = action or ("accept" if m.group("what") == "ok" else "deny")
                doc["program"] = "tcpserver"
                for name in ("connections", "connections_max"):
                    if name in doc:
                        doc[name] = int(doc[name])
                return
        m = _RBL.match(text)
        if m:
            doc.update(m.groupdict(), action="rbl_reject", program="rblsmtpd")
            return
        m = _LEVEL.match(text)
        if m:
            doc["level"] = m.group("level")

    @staticmethod
    def _lists(doc: Doc) -> None:
        """ezmlm, as far as the addresses give it away"""
        recipient, sender = doc.get("recipient"), doc.get("sender")
        if doc.get("channel") == "local" and isinstance(recipient, str):
            list_address(recipient, doc)  # mail to the list's machinery: a command, or a bounce
        if isinstance(sender, str) and sender:
            list_address(sender, doc, sender=True)  # mail from the list, on its way to a subscriber
            if doc.get("list_action") == "distribute" and doc.get("channel") == "remote" and isinstance(recipient, str):
                doc.setdefault("subscriber", recipient)
        # A local delivery that ran ezmlm-send or ezmlm-store is a post to the list
        programs = doc.get("ezmlm") or ()
        if "list" not in doc and doc.get("channel") == "local" and isinstance(recipient, str):
            if any(name in programs for name in ("ezmlm-send", "ezmlm-store", "ezmlm-gate")):
                doc["list"] = recipient
                doc["list_action"] = "post"


def _add(doc: Doc, match: re.Match[str] | None) -> None:
    if match:
        for name, value in match.groupdict().items():
            if value is not None:
                doc.setdefault(name, value)


_SUBSCRIPTION_MODES = {
    "": "subscribe", "m": "manual", "p": "probe", "b": "bounce", "w": "warn", "d": "digest", "a": "auto",
}  # fmt: skip


def ezmlm_subscription(doc: Doc) -> None:
    """An entry of a list's ``Log`` file: who was added (+) or removed (-), and how"""
    doc["action"] = "subscribe" if doc.get("op") == "+" else "unsubscribe"
    mode = str(doc.get("mode", ""))
    if mode:
        doc["how"] = _SUBSCRIPTION_MODES.get(mode[:1], mode)
    doc["subscriber"] = doc.get("address", "")
    path = str(doc.get("filepath", ""))
    parts = path.rstrip("/").split("/")
    if len(parts) >= 2:
        doc["list_dir"] = "/".join(parts[:-1])
        # .../lists/<domain>/<list>/Log, or .../<list>/digest/Log
        name = parts[-2] if parts[-2] != "digest" or len(parts) < 3 else parts[-3] + "-digest"
        doc["list_name"] = name
