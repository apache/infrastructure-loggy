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

"""Fields for slapd's audit lines, and the links between the lines of one connection.

slapd writes a connection's client address only on its ACCEPT line, and who a connection is
authenticated as only across a BIND line and the RESULT that follows it. The Tracker remembers
both per connection, so that every later line of the connection (a failed bind, a change, its
result) carries ``client_ip`` and, once a bind has succeeded, ``ldap_auth_dn``.

Connections that were already open when the client started have no ACCEPT to learn from; their
lines simply lack ``client_ip``. Connection numbers restart with slapd, but every new connection
begins with an ACCEPT, which replaces whatever was remembered under that number.

Fields are prefixed ``ldap_`` (``client_ip``/``client_port`` excepted, as in the other types) so
they cannot collide with another type's fields in the index mapping. Values stay strings.
"""

from __future__ import annotations

import collections
import re
import threading
import typing

Doc = dict[str, typing.Any]

_ACCEPT = re.compile(r"ACCEPT from IP=\[?(?P<client_ip>[0-9a-fA-F:.]+?)\]?:(?P<client_port>\d+) \(IP=\[?[0-9a-fA-F:.]+?\]?:(?P<ldap_listener>\d+)\)")
_TLS = re.compile(r"TLS established tls_ssf=\d+ ssf=(?P<ldap_ssf>\d+)(?: tls_proto=(?P<ldap_tls_proto>\S+))?(?: tls_cipher=(?P<ldap_tls_cipher>\S+))?")
_BIND = re.compile(r'BIND dn="(?P<ldap_bind_dn>[^"]*)"(?: method=(?P<ldap_method>\d+))?(?: mech=(?P<ldap_mech>\S+))?(?: bind_ssf=\d+)?(?: ssf=(?P<ldap_ssf>\d+))?')
_RESULT = re.compile(r"RESULT (?:tag=(?P<ldap_tag>\d+)|oid=(?P<ldap_oid>\S*)) err=(?P<ldap_err>\d+)(?: qtime=\S+)?(?: etime=(?P<ldap_etime>\S+))?(?: text=(?P<ldap_text>.*))?")
_TARGET = re.compile(r'(?P<op>MOD|ADD|DEL|MODRDN) dn="(?P<ldap_dn>[^"]*)"')
_ATTRS = re.compile(r"MOD attr=(?P<ldap_attrs>.*)")
_EXT = re.compile(r"EXT oid=(?P<ldap_oid>\S+)")
_PASSMOD = re.compile(r'PASSMOD(?: id="(?P<ldap_dn>[^"]*)")?')

# What a RESULT answers, by protocol tag (RFC 4511)
_TAGS = {"97": "bind", "103": "modify", "105": "add", "107": "delete", "109": "modrdn", "111": "compare", "120": "extended"}
_ACTIONS = {
    "ACCEPT": "accept", "closed": "closed", "TLS": "tls", "BIND": "bind", "RESULT": "result", "MOD": "modify",
    "ADD": "add", "DEL": "delete", "MODRDN": "modrdn", "EXT": "extended", "PASSMOD": "passwd_modify",
    "STARTTLS": "starttls", "WHOAMI": "whoami",
}  # fmt: skip


def _add(doc: Doc, m: re.Match[str] | None) -> None:
    if m:
        doc.update({k: v for k, v in m.groupdict().items() if v is not None and k != "op"})


class Tracker:
    """Per-connection memory for slapd lines. One per Parser; lines must arrive in file order."""

    def __init__(self, max_connections: int = 100_000) -> None:
        self.max_connections = max_connections
        # conn -> {"client_ip", "client_port", "auth_dn", "binds": {op: dn}, "targets": {op: dn}}
        self._conns: collections.OrderedDict[str, dict[str, typing.Any]] = collections.OrderedDict()
        self._lock = threading.Lock()

    def _state(self, conn: str, fresh: bool = False) -> dict[str, typing.Any]:
        if fresh or conn not in self._conns:
            self._conns[conn] = {"binds": {}, "targets": {}}
            while len(self._conns) > self.max_connections:
                self._conns.popitem(last=False)
        self._conns.move_to_end(conn)
        return self._conns[conn]

    def __call__(self, doc: Doc) -> None:
        message = str(doc.get("message", ""))
        conn = str(doc.get("ldap_conn", ""))
        op = doc.get("ldap_op")
        word = message.split(" ", 1)[0]
        doc["ldap_action"] = _ACTIONS.get(word, word.lower())
        with self._lock:
            if word == "ACCEPT":
                state = self._state(conn, fresh=True)
                _add(doc, _ACCEPT.match(message))
                state["client_ip"], state["client_port"] = doc.get("client_ip"), doc.get("client_port")
            else:
                state = self._state(conn)
                if state.get("client_ip") and "client_ip" not in doc:
                    doc["client_ip"] = state["client_ip"]
                    if state.get("client_port"):
                        doc["client_port"] = state["client_port"]
            if word == "TLS":
                _add(doc, _TLS.match(message))
            elif word == "BIND":
                _add(doc, _BIND.match(message))
                if op is not None and "ldap_bind_dn" in doc:
                    state["binds"][op] = doc["ldap_bind_dn"]
            elif word in ("MOD", "ADD", "DEL", "MODRDN"):
                m = _TARGET.match(message)
                if m:
                    _add(doc, m)
                    if op is not None:
                        state["targets"][op] = doc["ldap_dn"]
                else:
                    _add(doc, _ATTRS.match(message))
                    if op is not None and op in state["targets"]:
                        doc["ldap_dn"] = state["targets"][op]
            elif word == "EXT":
                _add(doc, _EXT.match(message))
            elif word == "PASSMOD":
                _add(doc, _PASSMOD.match(message))
            elif word == "RESULT":
                _add(doc, _RESULT.match(message))
                tag = doc.get("ldap_tag")
                doc["ldap_result_of"] = _TAGS.get(str(tag), "extended" if "ldap_oid" in doc else "other")
                doc["ldap_outcome"] = "success" if doc.get("ldap_err") == "0" else "failure"
                if op is not None:
                    if tag == "97":
                        dn = state["binds"].pop(op, None)
                        if dn is not None:
                            doc["ldap_bind_dn"] = dn
                            # a failed bind leaves the connection anonymous (RFC 4511 4.2.1)
                            state["auth_dn"] = dn if doc["ldap_outcome"] == "success" else ""
                    elif op in state["targets"]:
                        doc["ldap_dn"] = state["targets"].pop(op)
            if state.get("auth_dn") and word != "BIND":
                doc["ldap_auth_dn"] = state["auth_dn"]
            if word == "closed":
                self._conns.pop(conn, None)
