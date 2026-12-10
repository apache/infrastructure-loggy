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

"""Keeps secrets out of what is sent: Puppet's diffs and command output.

A Puppet agent with ``show_diff`` on writes the diff of every file it changes to syslog, one
syslog entry per diff line, each with the resource in front::

    puppet-agent[1234]: (/Stage[main]/Db/File[/etc/app/db.conf]/content) -password = old
    puppet-agent[1234]: (/Stage[main]/Db/File[/etc/app/db.conf]/content) +password = new

Those lines are config file contents, so they can hold passwords, tokens and keys. What happens
to them is set by ``mode``:

* ``secrets`` (the default): a diff line is blanked when it may hold a secret. That is the case
  when the file's name suggests secrets, when the line names something secret (password, token,
  key ...), when it has a long random-looking string, a URL with credentials, or is part of a
  PEM block.
* ``all``: every diff line is blanked. The only setting that cannot miss.
* ``off``: nothing is touched.

Every other puppet-agent line (command output, for one) has the values of secret-looking
``key = value`` pairs and URL passwords masked, unless the mode is ``off``.

A document that was changed gets ``redacted: true``. The diff markers and the resource stay, so
it is still visible that, and where, something changed.
"""

from __future__ import annotations

import re
import typing

Doc = dict[str, typing.Any]

MASK = "[redacted]"
MODES = ("secrets", "all", "off")

_RESOURCE = re.compile(r"^\((?P<resource>/[^)]*)\)\s?(?P<body>.*)$", re.S)
_FILE_OF = re.compile(r"File\[(?P<file>[^\]]+)\]/content$")
_DIFF_HEADER = re.compile(r"^(?:--- |\+\+\+ |@@ |\\ No newline|diff |Index: |={10,})")
_DIFF_BODY = re.compile(r"^[-+ ]")

_SECRET_WORD = re.compile(
    r"pass(?:word|wd|phrase)?|pwd|secret|token|api[-_ ]?key|apikey|private|credential|auth|bearer|cookie|"
    r"session|salt|hmac|signature|license[-_ ]?key|encryption|cipher|access[-_ ]?key|client[-_ ]?id|"
    r"\bkey\b|_key\b|key_|\bdsn\b|\bjwt\b|\bsid\b|oauth|ldap.*bind|bind.?dn|bind.?pw|community",
    re.I,
)
_SECRET_FILE = re.compile(
    r"secret|passw|credential|token|shadow|htpasswd|\.pgpass|\.netrc|\.my\.cnf|\.env\b|\.pem$|\.key$|\.p12$|"
    r"\.jks$|\.pfx$|keystore|keytab|id_[rd]sa|id_ed25519|id_ecdsa|eyaml|private|wallet|vault|\.htdigest|"
    r"authorized_keys|sudoers|ldap\.conf|krb5|oauth|apikey|api_key",
    re.I,
)
_PEM = re.compile(r"-----(?:BEGIN|END) [A-Z0-9 ]+-----")
_URL_CREDENTIALS = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*://)(?P<user>[^\s:/@]+):(?P<password>[^\s@/]+)@", re.I)
# A long run with no spaces. Whether it is random-looking is decided by _looks_random()
_LONG_RUN = re.compile(r"[A-Za-z0-9+/=_\-.$]{20,}")
_HASH_PREFIX = re.compile(r"\$(?:1|2[aby]?|5|6|y|argon2\w*|apr1|pbkdf2[\w-]*)\$")  # crypt(3) style hashes
# key = value, key: value, key => value, "key": "value", --key value
_ASSIGNMENT = re.compile(
    r"""(?P<key>["']?[\w.\-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|apikey|credential|bearer|
    private[-_]?key|access[-_]?key|auth)[\w.\-]*["']?)
    (?P<sep>\s*(?:=>|=|:)\s*|\s+)
    (?P<value>"[^"]*"|'[^']*'|\S+)""",
    re.I | re.X,
)

mode = "secrets"


def set_mode(value: str) -> None:
    global mode
    if value not in MODES:
        raise ValueError(f"redact mode must be one of {', '.join(MODES)}")
    mode = value


def _looks_random(run: str) -> bool:
    """Whether a long string is more likely a token, key or hash than a word, a path or a version"""
    if "/" in run and run.count("/") >= 2 and not any(c.isdigit() for c in run):
        return False  # a path
    core = run.strip("=.-_")
    if len(core) < 20:
        return False
    if re.fullmatch(r"[0-9a-fA-F]{32,}", core):
        return True  # a hex digest or key
    classes = sum((any(c.islower() for c in core), any(c.isupper() for c in core), any(c.isdigit() for c in core)))
    if classes < 3:
        return False
    # Words joined by dots, dashes or slashes (a host name, a package version, a class name) are not random
    parts = [p for p in re.split(r"[./\-_$]", core) if p]
    return max(len(p) for p in parts) >= 16


def may_hold_secret(line: str) -> bool:
    """Whether a line of a config file may have a secret in it"""
    if _SECRET_WORD.search(line) or _PEM.search(line) or _URL_CREDENTIALS.search(line) or _HASH_PREFIX.search(line):
        return True
    return any(_looks_random(run) for run in _LONG_RUN.findall(line))


def mask_values(text: str) -> tuple[str, bool]:
    """Masks URL passwords and the values of secret-looking assignments. Returns the text, and
    whether anything was masked."""
    changed = False

    def url(m: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return f"{m.group('scheme')}{m.group('user')}:{MASK}@"

    def assignment(m: re.Match[str]) -> str:
        nonlocal changed
        if m.group("value").strip("\"'") in ("", MASK):
            return m.group(0)
        changed = True
        return f"{m.group('key')}{m.group('sep')}{MASK}"

    text = _URL_CREDENTIALS.sub(url, text)
    text = _ASSIGNMENT.sub(assignment, text)
    return text, changed


class PuppetRedactor:
    """Redacts the message of puppet-agent entries. Remembers, per source, whether a diff is
    inside a PEM block, since the lines between BEGIN and END carry no other hint."""

    def __init__(self) -> None:
        self._in_pem: dict[tuple[str, str], bool] = {}

    def __call__(self, doc: Doc) -> None:
        if mode == "off":
            return
        message = doc.get("message")
        if not isinstance(message, str):
            return
        m = _RESOURCE.match(message)
        resource, body = (m.group("resource"), m.group("body")) if m else (None, message)
        file_match = _FILE_OF.search(resource) if resource else None
        if file_match and resource and (_DIFF_BODY.match(body) or _DIFF_HEADER.match(body)):
            self._diff_line(doc, resource, file_match.group("file"), body)
            return
        masked, changed = mask_values(body)
        if changed:
            doc["message"] = f"({resource}) {masked}" if resource else masked
            doc["redacted"] = True

    def _diff_line(self, doc: Doc, resource: str, file_name: str, body: str) -> None:
        doc["puppet_diff"] = True
        if _DIFF_HEADER.match(body):
            return  # file names and line numbers: nothing of the contents
        marker, content = body[:1], body[1:]
        key = (str(doc.get("filepath", "")), resource)
        in_pem = self._in_pem.get(key, False)
        pem = _PEM.search(content)
        if pem:
            in_pem = "BEGIN" in pem.group(0)
            if len(self._in_pem) > 1024:
                self._in_pem.clear()
            self._in_pem[key] = in_pem
        if not content.strip():
            return
        if mode == "all" or in_pem or pem or _SECRET_FILE.search(file_name) or may_hold_secret(content):
            doc["message"] = f"({resource}) {marker}{MASK}"
            doc["redacted"] = True
