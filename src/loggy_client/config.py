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

"""The client's YAML configuration.

It follows Loggy's ``loggy.yaml``: the same ``paths`` (at the top level, where Loggy's code reads
them, or under ``analyzer:``, where Loggy's sample file puts them). The ``elasticsearch`` section
is gone: ``gateway.hosts`` lists the ingest gateway(s) instead.
"""

from __future__ import annotations

import dataclasses
import typing
import urllib.parse

import yaml

from . import redact

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


class ConfigError(ValueError):
    pass


@dataclasses.dataclass
class Config:
    paths: list[str]
    gateways: list[str] = dataclasses.field(default_factory=list)
    exclude: list[str] = dataclasses.field(default_factory=list)
    ship_unmatched: list[str] = dataclasses.field(default_factory=list)
    keyfile: str = "/var/lib/loggy/client-key.pem"
    statefile: str = "/var/lib/loggy/state.json"
    ca_file: str | None = None
    timeout: float = 30.0
    allow_http: bool = False
    failback: float = 300.0
    hostname: str | None = None
    timezone: str | None = None
    max_docs: int = 250  # Loggy's MAX_PENDING_DOCS
    max_idle: float = 15.0  # Loggy's MAX_IDLE_TIME
    max_queue: int = 5000
    poll_interval: float = 1.0
    scan_interval: float = 10.0
    backfill_max_bytes: int = 64 << 20
    heartbeat: float = 60.0
    pending_poll: float = 30.0
    journald: bool = False
    journald_units: list[str] = dataclasses.field(default_factory=list)
    redact_puppet: str = "secrets"
    tags: list[str] = dataclasses.field(default_factory=list)


def _list(value: typing.Any, what: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    raise ConfigError(f"{what} must be a list of strings")


def parse(data: typing.Any, need_gateway: bool = True) -> Config:
    if not isinstance(data, dict):
        raise ConfigError("the configuration must be a YAML mapping")
    analyzer = data.get("analyzer") if isinstance(data.get("analyzer"), dict) else {}
    paths = _list(data.get("paths") or analyzer.get("paths"), "paths")
    journald = data.get("journald") if isinstance(data.get("journald"), dict) else {}
    if not paths and not journald.get("enabled"):
        raise ConfigError("no paths to follow: set 'paths' (and/or enable journald)")
    gateway = data.get("gateway") if isinstance(data.get("gateway"), dict) else {}
    hosts = _list(gateway.get("hosts") or gateway.get("host"), "gateway.hosts")
    if need_gateway and not hosts:
        raise ConfigError("no gateway to send to: set gateway.hosts")
    allow_http = bool(gateway.get("allow_http", False))
    for host in hosts:
        parts = urllib.parse.urlsplit(host)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ConfigError(f"gateway address {host!r} is not an http(s) URL")
        if parts.scheme == "http" and parts.hostname not in LOCAL_HOSTS and not allow_http:
            raise ConfigError(
                f"gateway address {host!r} is plain http: log data would cross the network unencrypted."
                " Use https, or set gateway.allow_http: true if that is really intended"
            )
    batch = data.get("batch") if isinstance(data.get("batch"), dict) else {}
    redaction = data.get("redact") if isinstance(data.get("redact"), dict) else {}
    redact_puppet = str(redaction.get("puppet", "secrets"))
    if redact_puppet not in redact.MODES:
        raise ConfigError(f"redact.puppet must be one of: {', '.join(redact.MODES)}")
    config = Config(paths=paths, gateways=hosts)
    config.exclude = _list(data.get("exclude") or analyzer.get("exclude"), "exclude")
    config.ship_unmatched = _list(data.get("ship_unmatched"), "ship_unmatched")
    config.tags = _list(data.get("tags"), "tags")
    config.ca_file = gateway.get("ca_file") or None
    config.allow_http = allow_http
    config.timeout = float(gateway.get("timeout", config.timeout))
    config.failback = float(gateway.get("failback", config.failback))
    config.heartbeat = float(gateway.get("heartbeat", config.heartbeat))
    config.keyfile = str(data.get("keyfile", config.keyfile))
    config.statefile = str(data.get("statefile", config.statefile))
    config.hostname = data.get("hostname") or None
    config.timezone = data.get("timezone") or None
    config.max_docs = int(batch.get("max_docs", config.max_docs))
    config.max_idle = float(batch.get("max_idle", config.max_idle))
    config.max_queue = max(int(batch.get("max_queue", config.max_queue)), config.max_docs)
    config.poll_interval = float(data.get("poll_interval", config.poll_interval))
    config.scan_interval = float(data.get("scan_interval", config.scan_interval))
    config.backfill_max_bytes = int(data.get("backfill_max_bytes", config.backfill_max_bytes))
    config.journald = bool(journald.get("enabled", False))
    config.journald_units = _list(journald.get("units"), "journald.units")
    config.redact_puppet = redact_puppet
    if config.max_docs < 1 or config.max_idle <= 0:
        raise ConfigError("batch.max_docs and batch.max_idle must be positive")
    return config


def load(path: str, need_gateway: bool = True) -> Config:
    with open(path, encoding="utf-8") as fh:
        return parse(yaml.safe_load(fh), need_gateway=need_gateway)
