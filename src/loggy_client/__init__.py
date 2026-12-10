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

"""loggy-client: follows log files and sends their entries to a Loggy ingest gateway."""

from __future__ import annotations

import argparse
import base64
import logging
import os
import signal
import sys

__version__ = "0.1.0"

DEFAULT_CONFIGS = ("loggy.yaml", "/opt/loggy/loggy.yaml")  # Loggy reads loggy.yaml from where it runs
LOGGER = logging.getLogger("loggy_client")


def _find_config(given: str | None) -> str:
    if given:
        return given
    for path in DEFAULT_CONFIGS:
        if os.path.exists(path):
            return path
    return DEFAULT_CONFIGS[0]


def main(argv: list[str] | None = None) -> int:
    from . import config, journal, keys, parser, redact, shipper, state, sysinfo, tailer, timestamps

    args = argparse.ArgumentParser(prog="loggy-client", description=__doc__)
    args.add_argument("-c", "--config", help="the YAML configuration (default: ./loggy.yaml, then /opt/loggy/loggy.yaml)")
    args.add_argument("--dry-run", action="store_true",
                      help="print the documents instead of sending them; contacts no gateway, saves no state")  # fmt: skip
    args.add_argument("--show-key", action="store_true",
                      help="print the fingerprint of this client's key (making the key if there is none) and exit")  # fmt: skip
    args.add_argument("-v", "--verbose", action="store_true", help="log what is being followed and sent")
    args.add_argument("--version", action="version", version=__version__)
    options = args.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if options.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",  # no time: the journal adds its own
        stream=sys.stderr,
    )
    logging.getLogger("urllib3").setLevel(logging.WARNING)

    path = _find_config(options.config)
    try:
        cfg = config.load(path, need_gateway=not (options.dry_run or options.show_key))
    except (OSError, ValueError) as e:
        LOGGER.error("Cannot use configuration %s: %s", path, e)
        return 2

    if options.show_key:
        key = keys.load_or_create(cfg.keyfile)
        der = keys.public_der(key)
        print(f"fingerprint: {keys.fingerprint(der)}")
        print(f"public key:  {base64.b64encode(der).decode('ascii')}")
        return 0

    redact.set_mode(cfg.redact_puppet)
    clock = timestamps.Clock(cfg.timezone)
    log_parser = parser.Parser(clock, ship_unmatched=cfg.ship_unmatched)
    queue = state.Queue(cfg.max_queue)
    positions = state.State(None if options.dry_run else cfg.statefile)
    follower = tailer.Tailer(
        cfg.paths, log_parser, queue, positions, excludes=cfg.exclude, poll_interval=cfg.poll_interval,
        scan_interval=cfg.scan_interval, backfill_max_bytes=cfg.backfill_max_bytes,
    )  # fmt: skip
    info = sysinfo.client_info(cfg.hostname, __version__)
    if cfg.tags:
        info["tags"] = cfg.tags
    LOGGER.info("Using %s as node name", info["hostname"])

    journal_reader = None
    if cfg.journald:
        journal_reader = journal.JournalReader(log_parser, queue, positions, cfg.journald_units)

    def stats() -> dict[str, object]:
        numbers = follower.stats()
        if journal_reader is not None:
            numbers["journal_entries"] = journal_reader.entries
        return numbers

    sender: shipper.Shipper | shipper.Printer
    if options.dry_run:
        sender = shipper.Printer(queue)
    else:
        try:
            key = keys.load_or_create(cfg.keyfile)
        except (OSError, ValueError) as e:
            LOGGER.error("Cannot use key file %s: %s", cfg.keyfile, e)
            return 2
        LOGGER.info("Identifying as %s", keys.fingerprint(keys.public_der(key)))
        gateway = shipper.Gateway(cfg.gateways, key, ca_file=cfg.ca_file, timeout=cfg.timeout, failback=cfg.failback)
        sender = shipper.Shipper(
            gateway, queue, positions, lambda: dict(info), stats, max_docs=cfg.max_docs, max_idle=cfg.max_idle,
            heartbeat=cfg.heartbeat, pending_poll=cfg.pending_poll,
        )  # fmt: skip

    def stop(_signum: int, _frame: object) -> None:
        follower.stop.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    sender.start()
    if journal_reader is not None:
        journal_reader.start()
    try:
        follower.run()  # until a signal
    finally:
        if journal_reader is not None:
            journal_reader.shutdown()
        sender.shutdown()
    return 0
