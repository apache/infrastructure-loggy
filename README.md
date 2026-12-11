# loggy-client

Follows log files, turns each entry into a JSON document shaped the way
[Loggy](https://github.com/apache/infrastructure-loggy) shapes it, and sends the documents to a
Loggy ingest gateway (`../server`). It holds no OpenSearch credentials and uses no
Elasticsearch/OpenSearch library: all it has is its own EC P-384 key, which an administrator
approves once on the gateway.

## Install

Lives in `/opt/loggy`, run by [uv](https://docs.astral.sh/uv/) (expected on the service's `PATH`,
e.g. `/usr/local/bin/uv`).

```bash
cp -a client/. /opt/loggy/
cp /opt/loggy/loggy.yaml.sample /opt/loggy/loggy.yaml      # then edit: paths, gateway.hosts
cp /opt/loggy/loggy-client.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now loggy-client
```

On ASF Infrastructure, the service runs as a pipservice and only needs to be configured in 
the node's configuration file.

The unit runs `uv sync --frozen` before each start (it builds `/opt/loggy/.venv` from `uv.lock`,
fetching Python 3.14 into `/opt/loggy/.python` if the machine has no Python ≥ 3.13; once built it
needs no network), then `uv run … loggy-client`. On a machine with no way out to PyPI, build the
environment elsewhere or by hand and delete the `ExecStartPre` line.

State is in `/var/lib/loggy`: `client-key.pem` (made on first start, mode 0600) and `state.json`
(how far each file has been read).

The service runs as root, since logs belong to many users, but boxed in: its only capability is
`CAP_DAC_READ_SEARCH` (read any file), the file system is read-only to it but for its state and
cache, and it cannot gain privileges.

## Getting approved

On first contact the gateway puts the key on its *pending* list. Until an administrator approves
it there, the client sends nothing and holds its place in every file, so approval loses nothing.

```bash
cd /opt/loggy && uv run loggy-client --show-key
```

prints the key's fingerprint (`SHA256:…`), to compare with what the dashboard shows before
approving. The log says `waiting for an admin's approval` until then. A denied or revoked client
keeps asking, quietly, once in a while.

## Configuration

`loggy.yaml.sample` documents every setting. Loggy's `elasticsearch:` section is replaced by
`gateway: hosts:`, one or more gateway addresses tried in order (failover, not fan-out). Loggy's
`analyzer: paths:` layout is still read.

```bash
uv run loggy-client --config loggy.yaml --dry-run     # print the documents instead of sending them
```

## What a document looks like

Loggy's fields, unchanged: `filepath`, `logtype`, `timestamp` (epoch), `@timestamp`
(`%Y/%m/%d %H:%M:%S`, UTC), `@version` 3, `host`, `@node`, `@fingerprint`, `@fingerprint_sha`,
`sequence_id`, and per type `bytes` (a number), `url`, `geo_location`, plus whatever the type's
pattern captures. `<%JSON:type%> {…}` lines work as in Loggy.

**Time.** `@timestamp` is when the client read the line, as in Loggy, and it decides the index.
The entry's own time, parsed, is in `entry_timestamp` in the same format and always UTC.

Ubuntu changed how syslog writes time, and this is where Loggy went wrong:

| Release | `/var/log/syslog` stamp | Read as |
| --- | --- | --- |
| 18.04 – 22.04 | `Dec 10 09:41:07` (no year, no zone) | the machine's zone (or `timezone:`); the year is inferred, also across New Year and for 29 February |
| 24.04 – 26.04 | `2026-12-10T09:41:07.123456+01:00` (RFC 3339) | exactly what it says |
| any, RFC 5424 | `<34>1 2026-12-10T08:41:07Z host app …` | exactly what it says, with facility and severity |

Apache (`10/Dec/2026:09:41:07 +0100`), Tomcat (`10-Dec-2026 09:41:07.123` and the older two-line
form), dpkg/apt, cloud-init, audit (`msg=audit(epoch:serial)`), fail2ban and qmail (TAI64N) stamps
are read the same way. A machine upgraded from 22.04 to 24.04 needs no change.

**Log types.** Loggy's own (`apache_access`, `apache_error`, `syslog`, `fail2ban`, `rsync`,
`pylogs`, `qmail`, `lastlog`) and: `tomcat` (catalina logs; a stack trace is folded into the entry
it belongs to), `tomcat_access`, `audit`, `dpkg`, `apt` (one document per transaction),
`unattended_upgrades`, `cloud_init`, `ezmlm`, `slapd`.

**Syslog** entries get `program` and `pid`, and fields by program: sshd (`action`, `user`,
`client_ip`, `auth_method`; `sshd-session` on 24.04+ included), sudo (`sudo_user`, `command`,
`cwd`), PAM sessions, cron, su, systemd-logind, the kernel (UFW blocks with addresses and ports,
OOM kills) and Puppet.

**slapd (LDAP audit).** For OpenLDAP 2.6's own log file, `/var/log/slapd/slapd.log`, written with
`logfile-only on` and `loglevel stats sync`; slapd's built-in `logfile-rotate` is followed like any
other rotation. Only connection, bind, change and extended-operation events are kept; searches,
`UNBIND` and replication bookkeeping (most of `stats`' volume) are dropped. Lines of a connection are
tied together, so a failed bind, a change and its result all carry the connection's `client_ip`
(from its `ACCEPT` line) and, once a bind has succeeded, `ldap_auth_dn`. Fields: `ldap_action`
(accept, tls, bind, result, modify, add, delete, modrdn, extended, passwd_modify, starttls, closed),
`ldap_conn`/`ldap_op`, `ldap_bind_dn`, `ldap_dn` (the entry changed), `ldap_attrs`, `ldap_err` and
`ldap_outcome` with `ldap_result_of` (bind, modify, …), `ldap_tls_proto`/`ldap_tls_cipher`. Connections
already open when the client starts have no `ACCEPT` to learn from, so their lines lack `client_ip`.

**qmail and ezmlm.** qmail-send's lines are tied together per message and delivery, so a
`delivery N: success` document also carries the message's `sender`, `recipient`, `bytes`, `qp`,
the remote server's answer (`smtp_code`, `remote_ip`) and how long it took. Addresses of ezmlm
lists are taken apart into `list`, `list_action` (post, subscribe, unsubscribe, bounce probe, …),
`list_msgnum` and `subscriber`. An ezmlm list's own `Log` file gives one document per
subscription change.

**Puppet diffs.** Puppet logs the diff of each file it changes, and those files hold passwords.
By default a diff line is blanked (`(resource) +[redacted]`, `redacted: true`) when it looks like
it holds a secret or the file's name suggests so; `key=value` and URL passwords are masked
elsewhere in Puppet's output. This is a judgement by pattern. `redact: {puppet: all}` blanks every
diff line and is the setting to use where that judgement is not good enough.

**Lines of no known type** are dropped, but counted per file and reported to the gateway, where
the dashboard shows them per client. `ship_unmatched:` sends them for chosen paths.

## Delivery

Nothing is spooled: the log files are the buffer. A position is saved only once the gateway has
confirmed the batch that covers it, and a document's id is derived from the file, the offset and
the line, so a batch sent twice (after a crash or a lost answer) is stored once. Rotation is
followed by inode: the old file is read to its end first. A file that is there at the very first
start is followed from its end; one that appears later is read from the top.

## Development

```bash
uv run pytest
```

Tested on Python 3.13 and 3.14.
