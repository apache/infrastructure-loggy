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
import pytest

from loggy_client import parser, qmail, redact, timestamps

NOW = 1796894221.0  # 2026-12-10 09:17:01 UTC


@pytest.fixture
def p():
    redact.set_mode("secrets")
    return parser.Parser(timestamps.Clock("UTC", now=NOW))


def parse(p, path, line):
    result = p.parse(path, line, NOW)
    return result.doc if result else None


def test_common_fields(p):
    doc = parse(p, "/var/log/syslog", "Dec 10 09:17:01 host1 cron[5]: (root) CMD (run-parts /etc/cron.hourly)")
    assert doc["filepath"] == "/var/log/syslog"
    assert doc["logtype"] == "syslog"
    assert doc["timestamp"] == NOW
    assert doc["@timestamp"] == "2026/12/10 09:17:01"
    assert doc["sequence_id"] == int(NOW) * 10000 + 1
    assert parse(p, "/var/log/syslog", "Dec 10 09:17:01 host1 cron[5]: (root) CMD (x)")["sequence_id"] == int(NOW) * 10000 + 2
    # Loggy's fields, untouched
    assert (doc["date"], doc["host"], doc["type"]) == ("Dec 10 09:17:01", "host1", "cron[5]")
    assert doc["message"] == "(root) CMD (run-parts /etc/cron.hourly)"
    # ... and what is added
    assert (doc["program"], doc["pid"], doc["user"], doc["action"]) == ("cron", "5", "root", "cron_cmd")
    assert doc["command"] == "run-parts /etc/cron.hourly"
    assert doc["entry_timestamp"] == "2026/12/10 09:17:01"


def test_syslog_both_ubuntu_styles_give_the_same_document(p):
    old = parse(p, "/var/log/auth.log", "Dec 10 09:17:01 h sshd[7]: Accepted publickey for root from 10.0.0.5 port 22 ssh2")
    new = parse(p, "/var/log/auth.log",
                "2026-12-10T09:17:01.123456+00:00 h sshd[7]: Accepted publickey for root from 10.0.0.5 port 22 ssh2")
    for name in ("host", "type", "message", "entry_timestamp", "program", "pid", "user", "client_ip", "action"):
        assert old[name] == new[name], name
    assert old["action"] == "accepted" and old["auth_method"] == "publickey"


def test_syslog_sshd_session_and_ipv6(p):
    doc = parse(p, "/var/log/auth.log",
                "2026-12-10T09:17:01+00:00 h sshd-session[9]: Failed password for invalid user admin from 2001:db8::1 port 4 ssh2")
    assert (doc["action"], doc["user"], doc["client_ip"]) == ("failed", "admin", "2001:db8::1")


def test_syslog_sudo_pam_kernel(p):
    doc = parse(p, "/var/log/auth.log", "Dec 10 09:17:01 h sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls /root")
    assert (doc["user"], doc["sudo_user"], doc["command"], doc["action"]) == ("alice", "root", "/bin/ls /root", "sudo")
    doc = parse(p, "/var/log/auth.log", "Dec 10 09:17:01 h sshd[1]: pam_unix(sshd:session): session opened for user bob(uid=1000) by (uid=0)")
    assert (doc["pam_module"], doc["pam_service"], doc["action"], doc["user"]) == ("pam_unix", "sshd", "session_opened", "bob")
    doc = parse(p, "/var/log/kern.log",
                "Dec 10 09:17:01 h kernel: [12345.678901] [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=1.2.3.4 DST=5.6.7.8 LEN=40 PROTO=TCP SPT=444 DPT=22 SYN")
    assert (doc["ufw_action"], doc["src_ip"], doc["dst_ip"], doc["proto"], doc["dst_port"]) == ("BLOCK", "1.2.3.4", "5.6.7.8", "TCP", "22")
    assert doc["kernel_time"] == "12345.678901" and doc["in_iface"] == "eth0"


def test_syslog_priority_and_rfc5424(p):
    doc = parse(p, "/var/log/syslog", "<38>Dec 10 09:17:01 h sshd[1]: hello there")
    assert (doc["facility"], doc["severity"], doc["priority"]) == ("auth", "info", 6)
    doc = parse(p, "/var/log/x.log", "<34>1 2026-12-10T09:17:01.003Z h su 77 ID47 - 'su root' failed")
    assert (doc["logtype"], doc["type"], doc["program"], doc["pid"]) == ("syslog", "su[77]", "su", "77")
    assert (doc["facility"], doc["severity"], doc["msgid"]) == ("auth", "crit", "ID47")
    assert doc["entry_timestamp"] == "2026/12/10 09:17:01"


def test_loggy_types_keep_their_fields(p):
    doc = parse(p, "/var/log/apache2/access.log", '1.2.3.4 - bob [10/Dec/2026:09:17:01 +0000] "GET /x?y=1 HTTP/1.1" 200 1234 "-" "curl/8"')
    assert doc["logtype"] == "apache_access"
    assert set(doc) >= {"client_ip", "identity", "user", "time_txt", "request", "status", "bytes", "referer", "user_agent"}
    assert (doc["bytes"], doc["url"], doc["status"]) == (1234, "/x?y=1", "200")
    doc = parse(p, "/var/log/apache2/access.log", '2001:db8::1 - - [10/Dec/2026:09:17:01 +0000] "POST /a HTTP/1.1" 204 - "-" "x"')
    assert (doc["client_ip"], doc["bytes"]) == ("2001:db8::1", 0)

    doc = parse(p, "/var/log/apache2/error.log",
                "[Thu Dec 10 09:17:01.123456 2026] [proxy:error] [pid 12:tid 34] [client 10.1.2.3:5555] AH01114: failed")
    assert (doc["logtype"], doc["module"], doc["pid"], doc["client_ip"]) == ("apache_error", "proxy:error", "pid 12:tid 34", "10.1.2.3")
    assert doc["entry_timestamp"] == "2026/12/10 09:17:01"
    doc = parse(p, "/var/log/apache2/error.log", "[Thu Dec 10 09:17:01.123456 2026] [mpm_event:notice] [pid 1:tid 2] AH00489: configured")
    assert doc["logtype"] == "apache_error" and "client_ip" not in doc

    doc = parse(p, "/var/log/fail2ban.log", "2026-12-10 09:17:01,123 fail2ban.actions        [812]: NOTICE  [sshd] Ban 1.2.3.4")
    assert (doc["logtype"], doc["jail"], doc["action"], doc["client_ip"]) == ("fail2ban", "sshd", "ban", "1.2.3.4")
    doc = parse(p, "/var/log/rsyncd.log", "2026/12/10 09:17:01 [4242] rsync on dist/ from h (1.2.3.4)")
    assert (doc["logtype"], doc["pid"]) == ("rsync", "4242")
    doc = parse(p, "/x1/log/py.log", "2026-12-10 09:17:01 [pylog] [svn.sync]: synced")
    assert (doc["logtype"], doc["type"], doc["message"]) == ("pylogs", "svn.sync", "synced")
    doc = parse(p, "/var/log/lastlog.log", "USER: bob(1000); T: [Thu Dec 10 09:17:01 2026]; EPOCH: 1796894221; LINE: pts/0; HOST: 10.0.0.1")
    assert (doc["logtype"], doc["user"], doc["uid"], doc["term"], doc["entry_timestamp"]) == ("lastlog", "bob", "1000", "pts/0", "2026/12/10 09:17:01")


def test_json_lines(p):
    doc = parse(p, "/x1/log/a.log", '<%JSON:httpd_access%> {"vhost": "a.example", "bytes": "12", "request": "GET /z HTTP/1.1", "geo_lat": "1.5", "geo_long": "2.5", "entry_timestamp": "1796894221"}')
    assert doc["logtype"] == "httpd_access" and doc["vhost"] == "a.example"
    assert doc["bytes"] == 12 and doc["url"] == "/z"
    assert doc["geo_location"] == {"lat": 1.5, "lon": 2.5}
    assert doc["entry_timestamp"] == "2026/12/10 09:17:01"
    assert parse(p, "/x1/log/a.log", '<%JSON:x%> {"a": "b\\xff"}')["a"] == "b?"
    assert parse(p, "/x1/log/a.log", "<%JSON:x%> not json") is None


def test_new_types(p):
    doc = parse(p, "/var/log/tomcat9/catalina.out", "10-Dec-2026 09:17:01.123 INFO [main] org.apache.catalina.startup.Catalina.start Server startup in [512] milliseconds")
    assert (doc["logtype"], doc["level"], doc["thread"], doc["class"]) == ("tomcat", "INFO", "main", "org.apache.catalina.startup.Catalina.start")
    doc = parse(p, "/var/log/tomcat9/localhost_access_log.2026-12-10.txt", '10.0.0.1 - - [10/Dec/2026:09:17:01 +0000] "GET /app HTTP/1.1" 200 512')
    assert (doc["logtype"], doc["bytes"], doc["url"]) == ("tomcat_access", 512, "/app")
    doc = parse(p, "/var/log/audit/audit.log", "type=USER_LOGIN msg=audit(1796894221.123:456): pid=1 uid=0 auid=1000 ses=3 msg='op=login acct=\"bob\" exe=\"/usr/sbin/sshd\" hostname=? addr=10.9.8.7 terminal=ssh res=success'")
    assert (doc["logtype"], doc["type"], doc["audit_id"], doc["user"], doc["client_ip"], doc["res"]) == ("audit", "USER_LOGIN", "456", "bob", "10.9.8.7", "success")
    assert doc["entry_timestamp"] == "2026/12/10 09:17:01"
    doc = parse(p, "/var/log/dpkg.log", "2026-12-10 09:17:01 upgrade libssl3:amd64 3.0.2-0ubuntu1.1 3.0.2-0ubuntu1.2")
    assert (doc["logtype"], doc["action"], doc["package"], doc["arch"], doc["old_version"], doc["version"]) == (
        "dpkg", "upgrade", "libssl3", "amd64", "3.0.2-0ubuntu1.1", "3.0.2-0ubuntu1.2")
    doc = parse(p, "/var/log/dpkg.log", "2026-12-10 09:17:01 status installed libssl3:amd64 3.0.2-0ubuntu1.2")
    assert (doc["state"], doc["package"], doc["version"]) == ("installed", "libssl3", "3.0.2-0ubuntu1.2")
    doc = parse(p, "/var/log/cloud-init.log", "2026-12-10 09:17:01,123 - util.py[DEBUG]: Read 12 bytes from /x")
    assert (doc["logtype"], doc["module"], doc["level"]) == ("cloud_init", "util.py", "DEBUG")
    doc = parse(p, "/var/log/unattended-upgrades/unattended-upgrades.log", "2026-12-10 09:17:01,123 INFO No packages found")
    assert (doc["logtype"], doc["level"]) == ("unattended_upgrades", "INFO")
    # a dpkg-looking line anywhere else is not dpkg
    assert parse(p, "/var/log/other.log", "2026-12-10 09:17:01 upgrade libssl3:amd64 1 2") is None


def test_unmatched(p):
    assert parse(p, "/var/log/x.log", "just some words") is None
    shipping = parser.Parser(timestamps.Clock("UTC", now=NOW), ship_unmatched=["/var/log/app/*"])
    doc = shipping.parse("/var/log/app/x.log", "just some words", NOW).doc
    assert (doc["logtype"], doc["message"]) == ("unknown", "just some words")
    assert shipping.parse("/var/log/x.log", "just some words", NOW) is None


PUPPET = "Dec 10 09:17:01 h puppet-agent[42]: (/Stage[main]/App/File[/etc/app/app.conf]/content) "


def test_puppet_diff_redaction(p):
    doc = parse(p, "/var/log/syslog", PUPPET + "-db_password = hunter2")
    assert doc["message"] == "(/Stage[main]/App/File[/etc/app/app.conf]/content) -[redacted]"
    assert doc["redacted"] is True and doc["puppet_diff"] is True
    assert doc["puppet_resource"] == "/Stage[main]/App/File[/etc/app/app.conf]/content"
    assert "hunter2" not in str(doc)
    doc = parse(p, "/var/log/syslog", PUPPET + "+api_token: 0123456789abcdef0123456789abcdef")
    assert "0123456789abcdef" not in str(doc)
    doc = parse(p, "/var/log/syslog", PUPPET + "+url = postgres://app:s3cr3t@db.example/app")
    assert "s3cr3t" not in str(doc)
    doc = parse(p, "/var/log/syslog", PUPPET + "+ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
    assert "ghp_" not in str(doc)
    # harmless lines, headers and the summary are left alone
    doc = parse(p, "/var/log/syslog", PUPPET + "+listen_port = 8080")
    assert doc["message"].endswith("+listen_port = 8080") and "redacted" not in doc
    doc = parse(p, "/var/log/syslog", PUPPET + "@@ -1,3 +1,3 @@")
    assert doc["message"].endswith("@@ -1,3 +1,3 @@")
    doc = parse(p, "/var/log/syslog", PUPPET + "content changed '{md5}0123456789abcdef0123456789abcdef' to '{md5}fedcba9876543210fedcba9876543210'")
    assert "{md5}0123456789abcdef0123456789abcdef" in doc["message"] and "puppet_diff" not in doc


def test_puppet_secret_file_and_pem_block(p):
    key_file = "Dec 10 09:17:01 h puppet-agent[42]: (/Stage[main]/Tls/File[/etc/ssl/private/site.key]/content) "
    doc = parse(p, "/var/log/syslog", key_file + "+just an ordinary looking line")
    assert doc["message"].endswith("+[redacted]")
    lines = ["+-----BEGIN CERTIFICATE-----", "+abc", "+-----END CERTIFICATE-----", "+max = 3"]
    out = [parse(p, "/var/log/syslog", PUPPET + line)["message"].rsplit(") ", 1)[1] for line in lines]
    assert out == ["+[redacted]", "+[redacted]", "+[redacted]", "+max = 3"]


def test_puppet_modes_and_command_output(p):
    doc = parse(p, "/var/log/syslog", "Dec 10 09:17:01 h puppet-agent[42]: (/Stage[main]/X/Exec[setup]/returns) connecting with --password=hunter2 to db")
    assert "hunter2" not in doc["message"] and doc["redacted"] is True
    redact.set_mode("all")
    doc = parse(p, "/var/log/syslog", PUPPET + "+listen_port = 8080")
    assert doc["message"].endswith("+[redacted]")
    redact.set_mode("off")
    doc = parse(p, "/var/log/syslog", PUPPET + "-db_password = hunter2")
    assert doc["message"].endswith("-db_password = hunter2")
    redact.set_mode("secrets")


def tai(seconds, nanos=0):
    return "@%016x%08x" % (seconds + qmail.TAI_EPOCH + qmail.TAI_OFFSET, nanos)


def test_qmail_delivery_is_correlated(p):
    path = "/var/log/qmail/qmail-send/current"
    t = int(NOW)
    docs = [parse(p, path, line) for line in (
        f"{tai(t)} new msg 4711",
        f"{tai(t)} info msg 4711: bytes 2345 from <dev-return-123-@httpd.example.org-@[]> qp 900 uid 1001",
        f"{tai(t)} starting delivery 7: msg 4711 to remote alice@example.com",
        f"{tai(t)} status: local 0/10 remote 1/20",
        f"{tai(t + 2, 500000000)} delivery 7: success: 192.0.2.9_accepted_message./Remote_host_said:_250_2.0.0_Ok:_queued_as_ABC/",
        f"{tai(t + 2)} end msg 4711",
    )]
    new, info, start, status, done, end = docs
    assert all(d["logtype"] == "qmail" and d["mid"].startswith("@4") and "message" in d for d in docs)
    assert new["action"] == "new_msg" and new["entry_timestamp"] == "2026/12/10 09:17:01"
    assert (info["sender"], info["bytes"], info["qp"], info["list"], info["list_msgnum"]) == (
        "dev-return-123-@httpd.example.org-@[]", 2345, "900", "dev@httpd.example.org", "123")
    assert (start["channel"], start["recipient"], start["sender"]) == ("remote", "alice@example.com", info["sender"])
    assert (status["remote_active"], status["remote_max"]) == (1, 20)
    assert (done["action"], done["result"], done["msg"], done["recipient"], done["bytes"]) == (
        "delivery", "success", "4711", "alice@example.com", 2345)
    assert (done["remote_ip"], done["smtp_code"], done["duration"]) == ("192.0.2.9", "250", 2.5)
    assert (done["list"], done["list_action"], done["subscriber"]) == ("dev@httpd.example.org", "distribute", "alice@example.com")
    assert "Remote host said: 250 2.0.0 Ok" in done["response"]
    assert end["action"] == "end_msg" and end["sender"] == info["sender"]


def test_ezmlm_addresses_and_programs(p):
    path = "/var/log/qmail/qmail-send/current"
    t = int(NOW)
    parse(p, path, f"{tai(t)} info msg 5: bytes 900 from <bob@example.net> qp 1 uid 0")
    start = parse(p, path, f"{tai(t)} starting delivery 9: msg 5 to local lists-dev-subscribe-bob=example.net@example.org")
    assert (start["list"], start["list_action"], start["subscriber"]) == ("lists-dev@example.org", "subscribe", "bob@example.net")
    done = parse(p, path, f"{tai(t + 1)} delivery 9: success: ezmlm-manage:_info:_qp_123/did_0+0+1/")
    assert done["ezmlm"] == ["ezmlm-manage"] and done["ezmlm_status"] == "info" and done["list_action"] == "subscribe"

    parse(p, path, f"{tai(t)} info msg 6: bytes 900 from <> qp 1 uid 0")
    start = parse(p, path, f"{tai(t)} starting delivery 10: msg 6 to local dev-return-77-carol=example.com@example.org")
    assert (start["list_action"], start["list_msgnum"], start["subscriber"]) == ("bounce", "77", "carol@example.com")
    done = parse(p, path, f"{tai(t)} delivery 10: failure: ezmlm-reject:_fatal:_Sorry,_I_don't_accept_commands_(#5.7.0)/")
    assert (done["result"], done["ezmlm_status"]) == ("failure", "fatal")

    # an ordinary address that happens to end in a command word is not a list when it is a remote recipient
    start = parse(p, path, f"{tai(t)} starting delivery 11: msg 5 to remote jane-help@example.com")
    assert "list" not in start

    doc = parse(p, "/home/lists/example.org/dev/Log", "1796894221 +m dave@example.com Dave <dave@example.com>")
    assert (doc["logtype"], doc["action"], doc["how"], doc["subscriber"], doc["list_name"]) == (
        "ezmlm", "subscribe", "manual", "dave@example.com", "dev")
    assert doc["entry_timestamp"] == "2026/12/10 09:17:01"


def test_qmail_smtpd_log(p):
    path = "/var/log/qmail/smtpd/current"
    doc = parse(p, path, f"{tai(int(NOW))} tcpserver: ok 4321 mx.example.org:192.0.2.1:25 :198.51.100.7::54321")
    assert (doc["action"], doc["pid"], doc["client_ip"], doc["client_port"]) == ("accept", "4321", "198.51.100.7", "54321")
    doc = parse(p, path, f"{tai(int(NOW))} tcpserver: status: 3/40")
    assert (doc["connections"], doc["connections_max"]) == (3, 40)
    doc = parse(p, path, f"{tai(int(NOW))} rblsmtpd: 198.51.100.7 pid 4321: 451 Blocked - see https://example/")
    assert (doc["action"], doc["smtp_code"]) == ("rbl_reject", "451")
