#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetScan - authorized-use network scanner
----------------------------------------
Double-click it (or run with no arguments): a clean web page opens in your
browser with a big scan button - no terminal needed.

Also works as a command-line tool:
    python3 netscan.py 192.168.1.0/24
    python3 netscan.py auto                 # scan your own local /24 network
    python3 netscan.py 192.168.1.1 --ports 1-1024
    python3 netscan.py --app                # force the web app mode

Pure Python 3 standard library. No installation, no dependencies.
Works on Kali Linux, any Linux, macOS and Windows.

Scan ONLY networks you own or have written permission to test.
"""

import argparse
import concurrent.futures
import csv
import datetime
import errno
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import webbrowser

VERSION = "1.3.0"

LEGAL_BANNER = r"""
===============================================================
  NetScan v{version} - authorized-use network scanner
  ---------------------------------------------------------------
  Scan ONLY networks and devices you own or have WRITTEN
  permission to test. Scanning networks without permission is a
  crime in most countries (in Egypt: cybercrime law 175/2018).
===============================================================
""".format(version=VERSION)

# Ports used to decide whether a host is alive. A refused connection also
# proves the host is up, so a host with zero open services is the only miss.
DISCOVERY_PORTS = (80, 443, 22, 23, 21, 25, 53, 135, 139, 445, 3389, 8080, 8443, 62078)

# ~120 of the most security-relevant ports (the default "top" scan).
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 199, 389, 443,
    445, 465, 514, 515, 587, 636, 993, 995, 1080, 1194, 1352, 1433, 1434,
    1521, 1723, 1883, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2181, 2222,
    2375, 2376, 2483, 2484, 3000, 3128, 3268, 3306, 3389, 3690, 4000, 4040,
    4333, 4444, 4505, 4506, 4848, 5000, 5001, 5060, 5061, 5222, 5432, 5601,
    5672, 5900, 5901, 5938, 5984, 5985, 5986, 6000, 6001, 6379, 6667, 7001,
    7002, 7443, 8000, 8008, 8009, 8080, 8081, 8082, 8083, 8086, 8088, 8089,
    8090, 8091, 8161, 8181, 8443, 8888, 9000, 9001, 9009, 9042, 9090, 9091,
    9092, 9200, 9300, 9418, 9999, 10000, 11211, 15672, 27017, 27018, 27019,
    28015, 28017, 49152, 50000, 50070, 61613, 61616,
]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPCBind", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    514: "Syslog/RSH", 515: "LPD Printer", 587: "SMTP-Submission",
    636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS-Proxy",
    1194: "OpenVPN", 1433: "MSSQL", 1434: "MSSQL-Browser", 1521: "Oracle-DB",
    1723: "PPTP-VPN", 1883: "MQTT", 2049: "NFS", 2181: "ZooKeeper",
    2375: "Docker (unencrypted!)", 2376: "Docker-TLS", 3000: "Dev-HTTP/Grafana",
    3128: "Squid-Proxy", 3306: "MySQL", 3389: "RDP", 3690: "SVN",
    4444: "Metasploit-Default", 4505: "SaltStack", 4848: "GlassFish",
    5000: "Dev-HTTP/Flask", 5060: "SIP", 5432: "PostgreSQL", 5601: "Kibana",
    5672: "RabbitMQ", 5900: "VNC", 5901: "VNC-1", 5984: "CouchDB",
    5985: "WinRM-HTTP", 5986: "WinRM-HTTPS", 6379: "Redis", 6667: "IRC",
    7001: "WebLogic", 8000: "HTTP-Alt", 8009: "AJP13", 8080: "HTTP-Proxy/Alt",
    8081: "HTTP-Alt", 8086: "InfluxDB", 8089: "Splunk-Mgmt", 8161: "ActiveMQ",
    8443: "HTTPS-Alt", 8888: "Jupyter", 9000: "SonarQube/PHP-FPM",
    9042: "Cassandra", 9090: "Prometheus", 9092: "Kafka", 9200: "Elasticsearch",
    9418: "Git", 10000: "Webmin", 11211: "Memcached", 15672: "RabbitMQ-Mgmt",
    27017: "MongoDB", 27018: "MongoDB-Shard", 50070: "Hadoop-HDFS",
    62078: "iPhone-Sync",
}

# port -> (severity, why it matters)
RISK_NOTES = {
    21: ("high", "FTP sends credentials in clear text. Disable or replace with SFTP."),
    23: ("high", "Telnet is clear text including passwords. Replace with SSH immediately."),
    111: ("medium", "RPCBind can expose NFS shares and internal service details."),
    135: ("medium", "MSRPC should not be reachable outside the machine."),
    139: ("medium", "Legacy NetBIOS file sharing; disable if not needed."),
    161: ("medium", "SNMP often leaks full system inventory; use v3 with strong auth or disable."),
    445: ("high", "SMB exposed: the classic ransomware/worm entry point (WannaCry, EternalBlue). Patch and restrict."),
    514: ("medium", "RSH/Syslog service is unauthenticated legacy; disable."),
    1723: ("medium", "PPTP VPN uses broken encryption (MS-CHAPv2). Replace with OpenVPN/WireGuard."),
    2375: ("high", "Unencrypted Docker API = instant root on the host. Never expose it."),
    3128: ("medium", "Open proxy can be abused to relay traffic."),
    3306: ("high", "MySQL reachable from the network. Databases should listen on localhost or a private VLAN only."),
    3389: ("high", "RDP exposed: constant brute-force target. Restrict by firewall/VPN and enable NLA."),
    4444: ("medium", "4444 is Metasploit's default listener port. Check what is actually running here."),
    5432: ("high", "PostgreSQL reachable from the network. Databases should not be exposed."),
    5900: ("high", "VNC remote desktop; weak or no password is common. Restrict and use SSH tunneling."),
    5985: ("medium", "WinRM remote management reachable; restrict to admin hosts."),
    6379: ("high", "Redis has no authentication by default; exposed instances get taken over."),
    9200: ("high", "Elasticsearch exposed without auth leaks or loses data. Bind to localhost."),
    11211: ("high", "Memcached exposed: abused for data theft and DDoS amplification."),
    27017: ("high", "MongoDB reachable from the network; default installs have no auth."),
    4848: ("medium", "GlassFish admin console exposed."),
    7001: ("medium", "WebLogic admin: historic RCE targets. Restrict access."),
    8089: ("medium", "Splunk management port exposed."),
    10000: ("medium", "Webmin admin panel exposed; historic RCEs. Restrict."),
    15672: ("medium", "RabbitMQ management console exposed."),
    50070: ("medium", "Hadoop NameNode UI exposed."),
    8086: ("medium", "InfluxDB exposed; verify auth is enabled."),
    9042: ("medium", "Cassandra exposed; verify authentication."),
    9092: ("medium", "Kafka broker exposed; verify authentication."),
    110: ("medium", "POP3 sends credentials in clear text. Use POP3S or disable."),
    143: ("medium", "IMAP sends credentials in clear text. Use IMAPS or disable."),
    873: ("medium", "rsync daemon exposed; modules are often world-readable/writable. Check auth and ACLs."),
    1433: ("high", "MSSQL reachable from the network; databases should not be exposed. Also a constant brute-force target for 'sa'."),
    1434: ("low", "MSSQL Browser leaks instance names and ports to anyone who asks."),
    1521: ("high", "Oracle DB reachable from the network; databases should not be exposed."),
    1883: ("high", "MQTT broker exposed; anonymous brokers leak device telemetry and accept injected commands."),
    2049: ("high", "NFS export reachable; misconfigured exports give full read/write to your files. Restrict exports."),
    2181: ("high", "ZooKeeper exposed; unauthenticated access leaks cluster config and allows tampering."),
    3690: ("medium", "SVN exposed; source code servers should require auth and prefer SSH/HTTPS."),
    5060: ("medium", "SIP exposed: VoIP servers get scanned for toll fraud within hours. Restrict and use TLS."),
    5601: ("medium", "Kibana exposed; without auth it is a full window into your Elasticsearch data."),
    5984: ("high", "CouchDB exposed; default installs ('admin party') allow full control. Set admin credentials."),
    8009: ("medium", "AJP13 exposed: Ghostcat (CVE-2020-1938) file read/inclusion on many Tomcat versions. Restrict."),
    8888: ("medium", "Jupyter notebook server exposed; without a token it is remote code execution."),
    9418: ("medium", "git daemon exposed; anonymous git:// can expose private repositories."),
    2082: ("medium", "cPanel login page exposed to the network."),
    2086: ("medium", "WHM (cPanel admin) exposed; restrict to admin IPs."),
    2483: ("medium", "Oracle DB listener exposed."),
    2222: ("low", "SSH on a non-standard port; still verify strong auth and updated OpenSSH."),
    3000: ("low", "Dev server / Grafana. Confirm it is meant to be reachable and requires login."),
    5000: ("low", "Dev server (Flask/UPnP). Confirm it is meant to be reachable."),
    9090: ("medium", "Prometheus/Cockpit exposed; leaks full infrastructure metrics."),
    8161: ("medium", "ActiveMQ console exposed; default creds give RCE. Change them and restrict."),
    61616: ("medium", "ActiveMQ broker port exposed; CVE-2015-5254 class issues on old versions."),
    9999: ("medium", "Often a management console (JBoss/others). Verify auth."),
    4505: ("medium", "SaltStack master exposed; CVE-2020-11651 gave unauthenticated RCE. Patch and restrict."),
    4506: ("medium", "SaltStack master exposed; CVE-2020-11651 gave unauthenticated RCE. Patch and restrict."),
    5672: ("medium", "RabbitMQ AMQP exposed; verify guest account is disabled for remote access."),
    2376: ("low", "Docker TLS port; verify client certificates are actually required."),
    6667: ("low", "IRC server; unexpected on a home/business network."),
    1080: ("high", "Open SOCKS proxy can be abused to relay attacks and spam."),
}

HTTP_PORTS = {80, 8080, 8081, 8082, 8083, 8000, 8008, 8888, 3000, 5000, 5001, 10000, 50070, 5601, 8161, 9090}
TLS_PORTS = {443, 8443, 993, 995, 465, 636, 5986, 9443}

# UDP services worth probing, with protocol-correct payloads. UDP gives no
# handshake, so a protocol-correct answer is the only reliable "open" signal.
_UDP_DNS_VERSION = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                    b"\x07version\x04bind\x00\x00\x10\x00\x03")
_UDP_SNMP_PUBLIC = bytes.fromhex(
    "302602010104067075626c6963a0190204706f727473020100020100300b300906052b060102010500")
UDP_PROBES = {
    53: ("DNS", _UDP_DNS_VERSION),
    123: ("NTP", b"\x1b" + 47 * b"\0"),
    137: ("NetBIOS-NS", b"\x80\xf0\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00"
          b" CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"),
    161: ("SNMP", _UDP_SNMP_PUBLIC),
    1900: ("SSDP/UPnP", b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"),
    5353: ("mDNS", _UDP_DNS_VERSION),
    5060: ("SIP", b"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/UDP nm;branch=foo\r\n"
           b"From: <sip:nm@nm>;tag=root\r\nTo: <sip:nm2@nm2>\r\n"
           b"Call-ID: 50000\r\nCSeq: 42 OPTIONS\r\nContent-Length: 0\r\n\r\n"),
}
UDP_RISK_NOTES = {
    161: ("medium", "SNMP responded: check it is v3 with strong auth, not the default 'public' community."),
    1900: ("medium", "UPnP/SSDP answered: disable UPnP on routers unless you need it."),
    53: ("low", "DNS server answered; fine on a router, unexpected elsewhere."),
    137: ("low", "NetBIOS name service answered (normal on Windows machines)."),
}

# ---------------------------------------------------------------------------
# Deep analysis: active service verification, version parsing, CVE hints
# ---------------------------------------------------------------------------

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_WEIGHTS = {"info": 0, "low": 2, "medium": 6, "high": 15, "critical": 40}


def version_tuple(v):
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums[:4]) if nums else ()


def version_lt(v, ref):
    """Dotted-number compare: version_lt('2.4.49','2.4.51') -> True."""
    a, b = version_tuple(v), version_tuple(ref)
    if not a:
        return False
    n = max(len(a), len(b))
    a += (0,) * (n - len(a))
    b += (0,) * (n - len(b))
    return a < b


# banner text -> (product, version). First match wins.
SERVICE_SIGNATURES = [
    (r"SSH-[\d.]+-OpenSSH[_ ]([0-9][0-9p.]*)", "OpenSSH"),
    (r"SSH-[\d.]+-dropbear[_ ]([0-9.]+)", "Dropbear SSH"),
    (r"vsftpd ([\d.]+)", "vsftpd"),
    (r"ProFTPD ?([\d.]+)?", "ProFTPD"),
    (r"Exim ([\d.]+)", "Exim"),
    (r"Postfix", "Postfix"),
    (r"Apache/([\d.]+)", "Apache httpd"),
    (r"nginx/([\d.]+)", "nginx"),
    (r"Microsoft-IIS/([\d.]+)", "Microsoft IIS"),
    (r"MiniServ/([\d.]+)", "Webmin"),
    (r"lighttpd/([\d.]+)", "lighttpd"),
    (r"openresty/([\d.]+)", "OpenResty"),
    (r"PHP/([\d.]+)", "PHP"),
    (r"OpenSSL/([\d.a-z]+)", "OpenSSL"),
    (r"Samba", "Samba"),
    (r"SimpleHTTP/([\d.]+)", "Python SimpleHTTP"),
    (r"Werkzeug/([\d.]+)", "Werkzeug"),
    (r"Redis", "Redis"),
    (r"Elasticsearch", "Elasticsearch"),
]


def identify_service(*texts):
    blob = " | ".join(t for t in texts if t)
    for pattern, product in SERVICE_SIGNATURES:
        m = re.search(pattern, blob, re.IGNORECASE)
        if m:
            version = (m.group(1) or "") if m.groups() else ""
            return product, version.rstrip(".")
    return "", ""


# product -> [(affected(version)->bool, CVE id, severity, advice)]
CVE_HINTS = {
    "vsftpd": [
        (lambda v: v == "2.3.4", "CVE-2011-2523", "critical",
         "vsftpd 2.3.4 is the famous backdoored build (opens a root shell on :6200). Treat the machine as compromised; reinstall vsftpd from official sources."),
    ],
    "ProFTPD": [
        (lambda v: v and version_lt(v, "1.3.6"), "CVE-2015-3306", "high",
         "ProFTPD < 1.3.6 (mod_copy): unauthenticated SITE CPFR/CPTO file copy leading to RCE. Upgrade ProFTPD."),
    ],
    "OpenSSH": [
        (lambda v: version_lt(v, "7.4"), "CVE-2018-15473", "medium",
         "OpenSSH < 7.4: remote username enumeration (CVE-2018-15473) plus several fixed issues. Update the openssh-server package."),
    ],
    "Dropbear SSH": [
        (lambda v: version_lt(v, "2016.74"), "CVE-2016-3116", "high",
         "Old Dropbear: CVE-2016-3116 information leak and other fixed issues. Upgrade Dropbear."),
    ],
    "Apache httpd": [
        (lambda v: v in ("2.4.49", "2.4.50"), "CVE-2021-41773/42013", "critical",
         "Apache 2.4.49/2.4.50: path traversal and RCE, exploited in the wild. Upgrade Apache immediately."),
        (lambda v: version_lt(v, "2.2.0"), "multiple", "high",
         "Apache 1.x/2.0 is long out of support with public exploits. Migrate to a supported branch."),
    ],
    "nginx": [
        (lambda v: version_lt(v, "1.20.1"), "CVE-2021-23017", "high",
         "nginx < 1.20.1: DNS resolver off-by-one (CVE-2021-23017) when a resolver is configured. Upgrade nginx."),
    ],
    "Webmin": [
        (lambda v: v == "1.890", "CVE-2019-15107", "critical",
         "Webmin 1.890 was distributed with an RCE backdoor. Reinstall Webmin clean and rotate every credential on the machine."),
        (lambda v: version_lt(v, "1.930"), "CVE-2019-12840", "high",
         "Webmin < 1.930: RCE via the Package Updates module (CVE-2019-12840). Upgrade Webmin."),
    ],
    "Exim": [
        (lambda v: version_lt(v, "4.92"), "CVE-2019-10149", "critical",
         "Exim < 4.92: remote command execution as root ('Return of the WIZard'). Upgrade Exim immediately."),
    ],
    "PHP": [
        (lambda v: version_lt(v, "8.0"), "PHP EOL", "medium",
         "PHP < 8.0 is end-of-life and receives no security fixes. Plan an upgrade to a supported branch."),
    ],
    "Microsoft IIS": [
        (lambda v: version_lt(v, "7.0"), "CVE-2017-7269", "high",
         "IIS 6.x is out of support with public RCE exploits (WebDAV CVE-2017-7269). Migrate to a supported Windows/IIS."),
    ],
    "Elasticsearch": [
        (lambda v: version_lt(v, "2.0.0"), "CVE-2015-1427", "critical",
         "Elasticsearch < 2.0: Groovy scripting RCE (CVE-2015-1427). Upgrade and enable security features."),
    ],
    "Redis": [
        (lambda v: version_lt(v, "5.0.0"), "Redis EOL", "high",
         "Redis < 5 is end-of-life; exposed instances are hijacked for RCE via module load / SSH key write. Upgrade and require auth."),
    ],
    "OpenSSL": [
        (lambda v: v.startswith("1.0.1") and v <= "1.0.1f", "CVE-2014-0160", "high",
         "OpenSSL 1.0.1-1.0.1f: Heartbleed memory disclosure leaks private keys. Upgrade OpenSSL and reissue certificates."),
    ],
}


def match_cves(product, version):
    out = []
    for affected, cve, sev, note in CVE_HINTS.get(product, []):
        try:
            if affected(version):
                out.append({"id": cve, "severity": sev, "note": note})
        except Exception:
            continue
    return out


def _roundtrip(ip, port, payload, timeout, read=1024, first_read=False):
    """Connect, optionally read a greeting, send payload, return reply bytes."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        pre = b""
        if first_read:
            pre = s.recv(read)
        if payload is not None:
            s.sendall(payload)
            return pre + s.recv(read)
        return pre
    except (socket.timeout, OSError):
        return b""
    finally:
        s.close()


def _http_get_raw(ip, port, path, timeout):
    req = (b"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: NetScan/%s\r\n"
           b"Accept: */*\r\nConnection: close\r\n\r\n"
           % (path.encode(), ip.encode(), VERSION.encode()))
    return _roundtrip(ip, port, req, timeout, 8192)


def _split_http(data):
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = lines[0].decode("latin-1", "replace") if lines else ""
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    return status, headers, body


def _probe_redis(ip, port, timeout):
    data = _roundtrip(ip, port, b"PING\r\n", timeout)
    if data.startswith(b"+PONG"):
        info = _roundtrip(ip, port, b"INFO server\r\n", timeout, 8192)
        m = re.search(rb"redis_version:([^\r\n]+)", info)
        ver = m.group(1).decode() if m else ""
        return {"verified": True, "severity": "critical",
                "product": "Redis", "version": ver,
                "banner": "Redis %s answered PING with NO password" % ver,
                "note": "VERIFIED: unauthenticated Redis. Anyone can read/write all data, drop SSH keys on disk or load a module for RCE. Bind to localhost and set requirepass NOW."}
    if b"NOAUTH" in data or b"WRONGPASS" in data:
        return {"verified": True, "severity": "low",
                "note": "Redis requires authentication (good). Still keep it off untrusted networks."}
    return None


def _probe_memcached(ip, port, timeout):
    data = _roundtrip(ip, port, b"version\r\n", timeout)
    m = re.match(rb"VERSION ([\d.]+)", data)
    if m:
        ver = m.group(1).decode()
        return {"verified": True, "severity": "high", "product": "Memcached", "version": ver,
                "banner": "Memcached %s answered without authentication" % ver,
                "note": "VERIFIED: unauthenticated Memcached - anyone can read/write cached data (sessions, tokens) and it is abused for DDoS amplification. Bind to localhost and disable UDP."}
    return None


def _probe_elasticsearch(ip, port, timeout):
    data = _http_get_raw(ip, port, "/", timeout)
    _, _, body = _split_http(data)
    if b"for Search" not in body:
        return None
    ver, cluster = "", ""
    try:
        j = json.loads(body.decode("utf-8", "replace"))
        ver = j.get("version", {}).get("number", "")
        cluster = j.get("cluster_name", "")
    except ValueError:
        pass
    return {"verified": True, "severity": "critical", "product": "Elasticsearch", "version": ver,
            "banner": "Elasticsearch %s cluster '%s' answered with no login" % (ver, cluster),
            "note": "VERIFIED: unauthenticated Elasticsearch - every index is readable/writable/deletable by anyone. Enable security and bind to localhost."}


def _probe_couchdb(ip, port, timeout):
    data = _http_get_raw(ip, port, "/", timeout)
    _, _, body = _split_http(data)
    if b"couchdb" not in body.lower():
        return None
    ver = ""
    try:
        ver = json.loads(body.decode("utf-8", "replace")).get("version", "")
    except ValueError:
        pass
    return {"verified": True, "severity": "high", "product": "CouchDB", "version": ver,
            "banner": "CouchDB %s answered with no login" % ver,
            "note": "VERIFIED: CouchDB answers anonymously. Check /_all_dbs and set admin credentials (default 'admin party' = full control)."}


def _probe_docker(ip, port, timeout):
    data = _http_get_raw(ip, port, "/version", timeout)
    _, _, body = _split_http(data)
    try:
        j = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None
    if "ApiVersion" in j or ("Version" in j and "Os" in j):
        return {"verified": True, "severity": "critical", "product": "Docker", "version": str(j.get("Version", "")),
                "banner": "Docker API %s answered /version without TLS or auth" % j.get("Version", ""),
                "note": "VERIFIED: open Docker API = unauthenticated ROOT on this host (a privileged container owns the machine). Close 2375 or require TLS client certificates NOW."}
    return None


def _probe_zookeeper(ip, port, timeout):
    data = _roundtrip(ip, port, b"envi", timeout, 2048)
    if b"zookeeper.version" in data or b"hostName" in data:
        return {"verified": True, "severity": "high", "product": "ZooKeeper", "version": "",
                "banner": "ZooKeeper answered the 'envi' admin command",
                "note": "VERIFIED: unauthenticated ZooKeeper - four-letter commands leak the whole cluster config and state can be altered. Restrict to localhost and enable auth."}
    return None


def _probe_mqtt(ip, port, timeout):
    # MQTT 3.1.1 CONNECT, clean session, empty client id
    conn = b"\x10\x0c\x00\x04MQTT\x04\x02\x00\x3c\x00\x00"
    data = _roundtrip(ip, port, conn, timeout, 64)
    if len(data) >= 4 and data[0] == 0x20:
        if data[3] == 0:
            return {"verified": True, "severity": "high", "product": "MQTT broker", "version": "",
                    "banner": "MQTT broker accepted an ANONYMOUS connection",
                    "note": "VERIFIED: anonymous MQTT login - anyone can subscribe to device telemetry and publish commands. Require username/password and TLS."}
        return {"verified": True, "severity": "low",
                "note": "MQTT broker rejected anonymous login (requires auth - good)."}
    return None


def _probe_ftp(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        banner = s.recv(256).decode("latin-1", "replace").strip()
        s.sendall(b"USER anonymous\r\n")
        r1 = s.recv(256).decode("latin-1", "replace")
        s.sendall(b"PASS netscan@\r\n")
        r2 = s.recv(512).decode("latin-1", "replace")
        try:
            s.sendall(b"QUIT\r\n")
        except OSError:
            pass
        if r2.startswith("230"):
            return {"verified": True, "severity": "high", "banner": banner,
                    "note": "VERIFIED: anonymous FTP login succeeded (230). Anyone can read the shared files. Disable anonymous access."}
        if r1.startswith("331"):
            return {"verified": True, "severity": "low", "banner": banner,
                    "note": "FTP rejects anonymous login (good), but FTP still sends real credentials in clear text. Prefer SFTP."}
        return None
    except (socket.timeout, OSError):
        return None
    finally:
        s.close()


def _probe_mysql(ip, port, timeout):
    data = _roundtrip(ip, port, None, timeout, 256, first_read=True)
    if len(data) > 9 and data[4] == 0xFF:
        code = int.from_bytes(data[5:7], "little")
        msg = data[9:].split(b"\x00")[0].decode("latin-1", "replace")
        return {"verified": True, "severity": "medium",
                "banner": "MySQL error %d: %s" % (code, msg),
                "note": "MySQL answered (this host may be blocked). A database should never be reachable from untrusted networks."}
    if len(data) > 5 and data[4] in (0x0A, 0x09):
        m = re.match(rb".{5}([0-9][0-9A-Za-z.\-_]*)\x00", data, re.DOTALL)
        ver = m.group(1).decode("latin-1", "replace") if m else ""
        return {"verified": True, "severity": "high", "product": "MySQL/MariaDB", "version": ver,
                "banner": "MySQL handshake, server version " + (ver or "?"),
                "note": "VERIFIED: MySQL speaks to the network. Constant brute-force and exploit target - bind to localhost or a private VLAN."}
    return None


def _smb1_negotiate_packet():
    dialects = (b"\x02PC NETWORK PROGRAM 1.0\x00"
                b"\x02NT LANMAN 1.0\x00"
                b"\x02NT LM 0.12\x00")
    body = b"\x00" + len(dialects).to_bytes(2, "little") + dialects
    smb = (b"\xffSMB\x72"           # protocol + Negotiate command
           b"\x00\x00\x00\x00"      # status
           b"\x08"                  # flags
           b"\x01\x40"              # flags2: long names + NT status codes
           b"\x00\x00"              # PID high
           + b"\x00" * 8 +          # signature
           b"\x00\x00"              # reserved
           b"\xff\xff"              # TID (none)
           b"\x00\x00"              # PID
           b"\x00\x00"              # UID
           b"\x00\x00")             # MID
    pkt = smb + body
    return len(pkt).to_bytes(4, "big") + pkt


def _probe_smb1(ip, port, timeout):
    data = _roundtrip(ip, port, _smb1_negotiate_packet(), timeout, 512)
    if len(data) > 39 and data[4:8] == b"\xffSMB" and data[8] == 0x72:
        dialect = int.from_bytes(data[37:39], "little")
        if dialect != 0xFFFF:
            return {"verified": True, "severity": "critical", "product": "SMB", "version": "v1",
                    "banner": "Server accepted an SMBv1 negotiate (dialect %d)" % dialect,
                    "note": "VERIFIED: SMBv1 is ENABLED - the protocol behind WannaCry/NotPetya (EternalBlue, MS17-010). Disable it: Set-SmbServerConfiguration -EnableSMB1Protocol $false (or 'server min protocol = SMB2' in smb.conf)."}
        return {"verified": True, "severity": "info",
                "note": "SMBv1 refused - only SMB2/3 enabled (good)."}
    return None


def _probe_influxdb(ip, port, timeout):
    data = _http_get_raw(ip, port, "/ping", timeout)
    status, headers, _ = _split_http(data)
    ver = headers.get("x-influxdb-version", "")
    if " 204" in status or ver:
        return {"verified": True, "severity": "medium", "product": "InfluxDB", "version": ver,
                "banner": "InfluxDB %s answered /ping" % ver,
                "note": "InfluxDB is reachable - verify authentication is enabled, otherwise anyone gets full query access."}
    return None


def _probe_http(ip, port, timeout):
    """Richer HTTP identification: server, framework, title, auth, disclosure."""
    data = _http_get_raw(ip, port, "/", timeout)
    status, headers, body = _split_http(data)
    if not status.startswith("HTTP/"):
        return None
    bits = [status.strip()]
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if server:
        bits.append("[" + server + "]")
    if powered:
        bits.append("X-Powered-By: " + powered)
    m = re.search(rb"<title[^>]*>([^<]{1,80})</title>", body, re.IGNORECASE)
    if m:
        title = m.group(1).decode("utf-8", "replace").strip()
        if title:
            bits.append("title: " + title)
    notes = []
    sev = "info"
    if powered:
        notes.append("X-Powered-By discloses the backend (" + powered + ") - remove this header.")
        sev = "low"
    if headers.get("www-authenticate"):
        notes.append("Requires HTTP authentication (good).")
    for hdr, hname in (("x-jenkins", "Jenkins"), ("x-drupal-cache", "Drupal"),
                       ("x-generator", "generator"), ("x-aspnet-version", "ASP.NET")):
        if hdr in headers:
            bits.append(hname + " (" + headers[hdr] + ")")
    return {"verified": True, "severity": sev,
            "banner": " ".join(bits)[:200],
            "note": " ".join(notes)}


def deep_probe(ip, port, timeout):
    """Actively verify what an open service really is and whether it is
    misconfigured. Returns a dict with verified/severity/note/banner/product/
    version, or None when the port has no dedicated probe."""
    try:
        if port == 6379:
            return _probe_redis(ip, port, timeout)
        if port == 11211:
            return _probe_memcached(ip, port, timeout)
        if port == 9200:
            return _probe_elasticsearch(ip, port, timeout)
        if port == 5984:
            return _probe_couchdb(ip, port, timeout)
        if port == 2375:
            return _probe_docker(ip, port, timeout)
        if port == 2181:
            return _probe_zookeeper(ip, port, timeout)
        if port == 1883:
            return _probe_mqtt(ip, port, timeout)
        if port == 21:
            return _probe_ftp(ip, port, timeout)
        if port == 3306:
            return _probe_mysql(ip, port, timeout)
        if port == 445:
            return _probe_smb1(ip, port, timeout)
        if port == 8086:
            return _probe_influxdb(ip, port, timeout)
        if port in HTTP_PORTS:
            return _probe_http(ip, port, timeout)
    except (socket.timeout, OSError, ValueError):
        pass
    return None


def host_risk(findings):
    score = min(100, sum(SEV_WEIGHTS[f["severity"]] for f in findings))
    if score >= 60:
        label = "critical"
    elif score >= 35:
        label = "high"
    elif score >= 15:
        label = "moderate"
    elif score > 0:
        label = "low"
    else:
        label = "clean"
    return score, label


def build_remediation(hosts):
    """Prioritized fix list across the whole scan, worst first."""
    items = []
    for h in hosts:
        for f in h["open_ports"]:
            for c in f.get("cves", []):
                items.append({"severity": c["severity"], "host": h["ip"],
                              "port": f["port"], "action": c["id"] + ": " + c["note"]})
            if f["severity"] in ("critical", "high", "medium") and f["note"]:
                items.append({"severity": f["severity"], "host": h["ip"],
                              "port": f["port"], "action": f["note"]})
    seen = set()
    uniq = []
    for it in sorted(items, key=lambda i: (-SEV_RANK[i["severity"]], i["host"], i["port"])):
        key = (it["host"], it["port"], it["action"][:60])
        if key not in seen:
            seen.add(key)
            uniq.append(it)
    return uniq[:15]


# Common network-gear and device vendors by MAC (OUI) prefix. Not exhaustive;
# enough to recognize what is on a typical home network.
OUI_VENDORS = {
    "00:0c:29": "VMware", "00:50:56": "VMware", "00:1c:42": "Parallels",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "00:1e:c2": "Apple", "3c:22:fb": "Apple", "a4:83:e7": "Apple", "f0:18:98": "Apple",
    "8c:85:90": "Apple", "a8:bb:cf": "Apple", "d4:90:9c": "Apple",
    "00:1a:11": "Google", "f4:f5:d8": "Google", "94:eb:2c": "Google",
    "ac:84:c6": "TP-Link", "50:c7:bf": "TP-Link", "14:cf:92": "TP-Link",
    "1c:61:b4": "TP-Link", "60:32:b1": "TP-Link",
    "00:17:88": "Philips", "84:38:35": "D-Link", "28:10:7b": "D-Link",
    "c8:d3:ff": "Netgear", "a0:40:a0": "Netgear", "20:e5:2a": "Netgear",
    "00:23:eb": "Cisco", "00:1b:0d": "Cisco", "58:ac:78": "Cisco",
    "4c:5e:0c": "MikroTik", "d4:ca:6d": "MikroTik", "74:4d:28": "MikroTik",
    "dc:9f:db": "Ubiquiti", "78:8a:20": "Ubiquiti", "f0:9f:c2": "Ubiquiti",
    "00:1c:10": "Samsung", "8c:f5:a3": "Samsung", "ec:9b:f3": "Samsung",
    "3c:5a:b4": "Huawei", "00:1e:10": "Huawei", "ac:e2:15": "Huawei",
    "64:16:f0": "Xiaomi", "28:6c:07": "Xiaomi", "f8:a4:5f": "Xiaomi",
    "8c:53:c3": "Oppo", "a4:22:49": "Oppo", "c8:3a:35": "Tenda",
    "00:1e:42": "Dell", "00:21:70": "Dell", "d0:67:e5": "Dell",
    "00:21:5a": "HP", "3c:d9:2b": "HP", "b4:b5:2f": "HP",
    "00:15:5d": "Microsoft", "7c:1e:52": "Microsoft",
    "28:18:78": "Intel", "00:13:e8": "Intel", "a4:c4:94": "Intel",
    "00:26:c6": "Lenovo", "e8:2a:ea": "Lenovo",
    "18:c0:86": "Sony", "00:1d:ba": "Sony", "fc:f1:52": "LG",
    "00:12:fb": "Hikvision", "c0:56:e3": "Hikvision", "44:19:b6": "Dahua",
    "24:5e:be": "QNAP", "00:11:32": "Synology",
    "30:85:a9": "Espressif (IoT/ESP32)", "24:6f:28": "Espressif (IoT/ESP32)",
    "48:3f:da": "Amazon", "74:75:48": "Amazon",
    "c0:ee:fb": "OnePlus", "e0:1f:88": "ZTE",
}


def arp_table():
    """IP -> MAC from the OS ARP cache (populated by our own probes)."""
    entries = {}
    if os.name == "nt":
        try:
            import subprocess
            out = subprocess.check_output(["arp", "-a"], text=True, errors="replace",
                                          timeout=15, creationflags=0x08000000)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].count(".") == 3:
                    mac = parts[1].replace("-", ":").lower()
                    if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac):
                        if mac != "ff:ff:ff:ff:ff:ff":
                            entries[parts[0]] = mac
        except Exception:
            pass
    else:
        try:
            with open("/proc/net/arp", encoding="ascii", errors="replace") as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                        entries[parts[0]] = parts[3].lower()
        except OSError:
            pass
    return entries


def mac_vendor(mac):
    if not mac:
        return ""
    return OUI_VENDORS.get(mac[:8].lower(), "")


def udp_probe(ip, port, payload, timeout):
    """Send a protocol-correct UDP probe; a reply means the service is up."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(payload, (ip, port))
        data, _ = s.recvfrom(512)
        return bool(data)
    except (socket.timeout, ConnectionResetError, OSError):
        return False
    finally:
        s.close()


class Colors:
    OK = "\033[92m"
    WARN = "\033[93m"
    BAD = "\033[91m"
    DIM = "\033[2m"
    BOLD = "\033[1m"
    END = "\033[0m"
    enabled = True

    @classmethod
    def wrap(cls, code, text):
        if not cls.enabled:
            return str(text)
        return code + str(text) + cls.END


def service_name(port):
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def parse_ports(spec):
    spec = (spec or "top").strip().lower()
    if spec in ("top", "top100"):
        return list(TOP_PORTS)
    if spec.startswith("top") and spec[3:].isdigit():
        return list(TOP_PORTS)[: int(spec[3:])]
    if spec == "full":
        return list(range(1, 65536))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            start, end = int(a), int(b)
            if not (1 <= start <= end <= 65535):
                raise ValueError("bad port range: " + part)
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError("bad port: " + part)
            ports.add(p)
    return sorted(ports)


def resolve_targets(target):
    """Return (list of host strings, human-readable label)."""
    target = (target or "").strip()
    if target == "auto":
        local_ip = detect_local_ip()
        net = ipaddress.ip_network(local_ip + "/24", strict=False)
        return [str(ip) for ip in net.hosts()], "auto (your local network " + str(net) + ")"
    try:
        net = ipaddress.ip_network(target, strict=False)
        if net.num_addresses > 4096:
            raise ValueError("network too large (max 4096 addresses); narrow the CIDR")
        hosts = [str(ip) for ip in (net.hosts() if net.num_addresses > 1 else [net.network_address])]
        return hosts, target
    except ValueError as e:
        if "too large" in str(e):
            raise
    if "-" in target and target.replace("-", "").replace(".", "").isdigit():
        base, rng = target.rsplit(".", 1)
        a, b = rng.split("-", 1)
        return ["%s.%d" % (base, i) for i in range(int(a), int(b) + 1)], target
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError("cannot resolve target: " + target)
    return [ip], target + " (" + ip + ")"


def detect_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return socket.gethostbyname(socket.gethostname())
    finally:
        s.close()


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def probe_host(ip, timeout):
    """A host is alive if any discovery port connects OR refuses."""
    for port in DISCOVERY_PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect_ex((ip, port))
            return True
        except socket.timeout:
            pass
        except OSError as e:
            if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN):
                return False
            return True  # refused / reset: something answered, host is up
        finally:
            s.close()
    return False


def scan_port(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    ttl = None
    try:
        if s.connect_ex((ip, port)) == 0:
            try:
                ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
            except OSError:
                pass
            return port, True, ttl
        return port, False, None
    except (socket.timeout, OSError):
        return port, False, None
    finally:
        s.close()


def grab_banner(ip, port, timeout):
    """Best-effort service banner / HTTP status grab.

    Some services (SSH, FTP, SMTP) speak first; others (HTTP) wait for a
    request. Try passive first, then send an HTTP probe if we got nothing.
    """
    def _recv_after(probe):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((ip, port))
            if probe:
                s.sendall(probe)
            return s.recv(256)
        except (socket.timeout, OSError):
            return b""
        finally:
            s.close()

    http_probe = b"HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: NetScan/%s\r\n\r\n" % (
        ip.encode(), VERSION.encode())
    if port in HTTP_PORTS:
        data = _recv_after(http_probe)
    else:
        data = _recv_after(b"") or _recv_after(http_probe)
    if not data:
        return ""
    if data.startswith(b"HTTP/"):
        first = data.split(b"\r\n", 1)[0].decode("latin-1", "replace").strip()
        server = ""
        for line in data.split(b"\r\n")[1:]:
            if line.lower().startswith(b"server:"):
                server = line.split(b":", 1)[1].decode("latin-1", "replace").strip()
        return (first + ("  [" + server + "]" if server else ""))[:120]
    try:
        return data.decode("utf-8", "replace").strip().splitlines()[0][:120]
    except (IndexError, UnicodeDecodeError):
        return repr(data[:60])


def tls_info(ip, port, timeout):
    """Return (note, severity) about the TLS certificate, or None."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=ip) as tls:
                cert = tls.getpeercert()
                cipher = tls.cipher()
                bits = cipher[2] if cipher and len(cipher) > 2 else None
                not_after = cert.get("notAfter", "")
                exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days = (exp - datetime.datetime.utcnow()).days
                if days < 0:
                    return ("TLS certificate EXPIRED %d days ago." % abs(days), "high")
                if days < 30:
                    return ("TLS certificate expires in %d days." % days, "medium")
                note = "TLS OK: certificate valid for %d more days" % days
                if bits and bits < 128:
                    return ("Weak TLS cipher (%d-bit)." % bits, "high")
                return (note + ".", "info")
    except ssl.SSLCertVerificationError:
        return ("TLS certificate is self-signed or not trusted.", "medium")
    except (ssl.SSLError, socket.timeout, OSError):
        return None


def guess_os(ttl, open_ports=()):
    """OS guess from TTL plus the combination of open ports, with confidence."""
    p = set(open_ports)
    votes = {}

    def vote(name, w):
        votes[name] = votes.get(name, 0) + w

    if p & {135, 139, 445}:
        vote("Windows", 3)
    if p & {3389, 5985, 5986}:
        vote("Windows", 2)
    if 62078 in p:
        vote("iOS (iPhone/iPad)", 3)
    if 22 in p:
        vote("Linux/Unix", 2)
    if p & {111, 2049}:
        vote("Linux/Unix", 1)
    if p & {9100, 515, 631}:
        vote("Printer/embedded", 2)
    if ttl is not None:
        if ttl <= 64:
            vote("Linux/Unix", 1)
        elif ttl <= 128:
            vote("Windows", 1)
        else:
            vote("Network device", 1)
    if not votes:
        return ""
    winner, weight = max(votes.items(), key=lambda kv: kv[1])
    conf = "likely" if weight >= 3 else "possibly"
    if ttl is not None:
        return "%s %s (TTL %d)" % (conf, winner, ttl)
    return "%s %s" % (conf, winner)


def analyze_host(ip, ports, timeout, threads, no_banner, udp=True, progress_cb=None):
    """Full scan of one host. Returns a result dict."""
    open_ports = []
    done = 0
    total = len(ports)
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(scan_port, ip, p, timeout) for p in ports]
        for fut in concurrent.futures.as_completed(futures):
            port, is_open, ttl = fut.result()
            if is_open:
                open_ports.append((port, ttl))
            done += 1
            if progress_cb and (done % 10 == 0 or done == total):
                progress_cb("ports", done, total, ip)
    open_ports.sort()

    findings = []
    host_ttl = None
    for port, ttl in open_ports:
        if host_ttl is None and ttl:
            host_ttl = ttl
        entry = {
            "proto": "tcp",
            "port": port,
            "service": service_name(port),
            "banner": "",
            "severity": "info",
            "note": "",
            "product": "",
            "cves": [],
            "verified": False,
        }
        probe = None
        if not no_banner:
            if port in TLS_PORTS:
                tls = tls_info(ip, port, timeout + 1)
                if tls:
                    entry["banner"] = tls[0]
                    if tls[1] != "info":
                        entry["severity"] = tls[1]
            probe = deep_probe(ip, port, timeout + 1)
            if probe:
                entry["verified"] = True
                if probe.get("banner"):
                    entry["banner"] = probe["banner"]
                if probe.get("note"):
                    entry["note"] = probe["note"]
                if SEV_RANK[probe["severity"]] > SEV_RANK[entry["severity"]]:
                    entry["severity"] = probe["severity"]
                if probe.get("product"):
                    entry["product"] = probe["product"] + (
                        "/" + probe["version"] if probe.get("version") else "")
            if not entry["banner"]:
                entry["banner"] = grab_banner(ip, port, timeout + 1)
        risk = RISK_NOTES.get(port)
        if risk:
            if SEV_RANK[risk[0]] > SEV_RANK[entry["severity"]]:
                entry["severity"] = risk[0]
            if not (probe and probe.get("note")):
                entry["note"] = (entry["note"] + " " + risk[1]).strip()
        # version identification + CVE hints from everything we learned
        if not entry["product"]:
            product, version = identify_service(entry["banner"], entry["service"])
            if product:
                entry["product"] = product + ("/" + version if version else "")
        if entry["product"]:
            prod, _, ver = entry["product"].partition("/")
            entry["cves"] = match_cves(prod, ver)
            for c in entry["cves"]:
                if SEV_RANK[c["severity"]] > SEV_RANK[entry["severity"]]:
                    entry["severity"] = c["severity"]
        findings.append(entry)

    # UDP: probe the classic UDP services with protocol-correct payloads
    if udp:
        for port, (name, payload) in UDP_PROBES.items():
            if udp_probe(ip, port, payload, timeout):
                sev, note = UDP_RISK_NOTES.get(port, ("info", ""))
                findings.append({
                    "proto": "udp",
                    "port": port,
                    "service": name,
                    "banner": "responded to " + name + " probe",
                    "severity": sev,
                    "note": note,
                    "product": "",
                    "cves": [],
                    "verified": True,
                })

    last_octet = ip.rsplit(".", 1)[-1]
    is_loopback = ip.startswith("127.") or ip == "::1"
    is_gateway = last_octet in ("1", "254") and not is_loopback
    if is_gateway:
        for f in findings:
            if f["port"] in (80, 443, 8080) and not f["note"]:
                f["severity"] = "low"
                f["note"] = "Router admin page: make sure the default password was changed."
    findings.sort(key=lambda f: (f["proto"], f["port"]))
    risk_score, risk_label = host_risk(findings)

    return {
        "ip": ip,
        "hostname": reverse_dns(ip),
        "os_guess": guess_os(host_ttl, [f["port"] for f in findings if f["proto"] == "tcp"]),
        "mac": "",
        "vendor": "",
        "open_ports": findings,
        "is_gateway_guess": is_gateway,
        "risk_score": risk_score,
        "risk_label": risk_label,
    }


def run_scan(target, ports_spec, timeout=1.0, threads=200, no_banner=False,
             udp=True, progress_cb=None):
    """Whole scan, engine for both CLI and app. Returns the report dict."""
    ports = parse_ports(ports_spec)
    hosts, target_label = resolve_targets(target)
    started_dt = datetime.datetime.now()
    started = time.time()

    def cb(phase, current, total, detail=""):
        if progress_cb:
            progress_cb(phase, current, total, detail)

    # 1) host discovery
    if len(hosts) == 1:
        alive = hosts  # single explicit target: scan it regardless
    else:
        cb("discovery", 0, len(hosts))
        done_hosts = [0]
        lock = threading.Lock()

        def probe(ip):
            up = probe_host(ip, timeout)
            with lock:
                done_hosts[0] += 1
                cb("discovery", done_hosts[0], len(hosts))
            return ip, up

        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
            results = list(pool.map(probe, hosts))
        alive = [ip for ip, up in results if up]

    # 2) per-host port scan + analysis
    host_results = []
    for i, ip in enumerate(alive, 1):
        cb("host", i, len(alive), ip)
        res = analyze_host(ip, ports, timeout, threads, no_banner, udp=udp, progress_cb=cb)
        host_results.append(res)
        cb("host_done", i, len(alive), res)

    # 3) attach MAC addresses + vendors from the ARP cache (local networks)
    macs = arp_table()
    for h in host_results:
        mac = macs.get(h["ip"], "")
        if mac:
            h["mac"] = mac
            h["vendor"] = mac_vendor(mac)

    return {
        "tool": "NetScan " + VERSION,
        "target_label": target_label,
        "started": started_dt.strftime("%Y-%m-%d %H:%M:%S"),
        "duration": round(time.time() - started, 1),
        "ports": ports,
        "hosts": host_results,
        "remediation": build_remediation(host_results),
    }


def severity_counts(hosts):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for h in hosts:
        for f in h["open_ports"]:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def render_csv(report):
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "hostname", "mac", "vendor", "proto", "port", "service",
                "product", "severity", "cves", "verified", "banner", "note"])
    for h in report["hosts"]:
        if not h["open_ports"]:
            w.writerow([h["ip"], h["hostname"], h.get("mac", ""), h.get("vendor", ""),
                        "", "", "", "", "", "", "", "", "no open ports in range"])
        for f in h["open_ports"]:
            w.writerow([h["ip"], h["hostname"], h.get("mac", ""), h.get("vendor", ""),
                        f["proto"], f["port"], f["service"], f.get("product", ""),
                        f["severity"], "; ".join(c["id"] for c in f.get("cves", [])),
                        "yes" if f.get("verified") else "",
                        f["banner"], f["note"]])
    return buf.getvalue()


def render_html_report(report):
    sev_colors = {"critical": "#7f1d1d", "high": "#d93025", "medium": "#e37400", "low": "#1a73e8", "info": "#5f6368"}
    counts = severity_counts(report["hosts"])
    rows = []
    for h in report["hosts"]:
        label = html.escape(h["ip"])
        if h["hostname"]:
            label += ' <span style="color:#5f6368">(%s)</span>' % html.escape(h["hostname"])
        chips = ""
        risk_label = h.get("risk_label", "")
        if risk_label and risk_label != "clean":
            rcolor = {"critical": "#7f1d1d", "high": "#d93025", "moderate": "#e37400", "low": "#1a73e8"}.get(risk_label, "#5f6368")
            chips += ('<span class="chip" style="background:#fce8e6;color:%s">risk %d/100 (%s)</span>'
                      % (rcolor, h.get("risk_score", 0), risk_label))
        if h["os_guess"]:
            chips += '<span class="chip os">%s</span>' % html.escape(h["os_guess"])
        if h.get("vendor") or h.get("mac"):
            dev = h.get("vendor") or ""
            if h.get("mac"):
                dev = (dev + " " if dev else "") + "(" + h["mac"] + ")"
            chips += '<span class="chip os" style="background:#e6f4ea;color:#137333">%s</span>' % html.escape(dev)
        if h["is_gateway_guess"]:
            chips += '<span class="chip gw">router/gateway?</span>'
        body = ""
        if h["open_ports"]:
            body = ('<table><tr><th>Proto</th><th>Port</th><th>Service</th><th>Product</th><th>Details / banner</th>'
                    "<th>Severity</th><th>Security note</th></tr>")
            for f in h["open_ports"]:
                color = sev_colors[f["severity"]]
                details = html.escape(f["banner"]) or '<span style="color:#9aa0a6">-</span>'
                for c in f.get("cves", []):
                    details += ('<br><span class="cve" title="%s">&#9888; %s</span> <span style="color:#5f6368;font-size:12px">%s</span>'
                                % (html.escape(c["note"]), html.escape(c["id"]), html.escape(c["note"])))
                sev_html = '<span style="color:%s;font-weight:600">%s</span>' % (color, f["severity"].upper())
                if f.get("verified"):
                    sev_html += '<br><span class="vrf">&#10003; verified</span>'
                body += ("<tr><td>%s</td><td><b>%d</b></td><td>%s</td><td>%s</td><td>%s</td>"
                         "<td>%s</td><td>%s</td></tr>"
                         % (f["proto"].upper(), f["port"], html.escape(f["service"]),
                            html.escape(f.get("product", "")) or '<span style="color:#9aa0a6">-</span>',
                            details, sev_html, html.escape(f["note"])))
            body += "</table>"
        else:
            body = '<p style="color:#5f6368">No open ports found in the scanned range.</p>'
        rows.append('<div class="host"><h2>%s %s</h2>%s</div>' % (label, chips, body))

    remediation = report.get("remediation", [])
    rem_html = ""
    if remediation:
        lis = "".join(
            '<li><span style="color:%s;font-weight:700">[%s]</span> <b>%s:%s</b> - %s</li>'
            % (sev_colors[it["severity"]], it["severity"].upper(),
               html.escape(it["host"]), it["port"], html.escape(it["action"]))
            for it in remediation)
        rem_html = ('<div class="rem"><h2>&#9888; Top priority actions</h2><ol>%s</ol></div>' % lis)

    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetScan report - {target}</title>
<style>
  :root {{ color-scheme: light; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font-family: "Segoe UI", Roboto, Arial, sans-serif;
         background:#f6f8fa; color:#202124; }}
  header {{ background:#fff; border-bottom:1px solid #e0e3e7; padding:24px 20px; }}
  header h1 {{ margin:0 0 4px; font-size:22px; color:#0b57d0; }}
  header p {{ margin:2px 0; color:#5f6368; font-size:13px; }}
  .cards {{ display:flex; flex-wrap:wrap; gap:12px; padding:20px; }}
  .card {{ background:#fff; border:1px solid #e0e3e7; border-radius:12px;
          padding:14px 20px; min-width:130px; flex:1; }}
  .card .num {{ font-size:28px; font-weight:700; }}
  .card .lbl {{ font-size:12px; color:#5f6368; text-transform:uppercase; letter-spacing:.5px; }}
  main {{ padding:0 20px 40px; }}
  .host {{ background:#fff; border:1px solid #e0e3e7; border-radius:12px;
          padding:16px 20px; margin-bottom:16px; }}
  .host h2 {{ margin:0 0 10px; font-size:17px; }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #eef0f2; }}
  th {{ color:#5f6368; font-size:12px; text-transform:uppercase; letter-spacing:.4px; }}
  .chip {{ display:inline-block; font-size:11px; padding:2px 10px; border-radius:999px;
          margin-left:8px; vertical-align:middle; }}
  .chip.os {{ background:#e8f0fe; color:#0b57d0; }}
  .chip.gw {{ background:#fef7e0; color:#b06000; }}
  footer {{ padding:16px 20px; color:#9aa0a6; font-size:12px; text-align:center; }}
  .legal {{ background:#fef7e0; border:1px solid #f9e3a1; color:#795100; border-radius:12px;
           padding:12px 16px; margin:0 20px 20px; font-size:13px; }}
  .rem {{ background:#fff; border:1px solid #f3c2c0; border-radius:12px; padding:16px 20px;
         margin:0 20px 20px; }}
  .rem h2 {{ margin:0 0 10px; font-size:16px; color:#7f1d1d; }}
  .rem ol {{ margin:0; padding-left:22px; font-size:14px; line-height:1.9; }}
  .cve {{ display:inline-block; background:#fce8e6; color:#a50e0e; font-size:11px; font-weight:700;
         padding:1px 8px; border-radius:99px; margin-top:3px; }}
  .vrf {{ display:inline-block; color:#137333; font-size:11px; font-weight:600; }}
</style></head><body>
<header>
  <h1>NetScan report</h1>
  <p>Target: <b>{target}</b> &middot; Ports per host: <b>{nports}</b> &middot;
     Started: {started} &middot; Duration: {duration:.1f}s</p>
</header>
<div class="cards">
  <div class="card"><div class="num" style="color:#0b57d0">{hosts_up}</div><div class="lbl">Hosts up</div></div>
  <div class="card"><div class="num">{open_ports}</div><div class="lbl">Open ports</div></div>
  <div class="card"><div class="num" style="color:#7f1d1d">{critical}</div><div class="lbl">Critical</div></div>
  <div class="card"><div class="num" style="color:#d93025">{high}</div><div class="lbl">High</div></div>
  <div class="card"><div class="num" style="color:#e37400">{medium}</div><div class="lbl">Medium</div></div>
</div>
{remediation_html}
<div class="legal">Authorized-use report. Generated for networks the operator owns
or has written permission to test.</div>
<main>
{hosts_html}
</main>
<footer>NetScan v{version} &middot; Mina's cybersecurity portfolio &middot; {started}</footer>
</body></html>""".format(
        target=html.escape(report["target_label"]),
        nports=len(report["ports"]),
        started=html.escape(report["started"]),
        duration=report["duration"],
        hosts_up=len(report["hosts"]),
        open_ports=sum(len(h["open_ports"]) for h in report["hosts"]),
        critical=counts["critical"], high=counts["high"], medium=counts["medium"],
        remediation_html=rem_html,
        hosts_html="\n".join(rows) if rows else "<p>No live hosts found.</p>",
        version=VERSION,
    )


def print_host_result(h):
    name = h["ip"] + ("  (%s)" % h["hostname"] if h["hostname"] else "")
    print(Colors.wrap(Colors.BOLD, "\n== " + name + " =="))
    extras = []
    if h.get("risk_label") and h["risk_label"] != "clean":
        extras.append("risk %d/100 (%s)" % (h.get("risk_score", 0), h["risk_label"]))
    if h["os_guess"]:
        extras.append(h["os_guess"])
    if h.get("vendor") or h.get("mac"):
        dev = h.get("vendor") or "unknown vendor"
        if h.get("mac"):
            dev += " [" + h["mac"] + "]"
        extras.append(dev)
    if h["is_gateway_guess"]:
        extras.append("looks like the router/gateway")
    if extras:
        print("   " + Colors.wrap(Colors.DIM, " | ".join(extras)))
    if not h["open_ports"]:
        print("   no open ports in range")
        return
    for f in h["open_ports"]:
        sev = f["severity"]
        mark = {"critical": Colors.wrap(Colors.BAD + Colors.BOLD, "[CRIT]"),
                "high": Colors.wrap(Colors.BAD, "[HIGH]"),
                "medium": Colors.wrap(Colors.WARN, "[MED ]"),
                "low": Colors.wrap(Colors.OK, "[LOW ]"),
                "info": Colors.wrap(Colors.DIM, "[info]")}[sev]
        line = "   %-4s %-6d %-22s %s" % (f["proto"], f["port"], f["service"], mark)
        if f["banner"]:
            line += "  " + Colors.wrap(Colors.DIM, f["banner"])
        print(line)
        if f.get("product"):
            print(Colors.wrap(Colors.DIM, "         -> identified: " + f["product"]))
        for c in f.get("cves", []):
            print(Colors.wrap(Colors.BAD, "         -> " + c["id"] + ": ") + c["note"])
        if f["note"]:
            print(Colors.wrap(Colors.DIM, "         -> " + f["note"]))


# ---------------------------------------------------------------------------
# Web app mode
# ---------------------------------------------------------------------------

APP_PAGE = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetScan - ماسح الشبكات</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin:0; font-family:"Segoe UI", Tahoma, Roboto, Arial, sans-serif;
         background:#f6f8fa; color:#202124; min-height:100vh; }
  .wrap { max-width:860px; margin:0 auto; padding:20px 16px 60px; }
  .topbar { display:flex; align-items:center; justify-content:space-between; margin-bottom:18px; }
  .brand { display:flex; align-items:center; gap:10px; }
  .logo { width:40px; height:40px; border-radius:12px; background:#0b57d0; color:#fff;
          display:flex; align-items:center; justify-content:center; font-weight:800; font-size:15px; }
  h1 { font-size:20px; margin:0; color:#0b57d0; }
  .sub { color:#5f6368; font-size:13px; margin-top:2px; }
  .lang { border:1px solid #dadce0; background:#fff; color:#0b57d0; border-radius:999px;
          padding:7px 16px; font-size:13px; cursor:pointer; font-family:inherit; }
  .card { background:#fff; border:1px solid #e0e3e7; border-radius:16px; padding:20px; margin-bottom:16px; }
  .legal { background:#fef7e0; border:1px solid #f9e3a1; border-radius:12px; padding:12px 14px;
           font-size:13px; color:#795100; margin-bottom:14px; line-height:1.7; }
  .legal label { display:flex; gap:8px; align-items:flex-start; cursor:pointer; font-weight:600; }
  .legal input { margin-top:3px; width:16px; height:16px; accent-color:#0b57d0; }
  label.f { display:block; font-size:13px; font-weight:600; color:#3c4043; margin:12px 0 6px; }
  input[type=text], select { width:100%; padding:11px 14px; border:1px solid #dadce0; border-radius:10px;
          font-size:15px; font-family:inherit; background:#fff; color:#202124; }
  input[type=text]:focus, select:focus { outline:2px solid #a8c7fa; border-color:#0b57d0; }
  .hint { font-size:12px; color:#80868b; margin-top:5px; }
  .scanbtn { width:100%; margin-top:18px; padding:14px; font-size:17px; font-weight:700; border:0;
             border-radius:12px; background:#0b57d0; color:#fff; cursor:pointer; font-family:inherit; }
  .scanbtn:disabled { background:#b3c7e8; cursor:not-allowed; }
  .progress-wrap { display:none; }
  .bar { height:8px; background:#e8eaed; border-radius:99px; overflow:hidden; margin-top:10px; }
  .bar > div { height:100%; width:0%; background:#0b57d0; border-radius:99px; transition:width .3s; }
  .status { font-size:14px; color:#3c4043; margin-top:12px; display:flex; align-items:center; gap:10px; }
  .spinner { width:18px; height:18px; border:3px solid #d2e3fc; border-top-color:#0b57d0;
             border-radius:50%; animation:spin 1s linear infinite; flex:none; }
  @keyframes spin { to { transform:rotate(360deg); } }
  .results { display:none; }
  .cards { display:flex; flex-wrap:wrap; gap:10px; margin-bottom:16px; }
  .stat { background:#fff; border:1px solid #e0e3e7; border-radius:12px; padding:12px 18px;
          min-width:110px; flex:1; text-align:center; }
  .stat .num { font-size:26px; font-weight:700; }
  .stat .lbl { font-size:11px; color:#5f6368; margin-top:2px; }
  .host { background:#fff; border:1px solid #e0e3e7; border-radius:12px; padding:14px 16px; margin-bottom:12px; }
  .host h3 { margin:0 0 10px; font-size:15px; direction:ltr; text-align:start; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:start; padding:7px 8px; border-bottom:1px solid #eef0f2; }
  th { color:#5f6368; font-size:11px; }
  td { direction:ltr; text-align:start; }
  .sev { font-weight:700; font-size:11px; padding:2px 8px; border-radius:99px; }
  .sev.critical { color:#fff; background:#7f1d1d; }
  .sev.high { color:#d93025; background:#fce8e6; }
  .sev.medium { color:#b06000; background:#fef7e0; }
  .sev.info { color:#5f6368; background:#f1f3f4; }
  .cve { display:inline-block; background:#fce8e6; color:#a50e0e; font-size:11px; font-weight:700;
         padding:1px 8px; border-radius:99px; margin-top:3px; }
  .vrf { color:#137333; font-size:11px; font-weight:600; margin-inline-start:6px; }
  .remcard { border:1px solid #f3c2c0 !important; }
  .remcard h4 { margin:0 0 10px; color:#7f1d1d; font-size:15px; }
  .remcard ol { margin:0; padding-inline-start:22px; font-size:13px; line-height:1.9; }
  .remcard li { direction:ltr; text-align:start; }
  .chip { display:inline-block; font-size:11px; padding:2px 10px; border-radius:999px; margin-inline-start:8px; }
  .chip.os { background:#e8f0fe; color:#0b57d0; }
  .chip.dev { background:#e6f4ea; color:#137333; }
  .chip.gw { background:#fef7e0; color:#b06000; }
  .dl { display:flex; gap:10px; flex-wrap:wrap; margin-top:4px; }
  .dl a, .dl button { flex:1; text-align:center; text-decoration:none; border:1px solid #0b57d0; color:#0b57d0;
        background:#fff; padding:11px; border-radius:10px; font-size:14px; font-weight:600; cursor:pointer;
        font-family:inherit; min-width:140px; }
  .dl .primary { background:#0b57d0; color:#fff; }
  .err { background:#fce8e6; color:#a50e0e; border-radius:12px; padding:12px 14px; font-size:14px;
         display:none; margin-bottom:14px; direction:ltr; }
  footer { text-align:center; color:#9aa0a6; font-size:12px; margin-top:30px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <div class="logo">NS</div>
      <div>
        <h1>NetScan</h1>
        <div class="sub" data-ar="ماسح الشبكات - للاستخدام المُصرَّح به فقط" data-en="Network scanner - authorized use only">ماسح الشبكات - للاستخدام المُصرَّح به فقط</div>
      </div>
    </div>
    <button class="lang" id="langBtn">English</button>
  </div>

  <div class="card">
    <div class="legal">
      <div data-ar="افحص فقط شبكة تملكها أو عندك إذن مكتوب باختبارها. الفحص بدون إذن جريمة يعاقب عليها القانون (في مصر: قانون 175 لسنة 2018)."
           data-en="Scan only networks you own or have written permission to test. Unauthorized scanning is a crime (Egypt: law 175/2018).">
        افحص فقط شبكة تملكها أو عندك إذن مكتوب باختبارها. الفحص بدون إذن جريمة يعاقب عليها القانون (في مصر: قانون 175 لسنة 2018).
      </div>
      <label style="margin-top:8px">
        <input type="checkbox" id="authz">
        <span data-ar="أؤكد أنني صاحب هذه الشبكة أو لدي إذن مكتوب بفحصها"
              data-en="I confirm I own this network or have written permission to scan it">أؤكد أنني صاحب هذه الشبكة أو لدي إذن مكتوب بفحصها</span>
      </label>
    </div>

    <label class="f" data-ar="الهدف" data-en="Target">الهدف</label>
    <input type="text" id="target" value="auto" dir="ltr">
    <div class="hint" data-ar="auto = شبكتك المحلية تلقائيًا. أو IP واحد (192.168.1.1)، أو نطاق (192.168.1.0/24)"
         data-en="auto = your local network. Or one IP (192.168.1.1), or a range (192.168.1.0/24)">auto = شبكتك المحلية تلقائيًا. أو IP واحد (192.168.1.1)، أو نطاق (192.168.1.0/24)</div>

    <label class="f" data-ar="المنافذ" data-en="Ports">المنافذ</label>
    <select id="ports" dir="ltr">
      <option value="full" selected data-ar="فحص شامل - كل المنافذ 1-65535" data-en="Comprehensive - all ports 1-65535">فحص شامل - كل المنافذ 1-65535</option>
      <option value="1-1024" data-ar="1-1024 (متوسط)" data-en="1-1024 (medium)">1-1024 (متوسط)</option>
      <option value="top" data-ar="سريع (~120 منفذ مهم)" data-en="Fast (~120 important ports)">سريع (~120 منفذ مهم)</option>
    </select>
    <div class="hint" data-ar="الفحص الشامل بياخد دقائق لكل جهاز، والنتايج بتظهر أول بأول تحت أثناء الفحص"
         data-en="A comprehensive scan takes minutes per host; results appear below as it goes">الفحص الشامل بياخد دقائق لكل جهاز، والنتايج بتظهر أول بأول تحت أثناء الفحص</div>

    <button class="scanbtn" id="scanBtn" disabled data-ar="افحص الشبكة" data-en="Scan network">افحص الشبكة</button>
  </div>

  <div class="card progress-wrap" id="progressCard">
    <div class="status"><div class="spinner"></div><span id="statusText"></span></div>
    <div class="bar"><div id="barFill"></div></div>
    <div id="liveHosts" style="margin-top:14px"></div>
  </div>

  <div class="err" id="errBox"></div>

  <div class="results" id="results">
    <div class="cards" id="statCards"></div>
    <div class="dl">
      <a class="primary" id="dlHtml" href="/report.html" download data-ar="تحميل التقرير (HTML)" data-en="Download report (HTML)">تحميل التقرير (HTML)</a>
      <a id="dlJson" href="/report.json" download data-ar="البيانات (JSON)" data-en="Raw data (JSON)">البيانات (JSON)</a>
      <a id="dlCsv" href="/report.csv" download data-ar="إكسل (CSV)" data-en="Spreadsheet (CSV)">إكسل (CSV)</a>
      <button id="againBtn" data-ar="فحص جديد" data-en="New scan">فحص جديد</button>
    </div>
    <div id="hostsList" style="margin-top:16px"></div>
  </div>

  <footer>NetScan v__VERSION__ · Mina's cybersecurity portfolio</footer>
</div>

<script>
let LANG = 'ar';
const STR = {
  ar: {
    discovering: (c,t) => `جاري اكتشاف الأجهزة... ${c} / ${t}`,
    scanningHost: (i,t,ip) => `بيفحص الجهاز ${ip} (${i} / ${t})`,
    ports: (d,t,ip) => `بيفحص منافذ ${ip} ... ${d} / ${t}`,
    done: 'الفحص خلص',
    hostsUp: 'أجهزة شغالة', openPorts: 'منافذ مفتوحة', critical: 'حرجة', high: 'خطورة عالية', medium: 'خطورة متوسطة',
    port: 'المنفذ', service: 'الخدمة', product: 'المنتج', details: 'التفاصيل', sev: 'الخطورة', note: 'ملاحظة أمنية',
    noPorts: 'مفيش منافذ مفتوحة في النطاق المفحوص.',
    actions: '⚠ أهم الإجراءات المطلوبة', verified: '✔ متأكدين منها',
    gw: 'راوتر/بوابة؟', wait: 'الفحص شغال، استنى لما يخلص...'
  },
  en: {
    discovering: (c,t) => `Discovering hosts... ${c} / ${t}`,
    scanningHost: (i,t,ip) => `Scanning host ${ip} (${i} / ${t})`,
    ports: (d,t,ip) => `Scanning ports on ${ip} ... ${d} / ${t}`,
    done: 'Scan finished',
    hostsUp: 'Hosts up', openPorts: 'Open ports', critical: 'Critical', high: 'High', medium: 'Medium',
    port: 'Port', service: 'Service', product: 'Product', details: 'Details', sev: 'Severity', note: 'Security note',
    noPorts: 'No open ports found in the scanned range.',
    actions: '⚠ Top priority actions', verified: '✔ verified',
    gw: 'router/gateway?', wait: 'Scan in progress, please wait...'
  }
};

const $ = id => document.getElementById(id);
const authz = $('authz'), scanBtn = $('scanBtn');
authz.addEventListener('change', () => { scanBtn.disabled = !authz.checked; });

$('langBtn').addEventListener('click', () => {
  LANG = LANG === 'ar' ? 'en' : 'ar';
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANG === 'ar' ? 'rtl' : 'ltr';
  $('langBtn').textContent = LANG === 'ar' ? 'English' : 'عربي';
  document.querySelectorAll('[data-ar]').forEach(el => { el.textContent = el.dataset[LANG]; });
  if (lastReport) renderResults(lastReport);
});

let polling = null, lastReport = null;

// ?autodemo runs a quick localhost scan automatically (used for testing/demo)
if (new URLSearchParams(location.search).has('autodemo')) {
  authz.checked = true; scanBtn.disabled = false;
  $('target').value = '127.0.0.1'; $('ports').value = 'top';
  window.addEventListener('load', () => scanBtn.click());
}

scanBtn.addEventListener('click', async () => {
  $('errBox').style.display = 'none';
  $('results').style.display = 'none';
  $('liveHosts').innerHTML = '';
  $('progressCard').style.display = 'block';
  scanBtn.disabled = true;
  try {
    const r = await fetch('/api/scan', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({target: $('target').value, ports: $('ports').value, authorized: authz.checked})});
    const j = await r.json();
    if (!r.ok) { showError(j.error || ('HTTP ' + r.status)); return; }
    polling = setInterval(poll, 700);
    poll();
  } catch (e) { showError(String(e)); }
});

$('againBtn').addEventListener('click', () => {
  $('results').style.display = 'none';
  $('progressCard').style.display = 'none';
  scanBtn.disabled = !authz.checked;
});

function showError(msg) {
  $('progressCard').style.display = 'none';
  const e = $('errBox'); e.textContent = msg; e.style.display = 'block';
  scanBtn.disabled = !authz.checked;
  if (polling) { clearInterval(polling); polling = null; }
}

async function poll() {
  try {
    const j = await (await fetch('/api/status')).json();
    const st = STR[LANG];
    let txt = st.wait, pct = 5;
    if (j.phase === 'discovery') { txt = st.discovering(j.current, j.total); pct = 5 + 25 * j.current / Math.max(1,j.total); }
    else if (j.phase === 'host') { txt = st.scanningHost(j.current, j.total, j.detail); pct = 30 + 65 * (j.current-1) / Math.max(1,j.total); }
    else if (j.phase === 'ports') { txt = st.ports(j.current, j.total, j.detail); pct = 30 + 65 * j.current / Math.max(1,j.total); }
    $('statusText').textContent = txt;
    $('barFill').style.width = Math.min(99, pct) + '%';
    if (j.partial_hosts && j.partial_hosts.length) $('liveHosts').innerHTML = buildHosts(j.partial_hosts);
    if (j.state === 'done') {
      clearInterval(polling); polling = null;
      $('barFill').style.width = '100%';
      $('statusText').textContent = st.done;
      lastReport = j.report;
      renderResults(j.report);
      $('progressCard').style.display = 'none';
      $('results').style.display = 'block';
    } else if (j.state === 'error') {
      showError(j.error || 'scan failed');
    }
  } catch (e) { /* keep polling */ }
}

function esc(s) { const d = document.createElement('div'); d.textContent = s == null ? '' : String(s); return d.innerHTML; }

function buildHosts(hosts) {
  const st = STR[LANG];
  let out = '';
  hosts.forEach(h => {
    let chips = '';
    if (h.risk_label && h.risk_label !== 'clean') chips += `<span class="chip" style="background:#fce8e6;color:#a50e0e">risk ${h.risk_score}/100 (${esc(h.risk_label)})</span>`;
    if (h.os_guess) chips += `<span class="chip os">${esc(h.os_guess)}</span>`;
    if (h.vendor || h.mac) chips += `<span class="chip dev">${esc((h.vendor || '') + (h.mac ? ' (' + h.mac + ')' : ''))}</span>`;
    if (h.is_gateway_guess) chips += `<span class="chip gw">${st.gw}</span>`;
    let body = '';
    if (h.open_ports.length) {
      body = `<table><tr><th></th><th>${st.port}</th><th>${st.service}</th><th>${st.product}</th><th>${st.details}</th><th>${st.sev}</th><th>${st.note}</th></tr>`;
      h.open_ports.forEach(f => {
        let det = esc(f.banner) || '<span style="color:#9aa0a6">-</span>';
        (f.cves || []).forEach(c => { det += `<br><span class="cve" title="${esc(c.note)}">⚠ ${esc(c.id)}</span>`; });
        let sevCell = `<span class="sev ${f.severity}">${f.severity.toUpperCase()}</span>`;
        if (f.verified) sevCell += `<span class="vrf">${st.verified}</span>`;
        body += `<tr><td><span style="color:#9aa0a6;font-size:11px">${esc((f.proto||'tcp').toUpperCase())}</span></td><td><b>${f.port}</b></td><td>${esc(f.service)}</td><td>${esc(f.product) || '<span style="color:#9aa0a6">-</span>'}</td><td>${det}</td>` +
                `<td>${sevCell}</td><td>${esc(f.note)}</td></tr>`;
      });
      body += '</table>';
    } else body = `<p style="color:#5f6368;font-size:13px">${st.noPorts}</p>`;
    out += `<div class="host"><h3>${esc(h.ip)}${h.hostname ? ' <span style="color:#5f6368">(' + esc(h.hostname) + ')</span>' : ''} ${chips}</h3>${body}</div>`;
  });
  return out || `<p style="color:#5f6368">${st.noPorts}</p>`;
}

function renderResults(rep) {
  const st = STR[LANG];
  let crit = 0, high = 0, med = 0, open = 0;
  rep.hosts.forEach(h => h.open_ports.forEach(f => { open++; if (f.severity==='critical') crit++; else if (f.severity==='high') high++; else if (f.severity==='medium') med++; }));
  $('statCards').innerHTML =
    `<div class="stat"><div class="num" style="color:#0b57d0">${rep.hosts.length}</div><div class="lbl">${st.hostsUp}</div></div>` +
    `<div class="stat"><div class="num">${open}</div><div class="lbl">${st.openPorts}</div></div>` +
    `<div class="stat"><div class="num" style="color:#7f1d1d">${crit}</div><div class="lbl">${st.critical}</div></div>` +
    `<div class="stat"><div class="num" style="color:#d93025">${high}</div><div class="lbl">${st.high}</div></div>` +
    `<div class="stat"><div class="num" style="color:#e37400">${med}</div><div class="lbl">${st.medium}</div></div>`;
  let rem = '';
  if (rep.remediation && rep.remediation.length) {
    rem = '<div class="card remcard"><h4>' + st.actions + '</h4><ol>' +
      rep.remediation.map(it => `<li><b>[${it.severity.toUpperCase()}]</b> ${esc(it.host)}:${it.port} - ${esc(it.action)}</li>`).join('') +
      '</ol></div>';
  }
  $('hostsList').innerHTML = rem + buildHosts(rep.hosts);
}
</script>
</body>
</html>
"""


def run_app():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    job = {"state": "idle", "phase": "", "current": 0, "total": 0, "detail": "",
           "report": None, "error": "", "partial_hosts": []}
    lock = threading.Lock()

    def do_scan(target, ports_spec):
        def cb(phase, current, total, detail=""):
            with lock:
                if phase == "host_done" and isinstance(detail, dict):
                    job["partial_hosts"].append(detail)
                    return
                job["phase"] = phase
                job["current"] = current
                job["total"] = total
                job["detail"] = detail
        try:
            # accuracy over speed, but timeouts keep it from hanging
            report = run_scan(target, ports_spec, timeout=0.8, threads=250, progress_cb=cb)
            with lock:
                job["report"] = report
                job["state"] = "done"
        except Exception as e:  # surface any engine error to the page
            with lock:
                job["state"] = "error"
                job["error"] = str(e)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8"):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/" or path.startswith("/index"):
                self._send(200, APP_PAGE.replace("__VERSION__", VERSION))
            elif path.startswith("/api/status"):
                with lock:
                    snap = dict(job)
                self._send(200, json.dumps(snap), "application/json")
            elif path.startswith("/report.html"):
                with lock:
                    rep = job["report"]
                if not rep:
                    self._send(404, "no report yet", "text/plain")
                else:
                    self._send(200, render_html_report(rep))
            elif path.startswith("/report.csv"):
                with lock:
                    rep = job["report"]
                if not rep:
                    self._send(404, "no report yet", "text/plain")
                else:
                    self._send(200, render_csv(rep), "text/csv; charset=utf-8")
            elif path.startswith("/report.json"):
                with lock:
                    rep = job["report"]
                if not rep:
                    self._send(404, "no report yet", "text/plain")
                else:
                    self._send(200, json.dumps(rep, indent=2, ensure_ascii=False), "application/json")
            else:
                self._send(404, "not found", "text/plain")

        def do_POST(self):
            if not self.path.startswith("/api/scan"):
                self._send(404, "not found", "text/plain")
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, json.JSONDecodeError):
                self._send(400, json.dumps({"error": "bad request"}), "application/json")
                return
            if body.get("authorized") is not True:
                self._send(403, json.dumps({"error": "authorization not confirmed"}), "application/json")
                return
            with lock:
                if job["state"] == "running":
                    self._send(409, json.dumps({"error": "a scan is already running"}), "application/json")
                    return
                job.update({"state": "running", "phase": "", "current": 0, "total": 0,
                            "detail": "", "report": None, "error": "", "partial_hosts": []})
            t = threading.Thread(target=do_scan, args=(str(body.get("target") or "auto"),
                                                       str(body.get("ports") or "top")),
                                 daemon=True)
            t.start()
            self._send(200, json.dumps({"ok": True}), "application/json")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    url = "http://127.0.0.1:%d/" % port
    print(LEGAL_BANNER)
    print("NetScan app is running. Open this page in your browser:")
    print("   " + url)
    print("(close this window to stop it)")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


# ---------------------------------------------------------------------------
# CLI mode
# ---------------------------------------------------------------------------

def main_cli(argv):
    parser = argparse.ArgumentParser(
        description="NetScan: authorized-use network scanner (stdlib only).",
        epilog="Run with no arguments to open the app in your browser.\n"
               "Examples:\n"
               "  python3 netscan.py auto\n"
               "  python3 netscan.py 192.168.1.0/24\n"
               "  python3 netscan.py 192.168.1.1 --ports 1-1024\n",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", nargs="?", help="IP, hostname, CIDR (192.168.1.0/24), range (192.168.1.1-50) or 'auto'")
    parser.add_argument("--ports", default="top",
                        help="'top' (default ~120 ports), 'topN', 'full', '1-1024', or '22,80,443'")
    parser.add_argument("--timeout", type=float, default=1.0, help="per-connection timeout seconds (default 1.0)")
    parser.add_argument("--threads", type=int, default=200, help="worker threads (default 200)")
    parser.add_argument("--no-banner", action="store_true", help="skip banner grabbing (faster, less detail)")
    parser.add_argument("--no-udp", action="store_true", help="skip the UDP service probes (DNS/NTP/SNMP/UPnP...)")
    parser.add_argument("--out", default=".", help="output directory for the report files")
    parser.add_argument("--app", action="store_true", help="open the web app in your browser")
    parser.add_argument("--yes", action="store_true", help="skip the authorization confirmation prompt")
    args = parser.parse_args(argv)

    if not sys.stdout.isatty():
        Colors.enabled = False

    if args.app or not args.target:
        run_app()
        return

    print(LEGAL_BANNER)
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit("Refusing to run without confirmation. Re-run with --yes "
                             "only if you own this network or have written permission.")
        answer = input("Do you own this network or have WRITTEN permission to test it? [yes/NO]: ")
        if answer.strip().lower() not in ("yes", "y"):
            raise SystemExit("Aborted. Only scan what you are authorized to test.")

    def cli_progress(phase, current, total, detail=""):
        if phase == "discovery":
            print("\rDiscovering live hosts... %d/%d   " % (current, total), end="", flush=True)
        elif phase == "host":
            print("\nScanning %s (%d/%d) ..." % (detail, current, total), flush=True)

    try:
        report = run_scan(args.target, args.ports, timeout=args.timeout,
                          threads=args.threads, no_banner=args.no_banner,
                          udp=not args.no_udp, progress_cb=cli_progress)
    except ValueError as e:
        raise SystemExit(str(e))

    print("")
    for h in report["hosts"]:
        print_host_result(h)
    counts = severity_counts(report["hosts"])
    total_open = sum(len(h["open_ports"]) for h in report["hosts"])
    print(Colors.wrap(Colors.BOLD, "\nSummary: %d host(s) up, %d open port(s), %d critical, %d high, %d medium"
                      % (len(report["hosts"]), total_open, counts["critical"], counts["high"], counts["medium"])))
    if report.get("remediation"):
        print(Colors.wrap(Colors.BOLD + Colors.WARN, "\nTop priority actions:"))
        for i, it in enumerate(report["remediation"], 1):
            print(" %2d. [%s] %s:%s - %s" % (i, it["severity"].upper(), it["host"], it["port"], it["action"]))

    started_dt = datetime.datetime.strptime(report["started"], "%Y-%m-%d %H:%M:%S")
    stamp = started_dt.strftime("%Y%m%d-%H%M%S")
    safe_target = report["target_label"].replace("/", "_").replace(" ", "_").replace("(", "").replace(")", "")[:40]
    os.makedirs(args.out, exist_ok=True)
    json_path = os.path.join(args.out, "netscan-%s-%s.json" % (safe_target, stamp))
    html_path = os.path.join(args.out, "netscan-%s-%s.html" % (safe_target, stamp))
    csv_path = os.path.join(args.out, "netscan-%s-%s.csv" % (safe_target, stamp))
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(render_html_report(report))
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        f.write(render_csv(report))
    print(Colors.wrap(Colors.OK, "Report saved: " + html_path))
    print(Colors.wrap(Colors.DIM, "Raw data:    " + json_path))
    print(Colors.wrap(Colors.DIM, "Spreadsheet: " + csv_path))


if __name__ == "__main__":
    main_cli(sys.argv[1:])
