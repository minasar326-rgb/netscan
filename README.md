# NetScan - ماسح الشبكات (Network Scanner)

A complete network security scanner for **authorized** testing, with a clean
Arabic/English web interface. Live host discovery, full TCP + UDP scanning,
service and version detection, TLS certificate checks, device identification
(MAC/vendor), risk-rated findings, and HTML / JSON / CSV reports.

Zero dependencies: pure Python 3 standard library. Runs on Kali Linux, any
Linux, macOS and Windows.

> ⚠️ **قانوني فقط**: افحص فقط شبكة تملكها أو عندك إذن مكتوب باختبارها.
> الفحص بدون إذن جريمة (في مصر: قانون مكافحة جرائم تقنية المعلومات 175 لسنة 2018).
> Only scan networks you own or have written permission to test.

---

## التحميل والتشغيل (أسهل طريقة)

1. نزّل النسخة المناسبة من صفحة
   [Releases](https://github.com/minasar326-rgb/netscan/releases):
   - **كالي / لينكس**: الملف `netscan-linux`
   - **ويندوز**: الملف `netscan-windows.exe`
2. شغّله:
   - ويندوز: دبل كليك على `netscan-windows.exe`
   - لينكس/كالي: `chmod +x netscan-linux` مرة واحدة، وبعدين `./netscan-linux`
3. هيتفتحلك متصفح فيه صفحة الفحص:
   - علّم على مربع التأكيد إنك صاحب الشبكة أو عندك إذن مكتوب
   - اختار "فحص شامل - كل المنافذ" (الافتراضي) أو فحص سريع
   - دوس **افحص الشبكة** وتابع التقدم والنتايج أول بأول
4. بعد ما يخلص نزّل التقرير: HTML للعرض، CSV لإكسل، JSON للبيانات الخام.

### اللي هتشوفه في النتايج

- كل الأجهزة الشغالة على الشبكة (حتى اللي عليها فايروول - الاتصال المرفوض
  بيثبت إن الجهاز شغال)
- نوع كل جهاز: الماك أدرس والشركة المصنّعة (Apple، Samsung، TP-Link...)
- تخمين نظام التشغيل (Linux / Windows / راوتر) من الـ TTL
- كل منفذ TCP مفتوح + الخدمة وإصدارها (banner grabbing)
- **تحقق فعلي بالبروتوكول** (مش مجرد "المنفذ مفتوح"): Redis بدون باسورد،
  Memcached مكشوف، Elasticsearch/CouchDB/Docker API بدون تسجيل دخول،
  ZooKeeper، دخول MQTT مجهول، دخول FTP مجهول، إصدار MySQL من الـ handshake،
  وكشف SMBv1 اللي كان ورا WannaCry - كل واحدة بتتأكد فعلًا وبتاخد علامة "✔ متأكدين منها"
- **تعرف على المنتج والإصدار + تنبيهات CVE**: OpenSSH قديم، Apache 2.4.49/50،
  Exim، Webmin 1.890، vsftpd 2.3.4 وغيرهم مع رقم الـ CVE وطريقة الإصلاح
- خدمات UDP المهمة: DNS، NTP، SNMP، UPnP، NetBIOS، mDNS، SIP
- شهادات TLS: منتهية أو غير موثوقة أو ضعيفة
- تخمين نظام التشغيل (Linux / Windows / راوتر / آيفون) من الـ TTL + توليفة المنافذ
- درجة خطورة لكل جهاز (0-100) وقائمة "أهم الإجراءات المطلوبة" مرتبة بالأولوية
- كل خطورة بدرجتها (حرجة/عالي/متوسط/منخفض) مع شرح: ليه مهمة وإزاي تصلحها

---

## What it checks (English)

| Check | How |
|---|---|
| Live host discovery | TCP probes to 14 common ports; a refused connection still proves the host is alive, so firewalled hosts are caught |
| TCP port scan | Comprehensive mode: all 65535 ports per host. Fast mode: the ~120 most security-relevant ports |
| Service / version detection | Port-to-service mapping, banner grabbing, plus product+version identification (OpenSSH, Apache, nginx, Exim, Webmin, MySQL...) |
| Active misconfiguration verification | Protocol-correct probes that PROVE exposure, not guess it: unauthenticated Redis (PING), Memcached (version), Elasticsearch/CouchDB/Docker API (HTTP), ZooKeeper (envi), anonymous MQTT (CONNACK), anonymous FTP (230), MySQL handshake version, SMBv1 negotiate (EternalBlue check) - each marked "verified" |
| CVE hints | Identified product versions are matched against a curated CVE list (vsftpd 2.3.4 backdoor, Apache 2.4.49/50 RCE, Exim CVE-2019-10149, Webmin 1.890 backdoor, OpenSSH user-enum, Heartbleed...) with fix advice |
| Host risk score | 0-100 weighted score per host (clean/low/moderate/high/critical) plus a scan-wide prioritized "top actions" remediation plan |
| UDP services | Protocol-correct probes for DNS, NTP, SNMP, NetBIOS-NS, SSDP/UPnP, mDNS, SIP - a protocol answer is the only reliable UDP "open" signal |
| TLS certificates | Expiry, self-signed / untrusted, weak ciphers, on all encrypted ports |
| Device identification | MAC address from the ARP cache + vendor lookup (OUI), OS hint from TTL |
| Risk analysis | Every dangerous finding (exposed MySQL/PostgreSQL/MongoDB/Redis, Telnet, SMB, RDP, Docker API, expired certs, router default-password pages...) gets a severity and a one-line fix |
| Reports | Live results in the page while scanning + downloadable HTML, JSON and CSV |

## Run from source (Python, no build)

Needs only Python 3.8+:

```bash
python3 netscan.py            # opens the web app in your browser
python3 netscan.py --app      # same
```

## Full CLI reference

```
python3 netscan.py TARGET [options]

TARGET:
  auto                  your local /24 network (auto-detected)
  192.168.1.0/24        a CIDR subnet (max 4096 addresses)
  192.168.1.1           a single IP
  192.168.1.1-50        an IP range
  example.com           a hostname (yours!)

Options:
  --ports SPEC          'top' (default ~120 ports), 'topN', 'full' (1-65535),
                        a range '1-1024', or a list '22,80,443'
  --timeout SECONDS     per-connection timeout (default 1.0; lower = faster
                        but can miss slow hosts)
  --threads N           worker threads (default 200; raise to 300-500 for
                        full scans on fast machines)
  --no-banner           skip banner grabbing (faster, less detail)
  --no-udp              skip the UDP service probes
  --out DIR             output directory for the report files (default: .)
  --app                 force the web app mode
  --yes                 skip the authorization confirmation prompt
  -h, --help            show all options
```

Examples:

```bash
python3 netscan.py auto --ports full --threads 300     # full network audit
python3 netscan.py 192.168.1.1 --ports 1-1024          # quick router check
python3 netscan.py 10.0.0.5 --ports 22,80,443 --no-udp # surgical single host
```

Every CLI run writes three files: `netscan-<target>-<time>.html` (open in a
browser), `.json` (raw data), `.csv` (Excel-ready).

## Permissions and security notes

- **No root/admin needed** for normal use. Everything uses standard TCP/UDP
  sockets. Running with `sudo` is NOT required and not recommended.
- **The web app binds to 127.0.0.1 only** - nothing on the network can reach
  its interface. It picks a random free port on every launch.
- **Authorization is enforced twice**: the UI checkbox, and the server
  refuses any scan request that does not carry the confirmation.
- The scanner makes connections only to the targets you entered; nothing is
  sent anywhere else. Reports stay on your machine.
- On Windows, SmartScreen may warn about an unsigned .exe (normal for
  unsigned open-source binaries): "More info" → "Run anyway". The binaries
  are built by GitHub Actions from this exact source - you can verify the
  workflow in `.github/workflows/build.yml`.
- Some firewalls/EDR flag any port scanner. That is expected behavior for
  security tools; scan networks you are authorized to test.

## Build the binaries yourself

```bash
pip install pyinstaller
pyinstaller --onefile --name netscan netscan.py   # output in dist/
```

Release binaries are built automatically by GitHub Actions for ubuntu-latest
and windows-latest on every push (see `.github/workflows/build.yml`).

## FAQ

**الفحص الشامل بطيء؟** طبيعي: 65535 منفذ لكل جهاز. النتايج بتظهر أول بأول
أثناء الفحص. لو مستعجل استخدم الفحص السريع (~120 منفذ).

**مش شايف كل الأجهزة؟** شغّل الفحص من جهاز متصل بالشبكة نفسها، وتأكد إن مفيش
VPN شغال (الـ VPN بيغيّر الشبكة المحلية الظاهرة).

**عايز أعمق من كده؟** على كالي كمّل بـ `nmap -sV -sC <ip>` على الأجهزة
المهمة. NetScan للاكتشاف الشامل والتقارير، وnmap للغوص العميق في جهاز معين.
