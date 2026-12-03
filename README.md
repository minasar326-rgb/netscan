# NetScan - ماسح الشبكات (Network Scanner)

A fast, zero-dependency network scanner for **authorized** security testing,
with a clean Arabic/English web interface. Discovers live hosts, open ports,
running services, TLS certificate problems and common security risks, with
live progress and a downloadable HTML report.

> ⚠️ **قانوني فقط**: افحص فقط شبكة تملكها أو عندك إذن مكتوب باختبارها.
> الفحص بدون إذن جريمة (في مصر: قانون 175 لسنة 2018).
> Only scan networks you own or have written permission to test.

---

## التحميل والتشغيل (أسهل طريقة)

1. نزّل النسخة المناسبة من صفحة
   [Releases](https://github.com/minasar326-rgb/netscan/releases):
   - **كالي / لينكس**: الملف `netscan`
   - **ويندوز**: الملف `netscan.exe`
2. شغّله:
   - ويندوز: دبل كليك على `netscan.exe`
   - لينكس/كالي: `chmod +x netscan` مرة واحدة، وبعدين `./netscan`
3. هيتفتحلك متصفح فيه صفحة الفحص:
   - علّم على مربع التأكيد إنك صاحب الشبكة أو عندك إذن
   - اختار "فحص شامل - كل المنافذ" (الافتراضي) أو فحص سريع
   - دوس **افحص الشبكة** وتابع التقدم والنتايج أول بأول
4. بعد ما يخلص نزّل تقرير HTML كامل من زرار "تحميل التقرير".

## What it checks

- **Live host discovery** across the whole network (a refused connection
  still proves the host is alive, so firewalled hosts are caught too).
- **Port scan**: comprehensive mode covers all 65535 TCP ports per host;
  fast mode covers the ~120 most security-relevant ones.
- **Service/version detection**: port-to-service mapping plus banner
  grabbing (HTTP status + server header, SSH/FTP/SMTP banners, ...).
- **TLS certificate checks** on encrypted ports: expiry, self-signed or
  untrusted certificates, weak ciphers.
- **OS hint** from the TTL (Linux / Windows / network device).
- **Risk notes**: every risky finding (exposed MySQL/PostgreSQL/MongoDB/
  Redis, Telnet, SMB, RDP, Docker API, expired certs...) gets a severity
  (HIGH/MEDIUM) and a one-line explanation of why it matters and what to do.
- Results stream into the page as each host finishes, plus a final HTML
  report and raw JSON.

## Run from source (Python, no build)

Needs only Python 3.8+ — no dependencies:

```bash
python3 netscan.py            # opens the web app in your browser
python3 netscan.py --app      # same

# or as a command-line tool:
python3 netscan.py auto                    # scan your local /24 network
python3 netscan.py 192.168.1.0/24          # a specific subnet
python3 netscan.py 192.168.1.1 --ports full
python3 netscan.py 10.0.0.5 --ports 1-1024 --threads 300
```

## Build the binaries yourself

```bash
pip install pyinstaller
pyinstaller --onefile --name netscan netscan.py   # output in dist/
```

The binaries attached to Releases are built automatically by GitHub Actions
(.github/workflows/build.yml) for ubuntu-latest and windows-latest.

## Tips

- Combine with `nmap -sV -sC <host>` on Kali for deeper service detection
  on interesting hosts. NetScan is for fast full-network discovery +
  readable reports; nmap is for deep dives.
- Run from inside the network you are testing; results reflect your
  machine's firewall view.
