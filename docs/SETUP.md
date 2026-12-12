# RootTrail

**A from-scratch DNS resolution system in Java: hierarchical name servers, a recursive resolver and a TTL cache, built directly on UDP/TCP sockets.**

RootTrail boots a miniature Internet naming hierarchy on one laptop (a root server, TLD servers and authoritative servers, each on its own IP address) plus a recursive resolver that walks that tree for any client. It speaks the real RFC 1035 wire format, so `nslookup`, `dig`, Python's `dnspython` and RootTrail's own `rt-dig` all work with it unmodified.

No external libraries. Only the JDK: `DatagramSocket`, `ServerSocket`, `Socket` and the built-in `HttpServer` for the dashboard.

---

## 1. Requirements

| Need | Version | Get it |
|---|---|---|
| JDK | **17 or newer** (21 recommended) | Eclipse Temurin: adoptium.net |
| VS Code | any recent | code.visualstudio.com |
| VS Code extension | **Extension Pack for Java** (`vscjava.vscode-java-pack`) | VS Code offers it automatically when you open the folder |

Check the JDK in a terminal with `java -version`. It must say 17 or higher.

---

## 2. Run it in VS Code (the demo path)

1. **File → Open Folder…** and pick the `RootTrail` folder (the folder that contains `.vscode`).
2. If VS Code asks to install the **recommended extension**, click *Install*. Wait until the status bar shows **Java: Ready** (bottom-left, ~30 s the first time).
3. Open **Run and Debug** (`Ctrl+Shift+D`).
4. In the dropdown at the top choose **▶ RootTrail DEMO (servers + resolver)** and press the green ▶.
   Two terminals open:
   - **Mini-Internet**: 7 name servers come up (root, `.in`, `.com`, `ac.in`, `bnmit.in`, `example.com`, `vtu.ac.in`)
   - **Resolver**: listening on `127.0.0.1:1053`, dashboard on `http://127.0.0.1:8053/`
5. Open **http://127.0.0.1:8053/** in the browser. Click the preset chips, or type a name and press *Resolve*.
6. To use the command-line client, pick **3 · rt-dig (ask any name)** in the Run dropdown and press ▶. VS Code asks for the name and the record type.
   Or open a new terminal (`` Ctrl+Shift+` ``) and run:
   ```
   .\dig.bat www.bnmit.in
   .\dig.bat exam.vtu.ac.in +trace
   .\dig.bat bigtxt.bnmit.in TXT
   nslookup -port=1053 www.bnmit.in. 127.0.0.1
   ```
   (`.\dig.bat` needs one prior build: run `.\build.bat` once, or use *Terminal → Run Build Task*.)

To stop everything, press the red ■ stop button. The compound launch stops both servers.

**For a realistic demo** use **▶ RootTrail DEMO with WAN delays**. Each server then answers after a real-world-like delay (root 25 ms, TLD 35 ms, authoritative 45 ms), so a cold lookup takes about 110 ms and a cached one about 0.05 ms. The difference is visible to the eye.

## 3. Run it without VS Code

| Windows | macOS / Linux | What it does |
|---|---|---|
| `run-demo.bat` | `./run-demo.sh` | builds, starts both servers, opens the dashboard |
| `run-demo-wan.bat` | `./run-demo.sh --wan` | same, with WAN latency emulation |
| `dig.bat <name> [type]` | `./dig.sh <name> [type]` | rt-dig client |
| `bench.bat` | `java -cp out roottrail.Bench 9` | re-runs the measurements in `results/` |
| — | `java -cp out roottrail.Bench 15 --transports` | measures UDP vs TCP vs DoT vs DoH |
| — | `java -cp out roottrail.ZoneSigner zones` | regenerates the DNSSEC keys and DS records |
| — | `java -cp out roottrail.Dga` | the DGA detector's calibration table |
| — | `docker compose up --build` | the whole system in one container |

`run-demo` signs the zones on its first run, so DNSSEC is on from the start. Delete `dnssec/` to start over with fresh keys.

## 4. rt-dig cheat-sheet

The VS Code terminal on Windows is PowerShell, so type `.\dig.bat` (with the `.\`). In PowerShell, quote any argument that starts with `@`.

```
.\dig.bat www.bnmit.in                    plain A lookup through the resolver
.\dig.bat www.bnmit.in AAAA               IPv6
.\dig.bat bnmit.in MX                     mail servers
.\dig.bat portal.bnmit.in                 2-hop CNAME chain
.\dig.bat library.bnmit.in                CNAME that leaves the zone (.in -> .com)
.\dig.bat exam.vtu.ac.in                  4-level delegation
.\dig.bat bigtxt.bnmit.in TXT             > 512 bytes: UDP truncated, retried over TCP
.\dig.bat nosuchhost.bnmit.in             NXDOMAIN + negative caching
.\dig.bat ads.example.com                 blocklisted -> 0.0.0.0
.\dig.bat results.bnmit.in                20-second TTL: repeat it and watch the TTL count down
.\dig.bat exam.vtu.ac.in +trace           the CLIENT walks root -> in -> ac.in -> vtu.ac.in itself
.\dig.bat "@127.0.0.10" www.bnmit.in +norec ask the ROOT server directly: you get a referral, not an answer
.\dig.bat www.bnmit.in +short             answer only

.\dig.bat www.bnmit.in +dnssec            ask for signatures: the reply comes back with the AD flag
.\dig.bat www.bnmit.in +tls               encrypted, DNS over TLS   (RFC 7858, port 8853)
.\dig.bat www.bnmit.in +https             encrypted, DNS over HTTPS (RFC 8484, port 8443)
```

**To see DNSSEC reject a forgery**, start the mini-internet with a record changed *after* the zone
was signed, which is what cache poisoning amounts to:

```
java -cp out roottrail.MiniInternet zones --tamper=www.bnmit.in

.\dig.bat www.bnmit.in                    SERVFAIL - the signature does not match the data
```

Then restart the resolver with `--no-dnssec` and ask again: the forged address is served. Same data,
two outcomes.

## 5. Ports and addresses

| Component | Address | Protocol |
|---|---|---|
| Resolver | `127.0.0.1:1053` | UDP + TCP (DNS) |
| Dashboard | `127.0.0.1:8053` | HTTP |
| DNS over TLS | `127.0.0.1:8853` | TLS 1.3 (RFC 7858) |
| DNS over HTTPS | `127.0.0.1:8443/dns-query` | HTTPS (RFC 8484) |
| Root server | `127.0.0.10:5300` | UDP + TCP |
| TLD `.in` / `.com` / `ac.in` | `127.0.0.20` / `.21` / `.22` : 5300 | UDP + TCP |
| `bnmit.in` / `example.com` / `vtu.ac.in` | `127.0.0.30` / `.31` / `.32` : 5300 | UDP + TCP |

DoT and DoH use 8853 and 8443 rather than the standard 853 and 443, because ports below 1024 need
root on Linux and macOS. Pass `--dot=853 --doh=443` to the resolver if you are running it elevated.

Every name server has **its own IP address**, as on the real Internet. On Windows and Linux the whole `127.0.0.0/8` block is loopback, so this works with no setup. If the OS only allows `127.0.0.1` (default macOS), RootTrail detects this and switches automatically to *portmap* mode: `127.0.0.N` maps to `127.0.0.1:(5300+N)`.

## 6. Project structure

```
src/roottrail/
  DnsMessage.java     RFC 1035 codec: header bits, 4 sections, name compression pointers, truncation
  RRType.java         record types A, AAAA, NS, CNAME, SOA, PTR, MX, TXT, OPT, DNSKEY, DS, RRSIG
  Record.java         one resource record
  Zone.java           zone-file parser + authoritative algorithm (answer / referral / CNAME / NXDOMAIN / NODATA)
  AuthServer.java     authoritative name server (UDP + TCP, one per zone)
  MiniInternet.java   boots all zones in ./zones as a naming hierarchy
  Resolver.java       recursive resolver: iterative walk, glue, bailiwick, CNAME chase, TC->TCP, anti-spoofing
  DnsCache.java       TTL cache, negative caching (RFC 2308), eviction
  Blocklist.java      domain-suffix blocking (sinkhole)
  Stats.java          live counters, latency percentiles, query history
  Dashboard.java      built-in web dashboard + JSON API
  DnsClient.java      stub transport (UDP first, TCP on TC=1)
  Dig.java            rt-dig command-line client (+trace, +norec, +tcp, +short)
  Bench.java          measurement harness used for the report
  Net.java            maps name-server IPs to sockets (multi-ip / portmap / internet)
  Json.java           tiny JSON writer
src/dashboard.html    dashboard UI
zones/*.zone          BIND-style zone files: edit them to add your own domains
blocklist.txt         blocked domains
results/              measured data behind Chapter 4 of the report
docs/figures/         diagrams, charts, screenshots
```

## 7. Add your own domain (30 seconds)

Open `zones/20-bnmit.in.zone` and add a line:
```
lab         IN A     10.10.9.9
```
Restart the Mini-Internet, then run `.\dig.bat lab.bnmit.in`.

## 8. Real Internet mode

Run **6 · Resolver on the REAL Internet** (or `java -cp out roottrail.Resolver --internet`). RootTrail then starts from the 13 real root servers and resolves real names:
```
.\dig.bat www.google.com
.\dig.bat bnmit.org
```
This needs outbound UDP/TCP port 53. Some college or office networks block it.

## 9. Troubleshooting

| Symptom | Fix |
|---|---|
| `Address already in use` | An earlier run is still alive. Press ■ in VS Code or close the old terminals, then start again. |
| `'javac' is not recognized` | The JDK is not installed or not on PATH. Install Temurin 21 and tick *Set JAVA_HOME / add to PATH* during setup. |
| VS Code shows no Run configurations | Open the `RootTrail` folder itself (not its parent), and wait for **Java: Ready**. |
| Windows Firewall pop-up for Java | Click *Allow* (private networks). RootTrail only binds to loopback addresses. |
| `nslookup` says *Server: UnKnown* or times out | Use the exact form `nslookup -port=1053 www.bnmit.in. 127.0.0.1` (note the trailing dot). |
| Odd symbols like `←[32m` in a cmd window | Use the VS Code terminal or Windows Terminal, or set `ROOTTRAIL_COLOR=0`. |
