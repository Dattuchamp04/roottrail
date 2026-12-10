# RootTrail

**A DNS server, recursive resolver and cache written from scratch in Java — on raw UDP/TCP sockets, with no libraries.**

RootTrail boots a miniature Internet naming hierarchy on a single laptop — a root server, TLD registries and authoritative name servers, each on its own IP address — plus a caching recursive resolver that walks that hierarchy on behalf of clients.

It implements the real [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) wire format, including domain-name compression. That means **`dig`, `nslookup`, Python's `dnspython` and your browser all talk to it unmodified.**

![RootTrail dashboard](docs/figures/dash_full.png)

---

## What it does

Ask it for `exam.vtu.ac.in` with a cold cache and watch the query walk the tree, hop by hop:

```
query  127.0.0.1:55231        exam.vtu.ac.in. A
   hop 1  ROOT         127.0.0.10      UDP     REFERRAL -> in.              7.44 ms
   hop 2  in.          127.0.0.20      UDP     REFERRAL -> ac.in.           1.41 ms
   hop 3  ac.in.       127.0.0.22      UDP     REFERRAL -> vtu.ac.in.       1.53 ms
   hop 4  vtu.ac.in.   127.0.0.32      UDP     ANSWER 10.50.0.80            4.47 ms
   = NOERROR  10.50.0.80  RESOLVED  23.69 ms
```

Ask again and the whole thing collapses to a single line — no network traffic at all:

```
query  127.0.0.1:48006        exam.vtu.ac.in. A
   = NOERROR  10.50.0.80  CACHE HIT  0.14 ms
```

| | |
|---|---|
| ![cold](docs/figures/dash_trail_cold.png) | ![cached](docs/figures/dash_trail_cached.png) |

---

## Features

- **Full RFC 1035 codec** — header flags, all four sections, and domain-name compression pointers (read *and* write)
- **Authoritative name servers** loaded from BIND-style zone files, answering with answers, referrals + glue, CNAMEs, `NXDOMAIN` and `NODATA`
- **Recursive resolver** performing true iterative resolution from the root, following referrals, chasing CNAMEs across zones, and resolving glue-less delegations
- **TTL cache** with positive *and* negative caching ([RFC 2308](https://www.rfc-editor.org/rfc/rfc2308)), starting each lookup from the closest cached zone cut
- **UDP and TCP** on the same port, with automatic TCP fallback when a reply exceeds the 512-byte UDP limit (`TC=1`)
- **Anti-spoofing** — random transaction IDs, a random source port per query, strict reply matching, and bailiwick checks on glue
- **Concurrent** — 20,000+ queries/second via a thread pool
- **A live web dashboard** that animates each resolution hop by hop and shows TTLs counting down
- **`rt-dig`**, a `dig`-compatible CLI with `+trace`, `+norec`, `+tcp` and `+short`

---

## Quickstart

Requires **JDK 17+**. No dependencies, no build tool.

```bash
git clone https://github.com/Dattuchamp04/roottrail.git
cd roottrail
./run-demo.sh                 # Windows: run-demo.bat
```

Then open **http://127.0.0.1:8053/** and try the preset queries.

From another terminal:

```bash
./dig.sh www.bnmit.in                    # a normal lookup
./dig.sh exam.vtu.ac.in +trace           # the client walks the tree itself
./dig.sh bigtxt.bnmit.in TXT             # 832 bytes: UDP truncated -> retried over TCP
./dig.sh nosuchhost.bnmit.in             # NXDOMAIN + negative caching
./dig.sh @127.0.0.10 www.bnmit.in +norec # ask the ROOT directly: you get a referral

nslookup -port=1053 www.bnmit.in. 127.0.0.1   # your OS's own tool works too
```

**Point it at the real Internet** instead of the simulated one:

```bash
java -cp out roottrail.Resolver --internet
./dig.sh www.google.com
```

Full setup instructions, including VS Code launch configurations, are in [docs/SETUP.md](docs/SETUP.md).

---

## How it works

The namespace is a tree, and authority is delegated down it. No server knows every name — each one knows only its own zone, plus who to ask next.

![Namespace](docs/figures/fig_2_3_namespace.png)

A client sends the resolver **one recursive query** (`RD=1`). The resolver then performs **iterative queries** (`RD=0`) down the tree, following referrals until it reaches a server that is authoritative for the name:

![Resolution sequence](docs/figures/fig_2_4_sequence.png)

Everything learned along the way — the answer, the NS records and the glue — is cached with its own TTL. So when a short-TTL answer expires but its NS records have not, the next lookup starts partway down the tree instead of at the root.

<details>
<summary><b>Architecture and resolver flowchart</b></summary>

![Architecture](docs/figures/fig_2_1_architecture.png)

![Flowchart](docs/figures/fig_2_5_flowchart.png)

</details>

---

## Results

Measured with the included harness (`roottrail.Bench`). Raw CSVs are in [`results/`](results/).

**Caching.** With emulated WAN latency (root 25 ms, TLD 35 ms, authoritative 45 ms):

| Query | Hops | Cold | Cached | Speed-up |
|---|---|---|---|---|
| `www.bnmit.in` A | 3 | 111.4 ms | 0.050 ms | 2,228× |
| `exam.vtu.ac.in` A | 4 | 147.5 ms | 0.043 ms | 3,430× |
| `library.bnmit.in` A (cross-zone CNAME) | 6 | 221.1 ms | 0.044 ms | 5,024× |

![Cold vs cached](docs/figures/fig_4_coldwarm_wan.png)

**Throughput.** 53,368 queries, **zero errors**, peaking at **20,451 queries/second** at 64 concurrent clients.

![Load](docs/figures/fig_4_load.png)

**TTL expiry.** A record with a 20-second TTL counts down and is evicted — and the re-resolution takes only **one** hop, because the zone's NS records are still cached:

![TTL](docs/figures/fig_4_ttl.png)

**Interoperability.** Verified against `dnspython`, an independent implementation: every reply parsed correctly, including compressed names, multi-string TXT records and IPv6 addresses.

![Interop](docs/figures/term_interop.png)

---

## Project structure

```
src/roottrail/
  DnsMessage.java     RFC 1035 codec: header bits, 4 sections, name compression, truncation
  RRType.java         A, AAAA, NS, CNAME, SOA, PTR, MX, TXT and their RDATA encodings
  Zone.java           zone-file parser + the authoritative algorithm (RFC 1034 §4.3.2)
  AuthServer.java     authoritative name server, UDP + TCP, one per zone
  MiniInternet.java   boots every zone in ./zones as its own server on its own IP
  Resolver.java       the recursive resolver: iterative engine, upstream transport, listeners
  DnsCache.java       TTL cache, negative caching, eviction
  Dig.java            rt-dig client (+trace, +norec, +tcp, +short)
  Bench.java          the measurement harness
zones/*.zone          BIND-style zone files — edit to add your own domains
```

Each simulated name server binds its own loopback address (`127.0.0.10`, `127.0.0.20`, …) on a shared port, mirroring the real Internet where every name server owns a public IP on port 53. This matters for correctness: a DNS referral carries IP addresses only, never port numbers.

---

## Background

Built as a Computer Networks activity at BNM Institute of Technology, Bengaluru (VTU).

Not implemented, and the natural next steps: DNSSEC validation, EDNS(0) for UDP payloads above 512 bytes, DNS-over-TLS/HTTPS, and prefetching popular names before their TTL expires.

## License

MIT — see [LICENSE](LICENSE).
